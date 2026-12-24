//! Who is making a request. A browser has a session cookie; automation has
//! a bearer token. Either becomes an [`Actor`] in the request's extensions,
//! and each route then checks the one permission it needs.
pub mod oidc;
pub mod throttle;
pub mod totp;
pub mod users;

use crate::{
    error::ApiError,
    rbac::{self, Permission},
    server::Peer,
    state::AppState,
};
use axum::{
    body::{to_bytes, Body, Bytes},
    extract::{ConnectInfo, FromRequestParts, Request, State},
    http::{header, request::Parts, HeaderMap, Method},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
};
use currawong_quarantine::{Principal, Role};
use currawong_store::{Scope, TenantKind};
use rand::RngCore;
use std::net::IpAddr;
use users::{Session, Stage, User};

pub const SESSION_COOKIE: &str = "__Host-cw_session";
pub const CSRF_FIELD: &str = "_csrf";
const CSRF_HEADER: &str = "x-csrf-token";
/// The largest form: a recipient list pasted or uploaded as CSV.
pub const MAX_FORM: usize = 10 * 1024 * 1024;

/// 256 random bits as hex.
pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Constant-time equality for secrets.
pub(crate) fn same(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

/// The authenticated caller.
#[derive(Debug, Clone)]
pub struct Actor {
    pub user_id: String,
    pub email: String,
    pub name: String,
    pub role: Role,
    pub tenant_id: Option<String>,
    /// The tenants whose data the caller may see.
    pub scope: Scope,
    /// Goes in every form. Empty for API tokens, which need none.
    pub csrf: String,
    /// A token that may only read, whatever its owner may do.
    pub read_only: bool,
    /// Their tenant is an MSP, whose auditors see all of its customers.
    pub in_msp: bool,
}

impl Actor {
    fn new(state: &AppState, user: User, read_only: bool, csrf: String) -> Result<Self, ApiError> {
        // A suspended tenant's people are locked out with it.
        if let Some(tenant) = &user.tenant_id {
            if state.cfg.live().suspended(tenant) {
                return Err(ApiError::Unauthenticated);
            }
        }
        let scope = match (user.role, &user.tenant_id) {
            (Role::PlatformAdmin, _) | (Role::Auditor, None) => Scope::All,
            (Role::MspAdmin | Role::Auditor, Some(tenant)) => {
                Scope::Tenants(state.store.tenants.family(tenant)?)
            }
            (Role::TenantAdmin | Role::EndUser, Some(tenant)) => Scope::tenant(tenant),
            (_, None) => Scope::Tenants(Vec::new()),
        };
        let in_msp = match &user.tenant_id {
            Some(tenant) => state.store.tenants.get(tenant)?.kind == TenantKind::Msp,
            None => false,
        };
        Ok(Self {
            read_only,
            in_msp,
            user_id: user.id,
            email: user.email,
            name: user.name,
            // A read-only token does what an auditor may, and an end user's
            // token never more than the end user.
            role: match user.role {
                Role::EndUser => Role::EndUser,
                _ if read_only => Role::Auditor,
                role => role,
            },
            tenant_id: user.tenant_id,
            scope,
            csrf,
        })
    }

    pub fn can(&self, permission: Permission) -> bool {
        rbac::allows(self.role, permission)
    }

    /// The same person, as the quarantine store knows them.
    pub fn principal(&self) -> Principal {
        Principal {
            actor: self.email.clone(),
            role: self.role,
            tenant_id: self.tenant_id.clone(),
            scope: self.scope.clone(),
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Actor {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        parts
            .extensions
            .get::<Actor>()
            .cloned()
            .ok_or(ApiError::Unauthenticated)
    }
}

/// A sign-in that is not finished: the password was right, more is needed.
#[derive(Debug, Clone)]
pub struct PartialSession(pub Session);

/// The raw session token, for ending or moving on the session.
#[derive(Clone)]
pub struct SessionToken(pub String);

/// The client's address, through a trusted proxy if there is one.
#[derive(Debug, Clone, Copy)]
pub struct Client(pub IpAddr);

pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_string())
}

/// `__Host-` cookies must be Secure, for this host only and for every path.
pub fn set_cookie(name: &str, value: &str, max_age: Option<u32>) -> String {
    let age = max_age.map_or(String::new(), |secs| format!("; Max-Age={secs}"));
    format!("{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax{age}")
}

/// Runs before routing. Never refuses a request for having no credentials:
/// the route's permission check does that. Refuses forged cross-site writes.
pub async fn authenticate(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<Peer>>()
        .map_or(IpAddr::from([0, 0, 0, 0]), |info| info.0 .0.ip());
    let client = crate::routes::portal::client_ip(peer, req.headers(), &state.proxies);
    req.extensions_mut().insert(Client(client));

    // Tokens are for the API. The pages take a browser's session only.
    let api = req.uri().path().starts_with("/api/");
    if let Some(token) = bearer(req.headers()).filter(|_| api) {
        let found = state
            .run(move |state| {
                let Some((user, read_only)) = state.users.token_user(&token)? else {
                    return Err(ApiError::Unauthenticated);
                };
                Actor::new(state, user, read_only, String::new())
            })
            .await;
        return match found {
            Ok(actor) => {
                req.extensions_mut().insert(actor);
                next.run(req).await
            }
            Err(err) => err.into_response(),
        };
    }

    let unsafe_method = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if unsafe_method && !same_origin(req.headers(), &state.cfg.admin.base_url) {
        return refuse_forgery(&req);
    }
    let Some(token) = cookie(req.headers(), SESSION_COOKIE).filter(|t| t.len() == 64) else {
        return next.run(req).await;
    };
    let lookup = token.clone();
    let session = match state.run(move |s| Ok(s.users.session(&lookup)?)).await {
        Ok(Some(session)) => session,
        Ok(None) => return next.run(req).await,
        Err(err) => return err.into_response(),
    };
    // The sign-in form has no token, and may be sent from a browser that
    // still has an old session. The origin was checked above.
    if unsafe_method && req.uri().path() != "/login" {
        let (parts, body) = req.into_parts();
        let Ok(body) = to_bytes(body, MAX_FORM).await else {
            return ApiError::Invalid("the form is too large".into()).into_response();
        };
        let given = csrf_token(&parts.headers, &body);
        req = Request::from_parts(parts, Body::from(body));
        if !given.is_some_and(|given| same(given.as_bytes(), session.csrf.as_bytes())) {
            return refuse_forgery(&req);
        }
    }
    req.extensions_mut().insert(SessionToken(token));
    if session.stage != Stage::Full {
        req.extensions_mut().insert(PartialSession(session));
        return next.run(req).await;
    }
    let made = state
        .run(move |state| Actor::new(state, session.user, false, session.csrf))
        .await;
    match made {
        Ok(actor) => {
            req.extensions_mut().insert(actor);
        }
        Err(ApiError::Unauthenticated) => {}
        Err(err) => return err.into_response(),
    }
    next.run(req).await
}

/// The permission check wrapped around every route in the table.
pub async fn require(permission: Permission, req: Request, next: Next) -> Response {
    let api = req.uri().path().starts_with("/api/");
    let writes = !req.method().is_safe();
    match req.extensions().get::<Actor>() {
        Some(actor) if actor.can(permission) && !(actor.read_only && writes) => next.run(req).await,
        Some(_) if api => ApiError::Forbidden.into_response(),
        Some(actor) => {
            let actor = actor.clone();
            crate::routes::ui::error_page(Some(&actor), &ApiError::Forbidden)
        }
        None if api => ApiError::Unauthenticated.into_response(),
        None => {
            // Come back here after signing in. Only ever a path on this site.
            let next = match req.uri().path_and_query() {
                Some(path) if *req.method() == Method::GET && path.as_str() != "/" => {
                    let path: String =
                        url::form_urlencoded::byte_serialize(path.as_str().as_bytes()).collect();
                    format!("/login?next={path}")
                }
                _ => "/login".into(),
            };
            Redirect::to(&next).into_response()
        }
    }
}

fn refuse_forgery(req: &Request) -> Response {
    tracing::warn!(path = %req.uri().path(), "cross-site or stale form refused");
    let err = ApiError::Conflict(
        "this form is out of date. Go back, reload the page and try again".into(),
    );
    if req.uri().path().starts_with("/api/") {
        ApiError::Forbidden.into_response()
    } else {
        crate::routes::ui::error_page(None, &err)
    }
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim().to_string())
}

/// Browsers say where a request came from. A write with neither header is
/// not from a browser we support, and one from another site is a forgery.
fn same_origin(headers: &HeaderMap, base_url: &str) -> bool {
    let text = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    if let Some(site) = text("sec-fetch-site") {
        return site == "same-origin";
    }
    let Some(origin) = text("origin") else {
        return false;
    };
    let origin_of = |text: &str| url::Url::parse(text).ok().map(|url| url.origin());
    origin_of(origin).is_some_and(|given| origin_of(base_url).is_some_and(|ours| ours == given))
}

/// From the header (htmx sends it), a form field, or a multipart field.
fn csrf_token(headers: &HeaderMap, body: &Bytes) -> Option<String> {
    if let Some(value) = headers.get(CSRF_HEADER) {
        return value.to_str().ok().map(str::to_string);
    }
    let kind = headers.get(header::CONTENT_TYPE)?.to_str().ok()?;
    if kind.starts_with("application/x-www-form-urlencoded") {
        return url::form_urlencoded::parse(body)
            .find(|(name, _)| name == CSRF_FIELD)
            .map(|(_, value)| value.into_owned());
    }
    if kind.starts_with("multipart/form-data") {
        let marker = format!("name=\"{CSRF_FIELD}\"\r\n\r\n");
        let at = body
            .windows(marker.len())
            .position(|window| window == marker.as_bytes())?
            + marker.len();
        let token = body.get(at..at + 64)?;
        return String::from_utf8(token.to_vec()).ok();
    }
    None
}

/// Whether `actor` may create, change or remove a user with this role in
/// this tenant. Nobody can hand out more than they hold.
pub fn can_manage(actor: &Actor, role: Role, tenant: Option<&str>) -> bool {
    if !actor.can(Permission::UsersWrite) {
        return false;
    }
    match actor.role {
        Role::PlatformAdmin => true,
        Role::MspAdmin => {
            role != Role::PlatformAdmin
                && actor.scope.allows(tenant)
                // MSP administrators belong to the MSP, not to a customer.
                && (role != Role::MspAdmin || tenant == actor.tenant_id.as_deref())
        }
        Role::TenantAdmin => {
            // An auditor of an MSP sees its customers, which its tenant
            // administrators do not.
            let within = match role {
                Role::TenantAdmin | Role::EndUser => true,
                Role::Auditor => !actor.in_msp,
                Role::PlatformAdmin | Role::MspAdmin => false,
            };
            within && actor.scope.allows(tenant)
        }
        Role::Auditor | Role::EndUser => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(name, value)| {
                (
                    header::HeaderName::from_static(name),
                    value.parse().unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn only_our_own_pages_can_write() {
        let base = "https://admin.example.com.au";
        let check = |pairs: &[(&'static str, &str)]| same_origin(&headers(pairs), base);
        assert!(check(&[("sec-fetch-site", "same-origin")]));
        assert!(check(&[("origin", base)]));
        assert!(!check(&[]));
        assert!(!check(&[
            ("sec-fetch-site", "cross-site"),
            ("origin", base)
        ]));
        assert!(!check(&[("sec-fetch-site", "same-site")]));
        assert!(!check(&[(
            "origin",
            "https://admin.example.com.au.evil.example"
        )]));
        assert!(!check(&[("origin", "http://admin.example.com.au")]));
        assert!(!check(&[("origin", "null")]));
    }

    #[test]
    fn the_csrf_token_is_found_in_every_kind_of_form() {
        let token = "a".repeat(64);
        let form = |kind: &str, body: String| {
            csrf_token(&headers(&[("content-type", kind)]), &Bytes::from(body))
        };
        let url = form(
            "application/x-www-form-urlencoded",
            format!("x=1&_csrf={token}"),
        );
        assert_eq!(url.as_deref(), Some(token.as_str()));
        let multipart = form(
            "multipart/form-data; boundary=b",
            format!(
                "--b\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\n{token}\r\n--b--"
            ),
        );
        assert_eq!(multipart.as_deref(), Some(token.as_str()));
        assert_eq!(
            form("application/json", format!("{{\"_csrf\":\"{token}\"}}")),
            None
        );
    }

    #[test]
    fn nobody_can_grant_more_than_they_hold() {
        let actor = |role, tenant: Option<&str>, scope: &[&str]| Actor {
            user_id: "u".into(),
            email: "a@x.example".into(),
            name: String::new(),
            role,
            tenant_id: tenant.map(str::to_string),
            scope: Scope::Tenants(scope.iter().map(|id| id.to_string()).collect()),
            csrf: String::new(),
            read_only: false,
            in_msp: tenant == Some("msp"),
        };
        let msp = actor(Role::MspAdmin, Some("msp"), &["msp", "acme"]);
        assert!(can_manage(&msp, Role::TenantAdmin, Some("acme")));
        assert!(can_manage(&msp, Role::MspAdmin, Some("msp")));
        assert!(!can_manage(&msp, Role::MspAdmin, Some("acme")));
        assert!(!can_manage(&msp, Role::PlatformAdmin, None));
        assert!(!can_manage(&msp, Role::TenantAdmin, Some("other")));
        assert!(!can_manage(&msp, Role::Auditor, None), "a platform auditor");
        let tenant = actor(Role::TenantAdmin, Some("acme"), &["acme"]);
        assert!(can_manage(&tenant, Role::EndUser, Some("acme")));
        assert!(!can_manage(&tenant, Role::MspAdmin, Some("acme")));
        assert!(!can_manage(&tenant, Role::TenantAdmin, Some("other")));
        assert!(can_manage(&tenant, Role::Auditor, Some("acme")));
        let inside = actor(Role::TenantAdmin, Some("msp"), &["msp"]);
        assert!(can_manage(&inside, Role::EndUser, Some("msp")));
        assert!(!can_manage(&inside, Role::Auditor, Some("msp")));
        let auditor = actor(Role::Auditor, Some("acme"), &["acme"]);
        assert!(!can_manage(&auditor, Role::EndUser, Some("acme")));
    }
}
