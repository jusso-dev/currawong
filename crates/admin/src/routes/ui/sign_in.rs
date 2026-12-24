//! Signing in: password, then an authenticator code, or single sign-on.
//! The session gets a new token at each step, so one seen before sign-in is
//! worth nothing after it.
use super::{page, with_status};
use crate::{
    auth::{
        cookie,
        oidc::{FLOW_COOKIE, FLOW_SECS},
        set_cookie, totp,
        users::{check_password, Stage, User},
        Actor, Client, PartialSession, SessionToken, SESSION_COOKIE,
    },
    error::ApiError,
    state::AppState,
};
use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{AppendHeaders, IntoResponse, Redirect, Response},
    routing::{get, post},
    Extension, Form, Router,
};
use currawong_store::AuditEntry;
use serde::Deserialize;

/// Routes that work before sign-in, so they are not in the route table.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/login", get(form).post(password))
        .route("/login/code", get(code_form).post(code))
        .route("/login/enrol", get(enrol_form).post(enrol))
        .route("/login/password", get(replace_form).post(replace))
        .route("/login/sso/{id}", get(sso_begin))
        .route("/login/sso/{id}/callback", get(sso_finish))
        .route("/logout", post(sign_out))
}

struct ProviderLink {
    href: String,
    name: String,
}

#[derive(Template)]
#[template(path = "ui/login.html")]
struct LoginPage {
    next: String,
    email: String,
    error: Option<String>,
    providers: Vec<ProviderLink>,
}

#[derive(Template)]
#[template(path = "ui/login_code.html")]
struct CodePage {
    csrf: String,
    next: String,
    error: Option<String>,
}

#[derive(Template)]
#[template(path = "ui/login_enrol.html")]
struct EnrolPage {
    csrf: String,
    next: String,
    qr: String,
    secret: String,
    error: Option<String>,
}

#[derive(Template)]
#[template(path = "ui/login_password.html")]
struct ReplacePage {
    csrf: String,
    next: String,
    error: Option<String>,
}

#[derive(Default, Deserialize)]
pub struct Next {
    #[serde(default)]
    next: String,
}

/// Only a path on this site: `//host` and `/\host` lead away from it.
fn safe_next(next: &str) -> String {
    // Browsers drop tabs and line breaks from an address before reading it,
    // and take a backslash for a slash.
    let ok = next.starts_with('/')
        && !next.starts_with("//")
        && !next.contains(|c: char| c == '\\' || c.is_control())
        && !next.starts_with("/login")
        && !next.starts_with("/logout");
    if ok {
        next.into()
    } else {
        "/".into()
    }
}

fn login_page(
    state: &AppState,
    status: StatusCode,
    next: &str,
    email: &str,
    error: Option<String>,
) -> Response {
    let next = safe_next(next);
    let providers = state
        .providers
        .iter()
        .map(|provider| ProviderLink {
            href: super::link(
                &format!("/login/sso/{}", provider.id),
                &[("next", next.as_str())],
            ),
            name: provider.name.clone(),
        })
        .collect();
    let page = LoginPage {
        next,
        email: email.into(),
        error,
        providers,
    };
    with_status(status, &page)
}

async fn form(
    State(state): State<AppState>,
    actor: Option<Extension<Actor>>,
    Query(query): Query<Next>,
) -> Response {
    if actor.is_some() {
        return Redirect::to(&safe_next(&query.next)).into_response();
    }
    login_page(&state, StatusCode::OK, &query.next, "", None)
}

#[derive(Deserialize)]
struct Credentials {
    email: String,
    password: String,
    #[serde(default)]
    next: String,
}

/// A sign-in, good or bad, in the audit log. A bad one names the address
/// that was tried only when it is an account, so a password typed into the
/// wrong box is not kept.
async fn note(state: &AppState, user: Option<&User>, action: &str, client: Client) {
    let entry = AuditEntry::new(
        user.map_or("unknown", |user| user.email.as_str()),
        user.and_then(|user| user.tenant_id.as_deref()),
        action,
        "admin",
    )
    .details(serde_json::json!({ "from": client.0.to_string() }));
    let log = state.store.audit.clone();
    if let Err(err) = state.run(move |_| Ok(log.append(&entry)?)).await {
        tracing::error!(?err, "sign-in not written to the audit log");
    }
}

/// Start or move on a session and go to the next step.
async fn step(
    state: &AppState,
    user: User,
    stage: Stage,
    next: &str,
    old: Option<String>,
) -> Result<Response, ApiError> {
    let token = state
        .run(move |s| {
            if let Some(old) = old {
                s.users.end_session(&old)?;
            }
            Ok(s.users.start_session(&user, stage)?)
        })
        .await?;
    let next = safe_next(next);
    let path = match stage {
        Stage::Totp => "/login/code",
        Stage::Enrol => "/login/enrol",
        Stage::ChangePassword => "/login/password",
        Stage::Full => next.as_str(),
    };
    let to = match stage {
        Stage::Full => path.to_string(),
        _ => super::link(path, &[("next", next.as_str())]),
    };
    Ok((
        AppendHeaders([(header::SET_COOKIE, set_cookie(SESSION_COOKIE, &token, None))]),
        Redirect::to(&to),
    )
        .into_response())
}

async fn password(
    State(state): State<AppState>,
    Extension(client): Extension<Client>,
    Form(form): Form<Credentials>,
) -> Response {
    if !state.throttle.attempt(client.0, &form.email) {
        let message = Some(ApiError::TooManyRequests.message());
        return login_page(
            &state,
            StatusCode::TOO_MANY_REQUESTS,
            &form.next,
            &form.email,
            message,
        );
    }
    let (email, given) = (form.email.clone(), form.password);
    let checked = state
        .run_slow(move |s| {
            Ok((
                s.users.check_login(&email, &given)?,
                s.users.by_email(&email)?,
            ))
        })
        .await;
    let (user, known) = match checked {
        Ok(found) => found,
        Err(err) => return super::error_page(None, &err),
    };
    let suspended = |user: &User| {
        user.tenant_id
            .as_deref()
            .is_some_and(|tenant| state.cfg.live().suspended(tenant))
    };
    let Some(user) = user.filter(|user| !suspended(user)) else {
        note(&state, known.as_ref(), "login.failed", client).await;
        return login_page(
            &state,
            StatusCode::UNAUTHORIZED,
            &form.next,
            &form.email,
            Some("That email address and password do not match an account.".into()),
        );
    };
    let stage = if user.has_totp {
        Stage::Totp
    } else {
        Stage::Enrol
    };
    // The counters stay until the code is right too, or a known password
    // would give unlimited guesses at it.
    match step(&state, user, stage, &form.next, None).await {
        Ok(response) => response,
        Err(err) => super::error_page(None, &err),
    }
}

/// The half-finished session at `stage`, or back to the start.
fn at_stage(
    session: Option<Extension<PartialSession>>,
    stage: Stage,
) -> Result<crate::auth::users::Session, Redirect> {
    match session {
        Some(Extension(PartialSession(session))) if session.stage == stage => Ok(session),
        _ => Err(Redirect::to("/login")),
    }
}

async fn code_form(
    session: Option<Extension<PartialSession>>,
    Query(query): Query<Next>,
) -> Response {
    match at_stage(session, Stage::Totp) {
        Ok(session) => page(&CodePage {
            csrf: session.csrf,
            next: safe_next(&query.next),
            error: None,
        }),
        Err(away) => away.into_response(),
    }
}

#[derive(Deserialize)]
struct CodeForm {
    code: String,
    #[serde(default)]
    next: String,
}

/// Where a session goes once the second factor is right.
fn after_code(user: &User) -> Stage {
    if user.must_change_password {
        Stage::ChangePassword
    } else {
        Stage::Full
    }
}

async fn finish(state: &AppState, user: User, client: Client, next: &str, old: String) -> Response {
    let stage = after_code(&user);
    state.throttle.succeeded(client.0, &user.email);
    state.throttle.code_succeeded(&user.email);
    if stage == Stage::Full {
        note(state, Some(&user), "login", client).await;
    }
    match step(state, user, stage, next, Some(old)).await {
        Ok(response) => response,
        Err(err) => super::error_page(None, &err),
    }
}

async fn code(
    State(state): State<AppState>,
    Extension(client): Extension<Client>,
    session: Option<Extension<PartialSession>>,
    token: Option<Extension<SessionToken>>,
    Form(form): Form<CodeForm>,
) -> Response {
    let (session, token) = match (at_stage(session, Stage::Totp), token) {
        (Ok(session), Some(Extension(SessionToken(token)))) => (session, token),
        (Err(away), _) => return away.into_response(),
        _ => return Redirect::to("/login").into_response(),
    };
    let user = session.user;
    let failed = |status, message: String| {
        with_status(
            status,
            &CodePage {
                csrf: session.csrf.clone(),
                next: safe_next(&form.next),
                error: Some(message),
            },
        )
    };
    if !state.throttle.attempt_code(&user.email) {
        let message = "Too many wrong codes today. Try again tomorrow, or ask your administrator to reset your sign-in.";
        return failed(StatusCode::TOO_MANY_REQUESTS, message.into());
    }
    if !state.throttle.attempt(client.0, &user.email) {
        return failed(
            StatusCode::TOO_MANY_REQUESTS,
            ApiError::TooManyRequests.message(),
        );
    }
    let (who, given) = (user.clone(), form.code.clone());
    match state
        .run(move |s| Ok(s.users.check_totp(&who, &given)?))
        .await
    {
        Ok(true) => finish(&state, user, client, &form.next, token).await,
        Ok(false) => {
            note(&state, Some(&user), "login.failed", client).await;
            failed(
                StatusCode::UNAUTHORIZED,
                "That code is not right, or was used already. Wait for the next one.".into(),
            )
        }
        Err(err) => super::error_page(None, &err),
    }
}

/// The enrolment page, with the QR code as an inline SVG path.
async fn enrol_page(
    state: &AppState,
    session: &crate::auth::users::Session,
    token: String,
    next: &str,
    error: Option<String>,
) -> Response {
    let secret = match state.run(move |s| Ok(s.users.enrolment(&token)?)).await {
        Ok(secret) => secret,
        Err(err) => return super::error_page(None, &err),
    };
    let uri = totp::uri(&secret, &session.user.email, "Currawong");
    let qr = match qr_path(&uri) {
        Ok(path) => path,
        Err(err) => return super::error_page(None, &ApiError::internal(err)),
    };
    let base32 = totp::base32(&secret);
    let grouped: Vec<&str> = base32
        .as_bytes()
        .chunks(4)
        .filter_map(|chunk| std::str::from_utf8(chunk).ok())
        .collect();
    let status = if error.is_some() {
        StatusCode::UNAUTHORIZED
    } else {
        StatusCode::OK
    };
    with_status(
        status,
        &EnrolPage {
            csrf: session.csrf.clone(),
            next: safe_next(next),
            qr,
            secret: grouped.join(" "),
            error,
        },
    )
}

/// An SVG document with one square per dark module and a quiet zone.
fn qr_path(text: &str) -> Result<String, String> {
    let code = qrcode::QrCode::new(text.as_bytes()).map_err(|err| err.to_string())?;
    let width = code.width();
    let mut path = String::new();
    for (at, colour) in code.to_colors().into_iter().enumerate() {
        if colour == qrcode::Color::Dark {
            path.push_str(&format!("M{} {}h1v1h-1z", at % width + 4, at / width + 4));
        }
    }
    let side = width + 8;
    Ok(format!(
        "<svg class=\"qr\" viewBox=\"0 0 {side} {side}\" role=\"img\" aria-label=\"QR code for your authenticator app\" shape-rendering=\"crispEdges\"><path d=\"{path}\"/></svg>"
    ))
}

async fn enrol_form(
    State(state): State<AppState>,
    session: Option<Extension<PartialSession>>,
    token: Option<Extension<SessionToken>>,
    Query(query): Query<Next>,
) -> Response {
    match (at_stage(session, Stage::Enrol), token) {
        (Ok(session), Some(Extension(SessionToken(token)))) => {
            enrol_page(&state, &session, token, &query.next, None).await
        }
        (Err(away), _) => away.into_response(),
        _ => Redirect::to("/login").into_response(),
    }
}

async fn enrol(
    State(state): State<AppState>,
    Extension(client): Extension<Client>,
    session: Option<Extension<PartialSession>>,
    token: Option<Extension<SessionToken>>,
    Form(form): Form<CodeForm>,
) -> Response {
    let (session, token) = match (at_stage(session, Stage::Enrol), token) {
        (Ok(session), Some(Extension(SessionToken(token)))) => (session, token),
        (Err(away), _) => return away.into_response(),
        _ => return Redirect::to("/login").into_response(),
    };
    let (who, given, held) = (session.user.clone(), form.code.clone(), token.clone());
    match state
        .run(move |s| Ok(s.users.finish_enrolment(&held, &who, &given)?))
        .await
    {
        Ok(true) => {
            note(&state, Some(&session.user), "login.enrolled", client).await;
            finish(&state, session.user, client, &form.next, token).await
        }
        Ok(false) => {
            let message =
                "That code is not right. Check the time on your phone, then try the next code.";
            enrol_page(&state, &session, token, &form.next, Some(message.into())).await
        }
        Err(err) => super::error_page(None, &err),
    }
}

async fn replace_form(
    session: Option<Extension<PartialSession>>,
    Query(query): Query<Next>,
) -> Response {
    match at_stage(session, Stage::ChangePassword) {
        Ok(session) => page(&ReplacePage {
            csrf: session.csrf,
            next: safe_next(&query.next),
            error: None,
        }),
        Err(away) => away.into_response(),
    }
}

#[derive(Deserialize)]
struct ReplaceForm {
    password: String,
    again: String,
    #[serde(default)]
    next: String,
}

/// Two entries of a new password that match and are good enough.
pub fn new_password(password: &str, again: &str, email: &str) -> Result<(), String> {
    if password != again {
        return Err("the two passwords are not the same".into());
    }
    check_password(password, email)
}

async fn replace(
    State(state): State<AppState>,
    Extension(client): Extension<Client>,
    session: Option<Extension<PartialSession>>,
    Form(form): Form<ReplaceForm>,
) -> Response {
    let session = match at_stage(session, Stage::ChangePassword) {
        Ok(session) => session,
        Err(away) => return away.into_response(),
    };
    let again = |message: String| {
        with_status(
            StatusCode::BAD_REQUEST,
            &ReplacePage {
                csrf: session.csrf.clone(),
                next: safe_next(&form.next),
                error: Some(ApiError::Invalid(message).message()),
            },
        )
    };
    if let Err(err) = new_password(&form.password, &form.again, &session.user.email) {
        return again(err);
    }
    let (user, chosen) = (session.user.clone(), form.password.clone());
    let changed = state
        .run_slow(move |s| {
            if s.users.check_own_password(&user, &chosen)? {
                return Ok(None);
            }
            s.users.set_password(&user.id, &chosen, false)?;
            Ok(s.users.get(&user.id)?)
        })
        .await;
    match changed {
        Ok(Some(user)) => {
            note(&state, Some(&user), "login", client).await;
            match step(&state, user, Stage::Full, &form.next, None).await {
                Ok(response) => response,
                Err(err) => super::error_page(None, &err),
            }
        }
        Ok(None) => again("choose a password you were not given".into()),
        Err(err) => super::error_page(None, &err),
    }
}

async fn sign_out(
    State(state): State<AppState>,
    token: Option<Extension<SessionToken>>,
) -> Response {
    if let Some(Extension(SessionToken(token))) = token {
        if let Err(err) = state.run(move |s| Ok(s.users.end_session(&token)?)).await {
            return super::error_page(None, &err);
        }
    }
    (
        AppendHeaders([(header::SET_COOKIE, set_cookie(SESSION_COOKIE, "", Some(0)))]),
        Redirect::to("/login"),
    )
        .into_response()
}

fn redirect_uri(state: &AppState, id: &str) -> String {
    let base = state.cfg.admin.base_url.trim_end_matches('/');
    format!("{base}/login/sso/{id}/callback")
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

async fn sso_begin(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<Next>,
) -> Response {
    let Some(provider) = state.providers.iter().find(|provider| provider.id == id) else {
        return super::error_page(None, &ApiError::NotFound);
    };
    let (uri, next) = (redirect_uri(&state, &id), safe_next(&query.next));
    match provider
        .begin(&state.store.sealer, &uri, &next, now())
        .await
    {
        Ok((url, flow)) => (
            AppendHeaders([(
                header::SET_COOKIE,
                set_cookie(FLOW_COOKIE, &flow, Some(FLOW_SECS)),
            )]),
            Redirect::to(&url),
        )
            .into_response(),
        Err(err) => {
            tracing::error!(provider = %id, %err, "single sign-on could not start");
            let message = format!("{} cannot be reached right now.", provider.name);
            login_page(&state, StatusCode::BAD_GATEWAY, &next, "", Some(message))
        }
    }
}

#[derive(Default, Deserialize)]
struct Callback {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    error: String,
}

async fn sso_finish(
    State(state): State<AppState>,
    Extension(client): Extension<Client>,
    Path(id): Path<String>,
    Query(reply): Query<Callback>,
    headers: HeaderMap,
) -> Response {
    let Some(provider) = state.providers.iter().find(|provider| provider.id == id) else {
        return super::error_page(None, &ApiError::NotFound);
    };
    // Used once, whatever happens next.
    let clear = AppendHeaders([(header::SET_COOKIE, set_cookie(FLOW_COOKIE, "", Some(0)))]);
    let refuse = |message: &str| {
        let page = login_page(
            &state,
            StatusCode::UNAUTHORIZED,
            "/",
            "",
            Some(message.into()),
        );
        (clear.clone(), page).into_response()
    };
    if !reply.error.is_empty() {
        return refuse("The sign-in was cancelled or refused.");
    }
    let flow = cookie(&headers, FLOW_COOKIE).unwrap_or_default();
    let uri = redirect_uri(&state, &id);
    let finished = provider
        .finish(
            &state.store.sealer,
            &flow,
            &reply.state,
            &reply.code,
            &uri,
            now(),
        )
        .await;
    let (identity, next) = match finished {
        Ok(done) => done,
        Err(err) => {
            tracing::warn!(provider = %id, %err, "single sign-on refused");
            return refuse("The sign-in did not complete. Try again.");
        }
    };
    let issuer = provider.issuer.clone();
    let found = state
        .run(move |s| {
            if let Some(user) = s.users.by_subject(&issuer, &identity.subject)? {
                return Ok(Some(user));
            }
            // First time: link the account this address already has.
            let Some(user) = identity
                .email
                .and_then(|email| s.users.by_email(&email).transpose())
                .transpose()?
            else {
                return Ok(None);
            };
            let linked = s.users.link_subject(&user.id, &issuer, &identity.subject)?;
            if linked {
                let entry = AuditEntry::new(
                    &user.email,
                    user.tenant_id.as_deref(),
                    "user.sso_linked",
                    &user.email,
                )
                .details(serde_json::json!({ "issuer": issuer }));
                s.store.audit.append(&entry)?;
            }
            Ok(linked.then_some(user))
        })
        .await;
    let user = match found {
        Ok(user) => user.filter(|user| {
            !user.disabled
                && !user
                    .tenant_id
                    .as_deref()
                    .is_some_and(|tenant| state.cfg.live().suspended(tenant))
        }),
        Err(err) => return super::error_page(None, &err),
    };
    let Some(user) = user else {
        note(&state, None, "login.failed", client).await;
        return refuse(
            "There is no account here for that sign-in. Ask your administrator to add you.",
        );
    };
    note(&state, Some(&user), "login.sso", client).await;
    match step(&state, user, Stage::Full, &next, None).await {
        Ok(response) => (clear, response).into_response(),
        Err(err) => super::error_page(None, &err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_in_only_ever_returns_to_this_site() {
        for good in ["/", "/messages?sender=a", "/domains/a.example"] {
            assert_eq!(safe_next(good), good);
        }
        for bad in [
            "",
            "//evil.example",
            "/\\evil.example",
            "https://evil.example",
            "/a\r\nx: y",
            "/\t/evil.example",
            "/\u{85}/evil.example",
            "/login",
            "/logout",
        ] {
            assert_eq!(safe_next(bad), "/", "{bad:?}");
        }
    }
}
