//! The web UI: server-rendered pages over the same functions the API uses.
//! It works without JavaScript; htmx only updates lists while you type.
pub mod access;
pub mod certificates;
pub mod mail;
pub mod manage;
pub mod sending;
pub mod setup;
pub mod sign_in;
pub mod watch;

use super::{Method, Route};
use crate::{
    auth::Actor,
    error::ApiError,
    rbac::{self, Permission, Permission::*},
    state::AppState,
};
use askama::Template;
use axum::{
    extract::Path,
    http::{header, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use time::{macros::format_description, OffsetDateTime};

pub fn table() -> Vec<Route> {
    table! {
        get "/" OwnAccount mail::home;

        get "/messages" MessagesRead mail::messages;
        get "/messages/{id}" MessagesRead mail::message;
        post "/messages/{id}/remove" MessagesRemove mail::remove_message;
        post "/messages/{id}/withdraw" MessagesRemove mail::withdraw_message;
        post "/messages/{id}/unlock" MessagesRemove mail::unlock_message;
        get "/quarantine" QuarantineRead mail::quarantine;
        get "/quarantine/{id}" QuarantineRead mail::held;
        post "/quarantine/{id}/release" QuarantineAct mail::release;
        post "/quarantine/{id}/delete" QuarantineAct mail::delete_held;
        get "/refused" MessagesRead mail::refused;
        get "/removals" MessagesRead watch::removals;
        post "/removals" MessagesRemove watch::remove;
        get "/reports" ReportsRead mail::reports;
        get "/reports/trial" ReportsRead watch::trial;
        get "/health" DomainsRead watch::health;
        post "/feeds/{name}/import" PlatformWrite watch::import_feed;

        get "/policies" PoliciesRead manage::policies;
        get "/policies/edit" PoliciesRead manage::edit_policy;
        post "/policies/edit" PoliciesWrite manage::save_policy;
        post "/policies/delete" PoliciesWrite manage::delete_policy;
        post "/policies/new/{id}/{decision}" PlatformWrite manage::settle_policy;
        get "/certificates" PoliciesRead certificates::list;
        post "/certificates" TenantSettings certificates::upload;
        post "/certificates/add" TenantSettings certificates::add;
        post "/certificates/{id}/remove" TenantSettings certificates::remove;
        get "/domains" DomainsRead manage::domains;
        post "/domains" DomainsWrite manage::add_domain;
        get "/domains/{domain}" DomainsRead manage::domain;
        post "/domains/{domain}/verify" DomainsWrite manage::verify_domain;
        post "/domains/{domain}/route" DomainsWrite manage::route_domain;
        get "/domains/{domain}/records" DomainsRead manage::records;
        post "/domains/{domain}/dkim" DomainsWrite manage::make_key;
        post "/domains/{domain}/dkim/{selector}/activate" DomainsWrite manage::activate_key;
        get "/domains/{domain}/setup" DomainsRead setup::connectors;
        post "/domains/{domain}/check" DomainsWrite setup::check;
        post "/domains/{domain}/bypass" DomainsWrite setup::bypass;
        post "/domains/{domain}/activate" DomainsWrite manage::activate_domain;
        post "/domains/{domain}/deactivate" DomainsWrite manage::deactivate_domain;
        post "/domains/{domain}/remove" DomainsWrite manage::remove_domain;
        get "/tenants" TenantsRead manage::tenants;
        post "/tenants" TenantsWrite manage::add_tenant;
        get "/tenants/{id}" TenantsRead manage::tenant;
        post "/tenants/{id}" TenantsWrite manage::save_tenant;
        post "/tenants/{id}/suspend" TenantsWrite manage::suspend_tenant;
        post "/tenants/{id}/delete" TenantsWrite manage::delete_tenant;
        post "/tenants/{id}/branding" TenantSettings manage::save_branding;
        get "/tenants/{id}/logo" TenantsRead manage::logo;
        post "/tenants/{id}/mailboxes/{platform}/secret" TenantSettings setup::save_secret;
        post "/tenants/{id}/mailboxes/sync" TenantSettings setup::sync_directory;
        post "/tenants/{id}/recipients" TenantSettings setup::import_recipients;
        get "/tenants/{id}/journal" TenantsRead setup::journal;

        get "/users" UsersRead access::users;
        post "/users" UsersWrite access::add_user;
        get "/users/{id}" UsersRead access::user;
        post "/users/{id}" UsersWrite access::save_user;
        post "/users/{id}/disable" UsersWrite access::disable_user;
        post "/users/{id}/reset" UsersWrite access::reset_user;
        post "/users/{id}/delete" UsersWrite access::delete_user;
        get "/smtp-logins" UsersRead sending::logins;
        post "/smtp-logins" UsersWrite sending::add;
        post "/smtp-logins/{username}/reset" UsersWrite sending::reset;
        post "/smtp-logins/{username}/remove" UsersWrite sending::remove;
        get "/audit" AuditRead access::audit;
        get "/settings" PlatformRead access::settings;
        get "/account" OwnAccount access::account;
        post "/account/password" OwnAccount access::change_password;
        post "/account/tokens" OwnAccount access::add_token;
        post "/account/tokens/{id}/revoke" OwnAccount access::revoke_token;
    }
}

// ------------------------------------------------------------------ layout

pub struct NavItem {
    pub href: &'static str,
    pub label: &'static str,
    pub current: bool,
}

/// What every signed-in page needs.
pub struct Ctx {
    pub title: String,
    pub nav: Vec<NavItem>,
    pub csrf: String,
    pub email: String,
    pub role: &'static str,
    pub done: Option<&'static str>,
}

const NAV: [(&str, &str, Permission); 11] = [
    ("/messages", "Messages", MessagesRead),
    ("/quarantine", "Quarantine", QuarantineRead),
    ("/policies", "Policies", PoliciesRead),
    ("/domains", "Domains", DomainsRead),
    ("/users", "Users", UsersRead),
    ("/tenants", "Tenants", TenantsRead),
    ("/health", "Health", DomainsRead),
    ("/reports", "Reports", ReportsRead),
    ("/audit", "Audit log", AuditRead),
    ("/settings", "Settings", PlatformRead),
    ("/account", "Account", OwnAccount),
];

impl Ctx {
    /// `here` is the navigation entry this page belongs to.
    pub fn new(actor: &Actor, title: impl Into<String>, here: &str) -> Self {
        let mut nav = Vec::new();
        if actor.can(MessagesRead) {
            nav.push(NavItem {
                href: "/",
                label: "Overview",
                current: here == "/",
            });
        }
        nav.extend(
            NAV.into_iter()
                .filter(|(_, _, permission)| actor.can(*permission))
                .map(|(href, label, _)| NavItem {
                    href,
                    label,
                    current: here == href,
                }),
        );
        Self {
            title: title.into(),
            nav,
            csrf: actor.csrf.clone(),
            email: actor.email.clone(),
            role: rbac::label(actor.role),
            done: None,
        }
    }

    /// The page the reader is on, for the closed menu on a phone.
    pub fn here(&self) -> Option<&'static str> {
        self.nav
            .iter()
            .find(|item| item.current)
            .map(|item| item.label)
    }

    /// The address up to its `@` and the rest, so a line can break there.
    pub fn email_parts(&self) -> (&str, &str) {
        let at = self.email.find('@').map_or(0, |at| at + 1);
        self.email.split_at(at)
    }

    /// The confirmation after a redirect. Only known codes show anything, so
    /// a link cannot put words on the page.
    pub fn done(mut self, code: Option<&str>) -> Self {
        self.done = code.and_then(|code| {
            Some(match code {
                "released" => "Released. It will be delivered in the next pass.",
                "deleted" => "Deleted.",
                "saved" => "Saved.",
                "removed" => "Removed.",
                "added" => "Added.",
                "dismissed" => "Left out. It is not offered again.",
                "trying" => "Added as a dry run. Its page shows which mail it would act on. Edit it there to make it act.",
                "removal" => "Removal queued. Each mailbox's result appears here when it is done.",
                "unlocked" => "Unlocked. They can ask for a new code from the same link.",
                "withdrawn" => "Withdrawn. The link no longer opens the message. See below whether it was opened before.",
                "verified" => "Ownership confirmed. Next, say where mail is delivered.",
                "routed" => "Mail server saved. Activate the domain to start accepting mail.",
                "active" => "The domain is active and accepts mail.",
                "inactive" => "The domain no longer accepts mail.",
                "key" => "Signing key made. Publish its record, then sign with it.",
                "signing" => "This domain's mail is signed with the new key from now on.",
                "password" => "Password changed. Other sessions were signed out.",
                "revoked" => "Token revoked.",
                "sealed" => "Secret saved. It is used from the next request.",
                "synced" => "Directory read.",
                "imported" => "Feed imported.",
                _ => return None,
            })
        });
        self
    }
}

pub fn page(template: &impl Template) -> Response {
    with_status(StatusCode::OK, template)
}

pub fn with_status(status: StatusCode, template: &impl Template) -> Response {
    match template.render() {
        Ok(html) => (status, Html(html)).into_response(),
        Err(err) => {
            tracing::error!(%err, "page did not render");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// After a form: 303, so a reload does not send it again.
pub fn back_to(path: &str, done: &str) -> Response {
    let join = if path.contains('?') { '&' } else { '?' };
    Redirect::to(&format!("{path}{join}done={done}")).into_response()
}

/// One path segment.
pub fn segment(text: &str) -> String {
    url::form_urlencoded::byte_serialize(text.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

#[derive(Template)]
#[template(path = "ui/error.html")]
struct ErrorPage {
    ctx: Ctx,
    message: String,
}

/// For someone who is not signed in.
#[derive(Template)]
#[template(path = "ui/error_door.html")]
struct ErrorDoor {
    title: &'static str,
    message: String,
}

pub fn error_page(actor: Option<&Actor>, err: &ApiError) -> Response {
    let title = match err {
        ApiError::NotFound => "Not found",
        ApiError::Forbidden => "Not allowed",
        ApiError::Unauthenticated => "Sign in",
        ApiError::Invalid(_) | ApiError::Conflict(_) => "That did not work",
        ApiError::TooManyRequests => "Too many attempts",
        ApiError::Internal => "Something went wrong",
    };
    let message = err.message();
    match actor {
        Some(actor) => {
            let ctx = Ctx::new(actor, title, "");
            with_status(err.status(), &ErrorPage { ctx, message })
        }
        None => with_status(err.status(), &ErrorDoor { title, message }),
    }
}

/// What to say on the page itself, when the person can put it right there.
/// Any other error has a page of its own.
pub fn fixable(err: &ApiError) -> Option<String> {
    matches!(err, ApiError::Invalid(_) | ApiError::Conflict(_)).then(|| err.message())
}

/// `page` with the status of the error it shows.
pub fn answered(mut page: Response, err: &ApiError) -> Response {
    *page.status_mut() = err.status();
    page
}

/// An error on a page for the actor.
pub struct Failed(pub Box<Actor>, pub ApiError);

impl IntoResponse for Failed {
    fn into_response(self) -> Response {
        error_page(Some(&self.0), &self.1)
    }
}

pub type Page = Result<Response, Failed>;

/// Attach the actor to an error, so its page keeps their navigation.
pub trait For<T> {
    fn on(self, actor: &Actor) -> Result<T, Failed>;
}

impl<T> For<T> for Result<T, ApiError> {
    fn on(self, actor: &Actor) -> Result<T, Failed> {
        self.map_err(|err| Failed(Box::new(actor.clone()), err))
    }
}

// ------------------------------------------------------------------ values

/// A time for people. The machine-readable form lets `app.js` show it in
/// the reader's own time zone.
#[derive(Clone)]
pub struct When {
    pub iso: String,
    pub text: String,
}

pub fn when(at: i64) -> When {
    let time = OffsetDateTime::from_unix_timestamp(at).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let text = time
        .format(format_description!(
            "[day padding:none] [month repr:short] [year] [hour]:[minute] UTC"
        ))
        .unwrap_or_default();
    let iso = time
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second]Z"
        ))
        .unwrap_or_default();
    When { iso, text }
}

/// `1234567` as `1,234,567`.
pub fn grouped(count: i64) -> String {
    let digits = count.unsigned_abs().to_string();
    let mut out = String::new();
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

pub fn verdict_label(verdict: &str) -> &'static str {
    match verdict {
        "deliver" => "Allowed",
        "quarantine" => "Quarantined",
        "reject" => "Rejected",
        "discard" => "Discarded",
        "defer" => "Deferred",
        _ => "Unknown",
    }
}

/// What enforcing would have done, for mail that was only watched.
pub fn would(verdict: &str) -> &'static str {
    match verdict {
        "deliver" => "Would be allowed",
        "quarantine" => "Would be quarantined",
        "reject" => "Would be rejected",
        "discard" => "Would be discarded",
        "defer" => "Not scanned in time",
        other => verdict_label(other),
    }
}

/// An audit action in words. The audit log itself shows the action as stored.
pub fn action_text(action: &str) -> String {
    match action {
        "remediation.search" => "searched for mail to remove".into(),
        "remediation.remove" => "finished a mailbox removal".into(),
        "verdict.change" => "changed the verdict on a message".into(),
        "login" | "login.sso" => "signed in".into(),
        "login.failed" => "failed to sign in".into(),
        "login.enrolled" => "set up an authenticator".into(),
        "directory.sync" => "read the directory of".into(),
        "feed.import" => "imported the feed".into(),
        "recipients.import" => "imported recipients for".into(),
        "mailbox.secret" => "entered the mailbox secret for".into(),
        "user.password" => "changed the password of".into(),
        "user.reset" => "reset the sign-in of".into(),
        "policy.try" => "started a dry run of the policy".into(),
        "policy.dismiss" => "left out the default policy".into(),
        "dkim.create" => "made a signing key for".into(),
        "dkim.activate" => "started to sign mail of".into(),
        "portal.withdraw" => "withdrew the secure message".into(),
        "portal.unlock" => "unlocked the secure message for".into(),
        "smime.add" => "added the S/MIME certificate of".into(),
        "smime.remove" => "removed the S/MIME certificate of".into(),
        "smtp_login.create" => "added the SMTP login".into(),
        "smtp_login.reset" => "changed the SMTP password of".into(),
        "smtp_login.remove" => "removed the SMTP login".into(),
        other => match other.split_once('.') {
            Some((thing, "create" | "add")) => format!("added {thing}"),
            Some((thing, "delete" | "remove")) => format!("removed {thing}"),
            Some((thing, "update")) => format!("changed {thing}"),
            Some((thing, "release")) => format!("released from {thing}"),
            Some((thing, "verify")) => format!("proved {thing}"),
            Some((thing, "route")) => format!("set the mail server of {thing}"),
            Some((thing, "activate")) => format!("activated {thing}"),
            Some((thing, "deactivate")) => format!("switched off {thing}"),
            Some((thing, "branding")) => format!("changed the branding of {thing}"),
            _ => other.replace(['.', '_'], " "),
        },
    }
}

/// A date from a form, as Unix seconds at the start or end of that day. The
/// page shows times in the reader's own zone, so `app.js` sends the moment
/// their day starts or ends in `at`. Without it, days are in UTC, as the times
/// then are. `at` alone is a moment from a link.
pub fn day(text: &str, at: &str, end: bool) -> Result<Option<i64>, ApiError> {
    /// Zones run from 12 hours behind UTC to 14 ahead.
    const WIDEST: i64 = 14 * 3600;
    let at: Option<i64> = at.trim().parse().ok();
    let text = text.trim();
    if text.is_empty() {
        return Ok(at);
    }
    let date = time::Date::parse(text, format_description!("[year]-[month]-[day]"))
        .map_err(|_| ApiError::Invalid(format!("{text:?} is not a date like 2026-12-24")))?;
    let start = date.midnight().assume_utc().unix_timestamp();
    let day = if end { start + 86_399 } else { start };
    // An older moment than the date beside it is left over from another date.
    Ok(Some(
        at.filter(|at| (at - day).abs() <= WIDEST).unwrap_or(day),
    ))
}

pub fn text(value: &Option<String>) -> Option<String> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// `path` with the non-empty `pairs` as its query.
pub fn link(path: &str, pairs: &[(&str, &str)]) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in pairs.iter().filter(|(_, value)| !value.is_empty()) {
        query.append_pair(name, value);
    }
    match query.finish() {
        empty if empty.is_empty() => path.to_string(),
        query => format!("{path}?{query}"),
    }
}

/// Tenant names by id, for showing instead of the id.
pub struct Names(std::collections::HashMap<String, String>);

impl Names {
    pub fn of(&self, id: &str) -> String {
        self.0.get(id).cloned().unwrap_or_else(|| id.to_string())
    }
}

pub async fn names(state: &AppState, actor: &Actor) -> Result<Names, ApiError> {
    let tenants = super::tenants::all(state, actor.scope.clone()).await?;
    let pairs = tenants.into_iter().map(|tenant| (tenant.id, tenant.name));
    Ok(Names(pairs.collect()))
}

/// A quarantine queue in words. Policy authors can make up others.
pub fn queue_label(queue: &str) -> String {
    match currawong_core::config::canonical_queue(queue).as_str() {
        "bec" => "Impersonation".into(),
        "dlp" => "Sensitive data".into(),
        "pspf" => "Protective marking".into(),
        "url-rewrite" => "Links not checked".into(),
        other => {
            let words = other.replace('-', " ");
            let mut chars = words.chars();
            chars.next().map_or_else(String::new, |first| {
                first.to_uppercase().collect::<String>() + chars.as_str()
            })
        }
    }
}

/// Tenants to choose from, for people who manage more than one.
pub async fn tenant_choices(
    state: &AppState,
    actor: &Actor,
) -> Result<Vec<currawong_store::Tenant>, ApiError> {
    let tenants = super::tenants::all(state, actor.scope.clone()).await?;
    Ok(if tenants.len() > 1 || actor.tenant_id.is_none() {
        tenants
    } else {
        Vec::new()
    })
}

// ------------------------------------------------------------------ assets

/// Files built into the binary. The names in the pages carry the version, so
/// they can be cached for good.
pub async fn asset(Path(name): Path<String>) -> Response {
    let (kind, body): (&str, &'static [u8]) = match name.as_str() {
        "app.css" => (
            "text/css; charset=utf-8",
            include_bytes!("../../../static/app.css"),
        ),
        "app.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("../../../static/app.js"),
        ),
        "htmx.min.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("../../../static/htmx.min.js"),
        ),
        "mark.svg" => ("image/svg+xml", include_bytes!("../../../static/mark.svg")),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(kind)),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=86400"),
            ),
        ],
        body,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_read_well() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1_234_567), "1,234,567");
        assert_eq!(when(1_798_070_400).text, "24 Dec 2026 00:00 UTC");
        assert_eq!(day("2026-12-24", "", false).unwrap(), Some(1_798_070_400));
        assert_eq!(day("2026-12-24", "", true).unwrap(), Some(1_798_156_799));
        // Sydney is 11 hours ahead in December.
        let sydney = 1_798_070_400 - 11 * 3600;
        let at = sydney.to_string();
        assert_eq!(day("2026-12-24", &at, false).unwrap(), Some(sydney));
        assert_eq!(day("2026-12-26", &at, false).unwrap(), Some(1_798_243_200));
        assert_eq!(day("", &at, false).unwrap(), Some(sydney));
        assert_eq!(day(" ", "", false).unwrap(), None);
        assert!(day("24/12/2026", "", false).is_err());
        assert_eq!(link("/x", &[("a", ""), ("b", "1 &2")]), "/x?b=1+%262");
        assert_eq!(segment("a b/c"), "a%20b%2Fc");
    }
}
