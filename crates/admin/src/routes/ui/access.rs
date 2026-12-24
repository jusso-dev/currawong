//! Users, the audit log, settings and the signed-in person's own account.
use super::{
    back_to, day, link, names, page, segment, tenant_choices, text, when, Ctx, For, Names, Page,
    When,
};
use crate::{
    auth::{can_manage, users::User, Actor, SessionToken},
    error::ApiError,
    rbac::{self, Permission},
    routes::{account, audit, settings, ui::sign_in::new_password, users},
    state::AppState,
};
use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Extension, Form,
};
use currawong_quarantine::Role;
use currawong_store::Tenant;
use serde::Deserialize;

struct RoleChoice {
    value: &'static str,
    label: &'static str,
}

/// Roles `actor` can hand out in at least one tenant they manage.
fn role_choices(actor: &Actor) -> Vec<RoleChoice> {
    let tenant = actor.tenant_id.as_deref();
    [
        Role::EndUser,
        Role::Auditor,
        Role::TenantAdmin,
        Role::MspAdmin,
        Role::PlatformAdmin,
    ]
    .into_iter()
    .filter(|role| can_manage(actor, *role, tenant))
    .map(|role| RoleChoice {
        value: role.as_str(),
        label: rbac::label(role),
    })
    .collect()
}

struct UserLine {
    user: User,
    href: String,
    role: &'static str,
    /// Its name.
    tenant: String,
    seen: Option<When>,
}

fn user_line(user: User, names: &Names) -> UserLine {
    UserLine {
        href: format!("/users/{}", segment(&user.id)),
        role: rbac::label(user.role),
        tenant: names.of(user.tenant_id.as_deref().unwrap_or_default()),
        seen: user.last_login_at.map(when),
        user,
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct At {
    pub tenant: String,
    pub done: Option<String>,
}

#[derive(Template)]
#[template(path = "ui/users.html")]
struct UsersPage {
    ctx: Ctx,
    rows: Vec<UserLine>,
    tenants: Vec<Tenant>,
    roles: Vec<RoleChoice>,
    can_write: bool,
    platform: bool,
}

pub async fn users(State(state): State<AppState>, actor: Actor, Query(at): Query<At>) -> Page {
    let scope = actor.narrow(text(&Some(at.tenant)).as_deref()).on(&actor)?;
    let rows = users::all(&state, scope).await.on(&actor)?;
    let names = names(&state, &actor).await.on(&actor)?;
    Ok(page(&UsersPage {
        ctx: Ctx::new(&actor, "Users", "/users").done(at.done.as_deref()),
        rows: rows
            .into_iter()
            .map(|user| user_line(user, &names))
            .collect(),
        tenants: tenant_choices(&state, &actor).await.on(&actor)?,
        roles: role_choices(&actor),
        can_write: actor.can(Permission::UsersWrite),
        platform: actor.role == Role::PlatformAdmin,
    }))
}

/// A one-time password or API token, shown on this page only.
#[derive(Template)]
#[template(path = "ui/secret.html")]
struct SecretPage {
    ctx: Ctx,
    what: &'static str,
    who: String,
    secret: String,
    advice: &'static str,
    back: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct UserForm {
    email: String,
    name: String,
    role: String,
    tenant_id: String,
    sso_only: Option<String>,
}

pub async fn add_user(
    State(state): State<AppState>,
    actor: Actor,
    Form(form): Form<UserForm>,
) -> Page {
    let new = users::CreateUser {
        email: form.email,
        name: form.name,
        tenant_id: text(&Some(form.tenant_id)).or(actor.tenant_id.clone()),
        role: form.role,
        sso_only: form.sso_only.is_some(),
    };
    let made = users::add(&state, &actor, new).await.on(&actor)?;
    let Some(secret) = made.one_time_password else {
        return Ok(back_to("/users", "added"));
    };
    Ok(page(&SecretPage {
        ctx: Ctx::new(&actor, "User added", "/users"),
        what: "One-time password",
        who: made.user.email,
        secret,
        advice: "Give it to them in person or by phone, not by email. They choose their own password and set up an authenticator app when they first sign in.",
        back: "/users".into(),
    }))
}

#[derive(Template)]
#[template(path = "ui/user.html")]
struct UserPage {
    ctx: Ctx,
    line: UserLine,
    tenants: Vec<Tenant>,
    roles: Vec<RoleChoice>,
    can_write: bool,
    own: bool,
    created: When,
}

pub async fn user(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Query(at): Query<At>,
) -> Page {
    let user = users::one(&state, &actor, id).await.on(&actor)?;
    let names = names(&state, &actor).await.on(&actor)?;
    Ok(page(&UserPage {
        ctx: Ctx::new(&actor, user.email.clone(), "/users").done(at.done.as_deref()),
        tenants: tenant_choices(&state, &actor).await.on(&actor)?,
        roles: role_choices(&actor),
        can_write: can_manage(&actor, user.role, user.tenant_id.as_deref()),
        own: user.id == actor.user_id,
        created: when(user.created_at),
        line: user_line(user, &names),
    }))
}

pub async fn save_user(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Form(form): Form<UserForm>,
) -> Page {
    // The form for your own account shows only the name.
    let own = id == actor.user_id;
    let update = users::UpdateUser {
        name: Some(form.name),
        role: (!own).then_some(form.role),
        // The field is hidden from people with one tenant.
        tenant_id: (!own && (actor.tenant_id.is_none() || !form.tenant_id.is_empty()))
            .then_some(form.tenant_id),
        disabled: None,
    };
    users::change(&state, &actor, id.clone(), update)
        .await
        .on(&actor)?;
    Ok(back_to(&format!("/users/{}", segment(&id)), "saved"))
}

#[derive(Deserialize)]
pub struct SwitchForm {
    /// Present to switch off, absent to switch on again.
    #[serde(default)]
    pub off: Option<String>,
}

pub async fn disable_user(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Form(form): Form<SwitchForm>,
) -> Page {
    let update = users::UpdateUser {
        disabled: Some(form.off.is_some()),
        ..users::UpdateUser::default()
    };
    users::change(&state, &actor, id.clone(), update)
        .await
        .on(&actor)?;
    Ok(back_to(&format!("/users/{}", segment(&id)), "saved"))
}

pub async fn reset_user(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
) -> Page {
    let made = users::start_over(&state, &actor, id.clone())
        .await
        .on(&actor)?;
    Ok(page(&SecretPage {
        ctx: Ctx::new(&actor, "Sign-in reset", "/users"),
        what: "One-time password",
        who: made.user.email,
        secret: made.one_time_password.unwrap_or_default(),
        advice: "Their old password, authenticator and sessions no longer work. Give them this in person or by phone, not by email.",
        back: format!("/users/{}", segment(&id)),
    }))
}

pub async fn delete_user(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
) -> Page {
    users::erase(&state, &actor, id).await.on(&actor)?;
    Ok(back_to("/users", "deleted"))
}

// ------------------------------------------------------------------- audit

#[derive(Default, Clone, Deserialize)]
#[serde(default)]
pub struct AuditSearch {
    pub actor: String,
    pub action: String,
    pub since: String,
    pub until: String,
    pub since_at: String,
    pub until_at: String,
    pub before: String,
    /// Check the chain as well.
    pub check: Option<String>,
}

struct AuditLine {
    id: i64,
    at: When,
    actor: String,
    tenant: String,
    words: String,
    action: String,
    target: String,
    details: String,
}

#[derive(Template)]
#[template(path = "ui/audit.html")]
struct AuditPage {
    ctx: Ctx,
    search: AuditSearch,
    rows: Vec<AuditLine>,
    next: Option<String>,
    can_check: bool,
    chain: Option<audit::ChainReport>,
}

const AUDIT_PAGE: usize = 50;

pub async fn audit(
    State(state): State<AppState>,
    actor: Actor,
    Query(search): Query<AuditSearch>,
) -> Page {
    let filter = audit::Filter {
        actor: Some(search.actor.trim().to_lowercase()),
        action: Some(search.action.trim().to_string()),
        since: day(&search.since, &search.since_at, false).on(&actor)?,
        until: day(&search.until, &search.until_at, true).on(&actor)?,
        before: search.before.parse().ok(),
        limit: Some(AUDIT_PAGE),
        ..audit::Filter::default()
    };
    let (scope, query) = (actor.scope.clone(), filter.query());
    let rows = state
        .run(move |s| Ok(s.store.audit.list(&scope, &query)?))
        .await
        .on(&actor)?;
    let names = names(&state, &actor).await.on(&actor)?;
    let can_check = actor.can(Permission::PlatformRead);
    let chain = if can_check && search.check.is_some() {
        Some(audit::check(&state).await.on(&actor)?)
    } else {
        None
    };
    let next = (rows.len() == AUDIT_PAGE)
        .then(|| rows.last())
        .flatten()
        .map(|row| {
            link(
                "/audit",
                &[
                    ("actor", &search.actor),
                    ("action", &search.action),
                    ("since", &search.since),
                    ("until", &search.until),
                    ("since_at", &search.since_at),
                    ("until_at", &search.until_at),
                    ("before", &row.id.to_string()),
                ],
            )
        });
    Ok(page(&AuditPage {
        ctx: Ctx::new(&actor, "Audit log", "/audit"),
        search,
        rows: rows
            .into_iter()
            .map(|row| AuditLine {
                id: row.id,
                at: when(row.ts),
                actor: row.entry.actor,
                tenant: names.of(&row.entry.tenant_id.unwrap_or_default()),
                words: super::action_text(&row.entry.action),
                action: row.entry.action,
                target: row.entry.target,
                details: if row.entry.details.is_null() {
                    String::new()
                } else {
                    serde_json::to_string_pretty(&row.entry.details).unwrap_or_default()
                },
            })
            .collect(),
        next,
        can_check,
        chain,
    }))
}

// ---------------------------------------------------------------- settings

#[derive(Template)]
#[template(path = "ui/settings.html")]
struct SettingsPage {
    ctx: Ctx,
    version: String,
    hostname: String,
    sections: Vec<(String, String)>,
}

pub async fn settings(State(state): State<AppState>, actor: Actor) -> Page {
    let settings = settings::effective(&state).on(&actor)?;
    let sections = settings
        .config
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, value)| {
            (
                name.clone(),
                serde_json::to_string_pretty(value).unwrap_or_default(),
            )
        })
        .collect();
    Ok(page(&SettingsPage {
        ctx: Ctx::new(&actor, "Settings", "/settings"),
        version: settings.version,
        hostname: settings.hostname,
        sections,
    }))
}

// ----------------------------------------------------------------- account

struct TokenLine {
    id: String,
    name: String,
    read_only: bool,
    expires: When,
    used: Option<When>,
}

#[derive(Template)]
#[template(path = "ui/account.html")]
struct AccountPage {
    ctx: Ctx,
    name: String,
    has_password: bool,
    tokens: Vec<TokenLine>,
    error: Option<String>,
}

async fn account_page(
    state: &AppState,
    actor: &Actor,
    done: Option<&str>,
    error: Option<ApiError>,
) -> Page {
    let id = actor.user_id.clone();
    let (user, tokens) = state
        .run(move |s| {
            let user = s.users.get(&id)?.ok_or(ApiError::NotFound)?;
            Ok((user, s.users.tokens(&id)?))
        })
        .await
        .on(actor)?;
    let status = error.as_ref().map_or(StatusCode::OK, ApiError::status);
    Ok(super::with_status(
        status,
        &AccountPage {
            ctx: Ctx::new(actor, "Account", "/account").done(done),
            name: user.name,
            has_password: user.has_password,
            tokens: tokens
                .into_iter()
                .map(|token| TokenLine {
                    id: token.id,
                    name: token.name,
                    read_only: token.read_only,
                    expires: when(token.expires_at),
                    used: token.last_used_at.map(when),
                })
                .collect(),
            error: error.map(|err| err.message()),
        },
    ))
}

pub async fn account(State(state): State<AppState>, actor: Actor, Query(at): Query<At>) -> Page {
    account_page(&state, &actor, at.done.as_deref(), None).await
}

#[derive(Deserialize)]
pub struct PasswordForm {
    current: String,
    password: String,
    again: String,
}

pub async fn change_password(
    State(state): State<AppState>,
    actor: Actor,
    token: Option<Extension<SessionToken>>,
    Form(form): Form<PasswordForm>,
) -> Page {
    if let Err(err) = new_password(&form.password, &form.again, &actor.email) {
        return account_page(&state, &actor, None, Some(ApiError::Invalid(err))).await;
    }
    // A borrowed session must not be a way to guess the password.
    let local = std::net::IpAddr::from([0, 0, 0, 0]);
    if state.throttle.locked(local, &actor.email) {
        return account_page(&state, &actor, None, Some(ApiError::TooManyRequests)).await;
    }
    let (id, current, chosen) = (actor.user_id.clone(), form.current, form.password);
    let changed = state
        .run_slow(move |s| {
            let user = s.users.get(&id)?.ok_or(ApiError::NotFound)?;
            if !s.users.check_own_password(&user, &current)? {
                return Ok(None);
            }
            s.users.set_password(&id, &chosen, false)?;
            // Every session has ended; carry on in a new one.
            Ok(Some(
                s.users
                    .start_session(&user, crate::auth::users::Stage::Full)?,
            ))
        })
        .await
        .on(&actor)?;
    let Some(fresh) = changed.filter(|_| token.is_some()) else {
        state.throttle.failed(local, &actor.email);
        let err = ApiError::Invalid("your current password is not right".into());
        return account_page(&state, &actor, None, Some(err)).await;
    };
    state
        .audit(
            &actor,
            actor.tenant_id.as_deref(),
            "user.password",
            &actor.email,
            serde_json::Value::Null,
        )
        .await
        .on(&actor)?;
    let cookie = crate::auth::set_cookie(crate::auth::SESSION_COOKIE, &fresh, None);
    let headers = axum::response::AppendHeaders([(axum::http::header::SET_COOKIE, cookie)]);
    Ok(axum::response::IntoResponse::into_response((
        headers,
        back_to("/account", "password"),
    )))
}

#[derive(Deserialize)]
pub struct TokenForm {
    name: String,
    days: u32,
    #[serde(default)]
    read_only: Option<String>,
}

pub async fn add_token(
    State(state): State<AppState>,
    actor: Actor,
    Form(form): Form<TokenForm>,
) -> Page {
    let new = account::NewToken {
        name: form.name,
        read_only: form.read_only.is_some(),
        days: form.days,
    };
    let made = account::make_token(&state, &actor, new).await.on(&actor)?;
    Ok(page(&SecretPage {
        ctx: Ctx::new(&actor, "API token", "/account"),
        what: "API token",
        who: made.record.name,
        secret: made.token,
        advice: "Send it as Authorization: Bearer. Keep it in a secret store: anyone who has it can act as you until it expires or you revoke it.",
        back: "/account".into(),
    }))
}

pub async fn revoke_token(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
) -> Page {
    account::drop_token(&state, &actor, id).await.on(&actor)?;
    Ok(back_to("/account", "revoked"))
}
