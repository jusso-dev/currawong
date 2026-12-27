//! Logins that mail servers, devices and applications send mail out with
//! (SMTP AUTH). They cannot sign in here: those are `users`.
use super::users::one_time_password;
use crate::{
    auth::{
        users::{normalise_email, valid_email},
        Actor,
    },
    error::ApiError,
    openapi::Errors,
    state::AppState,
    tenant::TenantScope,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use currawong_smtp::relay::{Relay, RelayLogin, Senders};
use currawong_store::Scope;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SmtpLogin {
    pub tenant_id: String,
    pub username: String,
    /// It may send as any address in the tenant's domains.
    pub any_sender: bool,
    /// Otherwise, every address it may send as.
    pub send_as: Vec<String>,
    /// Refused after ten wrong passwords, for 15 minutes from the first or
    /// until it gets a new password. The address they came from is locked for
    /// the 15 minutes whatever happens.
    pub locked: bool,
}

#[derive(Deserialize, ToSchema)]
pub struct CreateSmtpLogin {
    /// Left out for the caller's own tenant.
    pub tenant_id: Option<String>,
    /// An email address, or a plain name.
    pub username: String,
    /// Addresses it may send as. Its own is included when the user name is one.
    #[serde(default)]
    pub send_as: Vec<String>,
    /// For a mail server: it may send as any address in the tenant's domains.
    #[serde(default)]
    pub any_sender: bool,
}

#[derive(Serialize, ToSchema)]
pub struct SmtpLoginWithPassword {
    #[serde(flatten)]
    pub login: SmtpLogin,
    /// Shown once.
    pub password: String,
}

/// The login somebody asks for, or why it is not one. The gateway refuses mail
/// from a domain that the tenant does not own, so a login that could only ever
/// be refused is a mistake to point out now.
pub fn prepare(
    relay: &Relay,
    tenant_id: &str,
    username: &str,
    send_as: &[String],
    any_sender: bool,
) -> Result<RelayLogin, String> {
    let username = checked_username(username)?;
    let login = |senders| RelayLogin {
        tenant_id: tenant_id.into(),
        username: username.clone(),
        senders,
    };
    if any_sender {
        if !send_as.is_empty() {
            return Err("either list addresses or let it send from any address, not both".into());
        }
        return Ok(login(Senders::Domains));
    }
    let own = username.contains('@').then(|| username.clone());
    let mut listed: Vec<String> = own.into_iter().collect();
    for address in send_as.iter().map(|one| normalise_email(one)) {
        if !listed.contains(&address) {
            listed.push(address);
        }
    }
    if listed.is_empty() {
        return Err(format!(
            "say which addresses {username} may send from, or let it send from any address"
        ));
    }
    for address in &listed {
        if !valid_email(address) {
            return Err(format!("{address:?} is not an email address"));
        }
        let domain = address.rsplit('@').next().unwrap_or_default();
        if !relay.owns_domain(tenant_id, domain) {
            return Err(format!(
                "{domain} is not an active domain of this tenant: add, verify and activate it first"
            ));
        }
    }
    Ok(login(Senders::Listed(listed)))
}

fn checked_username(username: &str) -> Result<String, String> {
    let username = username.trim();
    if username.contains('@') {
        let address = normalise_email(username);
        return if valid_email(&address) {
            Ok(address)
        } else {
            Err(format!("{username:?} is not an email address"))
        };
    }
    let ok = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    if username.is_empty() || username.len() > 64 || !username.chars().all(ok) {
        return Err(
            "a user name is an email address, or up to 64 letters, digits, dots, hyphens and \
             underscores"
                .into(),
        );
    }
    Ok(username.into())
}

fn shown(relay: &Relay, login: RelayLogin) -> SmtpLogin {
    let (any_sender, send_as) = match login.senders {
        Senders::Listed(addresses) => (false, addresses),
        _ => (true, Vec::new()),
    };
    SmtpLogin {
        locked: relay.username_locked(&login.username),
        tenant_id: login.tenant_id,
        username: login.username,
        any_sender,
        send_as,
    }
}

pub async fn all(state: &AppState, scope: Scope) -> Result<Vec<SmtpLogin>, ApiError> {
    state
        .run(move |s| {
            let logins = s.relay.logins().map_err(ApiError::internal)?;
            Ok(logins
                .into_iter()
                .filter(|login| scope.allows(Some(&login.tenant_id)))
                .map(|login| shown(&s.relay, login))
                .collect())
        })
        .await
}

/// A login the caller may see.
async fn one(state: &AppState, actor: &Actor, username: String) -> Result<RelayLogin, ApiError> {
    let scope = actor.scope.clone();
    state
        .run(move |s| {
            s.relay
                .find_login(&username)
                .map_err(ApiError::internal)?
                .filter(|login| scope.allows(Some(&login.tenant_id)))
                .ok_or(ApiError::NotFound)
        })
        .await
}

pub async fn add(
    state: &AppState,
    actor: &Actor,
    new: CreateSmtpLogin,
) -> Result<SmtpLoginWithPassword, ApiError> {
    let tenant = actor.target(new.tenant_id.as_deref())?;
    let login = state
        .run(move |s| {
            s.store.tenants.get(&tenant)?;
            let login = prepare(
                &s.relay,
                &tenant,
                &new.username,
                &new.send_as,
                new.any_sender,
            )
            .map_err(ApiError::Invalid)?;
            match s.relay.find_login(&login.username) {
                Ok(None) => Ok(login),
                Ok(Some(_)) => Err(taken(&login.username)),
                Err(err) => Err(ApiError::internal(err)),
            }
        })
        .await?;
    let details = serde_json::json!({
        "send_as": match &login.senders {
            Senders::Listed(addresses) => addresses.join(", "),
            _ => "any address".into(),
        },
    });
    state
        .audit(
            actor,
            Some(&login.tenant_id),
            "smtp_login.create",
            &login.username,
            details,
        )
        .await?;
    let password = one_time_password();
    let given = password.clone();
    let login = state
        .run_slow(move |s| {
            if !s
                .relay
                .add_login(&login, &given)
                .map_err(ApiError::internal)?
            {
                return Err(taken(&login.username));
            }
            Ok(shown(&s.relay, login))
        })
        .await?;
    Ok(SmtpLoginWithPassword { login, password })
}

/// User names are shared by every tenant on the gateway. It may be one that
/// the caller cannot see, so it is not said whose it is.
fn taken(username: &str) -> ApiError {
    ApiError::Conflict(format!(
        "{username} is in use on this gateway: choose another user name"
    ))
}

/// The old password stops working, and a lock-out ends.
pub async fn new_password(
    state: &AppState,
    actor: &Actor,
    username: String,
) -> Result<SmtpLoginWithPassword, ApiError> {
    let login = one(state, actor, username).await?;
    state
        .audit(
            actor,
            Some(&login.tenant_id),
            "smtp_login.reset",
            &login.username,
            serde_json::Value::Null,
        )
        .await?;
    let password = one_time_password();
    let given = password.clone();
    let login = state
        .run_slow(move |s| {
            s.relay
                .set_password(&login.username, &given)
                .map_err(ApiError::internal)?;
            s.relay.unlock(&login.username);
            Ok(shown(&s.relay, login))
        })
        .await?;
    Ok(SmtpLoginWithPassword { login, password })
}

pub async fn erase(state: &AppState, actor: &Actor, username: String) -> Result<(), ApiError> {
    let login = one(state, actor, username).await?;
    state
        .audit(
            actor,
            Some(&login.tenant_id),
            "smtp_login.remove",
            &login.username,
            serde_json::Value::Null,
        )
        .await?;
    state
        .run(move |s| {
            s.relay
                .remove_login(&login.username)
                .map_err(ApiError::internal)
        })
        .await
}

/// List SMTP logins
#[utoipa::path(get, path = "/api/v1/smtp-logins", tag = "smtp-logins",
    params(("tenant" = Option<String>, Query, description = "Only this tenant")),
    responses((status = 200, description = "Logins the caller may see", body = Vec<SmtpLogin>), Errors))]
pub async fn list(
    State(state): State<AppState>,
    TenantScope(scope): TenantScope,
) -> Result<Json<Vec<SmtpLogin>>, ApiError> {
    all(&state, scope).await.map(Json)
}

/// Create an SMTP login
///
/// It works at once, on the submission ports.
#[utoipa::path(post, path = "/api/v1/smtp-logins", tag = "smtp-logins", request_body = CreateSmtpLogin,
    responses((status = 201, description = "Created", body = SmtpLoginWithPassword), Errors))]
pub async fn create(
    State(state): State<AppState>,
    actor: Actor,
    Json(new): Json<CreateSmtpLogin>,
) -> Result<(StatusCode, Json<SmtpLoginWithPassword>), ApiError> {
    let made = add(&state, &actor, new).await?;
    Ok((StatusCode::CREATED, Json(made)))
}

/// Give an SMTP login a new password
///
/// The old one stops working, and a lock-out ends.
#[utoipa::path(post, path = "/api/v1/smtp-logins/{username}/reset", tag = "smtp-logins",
    params(("username" = String, Path, description = "User name")),
    responses((status = 200, description = "The new password", body = SmtpLoginWithPassword), Errors))]
pub async fn reset(
    State(state): State<AppState>,
    actor: Actor,
    Path(username): Path<String>,
) -> Result<Json<SmtpLoginWithPassword>, ApiError> {
    new_password(&state, &actor, username).await.map(Json)
}

/// Remove an SMTP login
#[utoipa::path(delete, path = "/api/v1/smtp-logins/{username}", tag = "smtp-logins",
    params(("username" = String, Path, description = "User name")),
    responses((status = 204, description = "Removed"), Errors))]
pub async fn delete(
    State(state): State<AppState>,
    actor: Actor,
    Path(username): Path<String>,
) -> Result<StatusCode, ApiError> {
    erase(&state, &actor, username).await?;
    Ok(StatusCode::NO_CONTENT)
}
