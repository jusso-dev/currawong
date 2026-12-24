//! The signed-in person: profile and API tokens. Passwords and
//! authenticators are managed in the UI (`ui::account`).
use crate::{
    auth::{users::ApiToken, Actor},
    error::ApiError,
    openapi::Errors,
    state::AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

const MAX_TOKENS: usize = 20;
const MAX_DAYS: u32 = 366;

#[derive(Serialize, ToSchema)]
pub struct Me {
    pub email: String,
    pub name: String,
    /// `platform_admin`, `msp_admin`, `tenant_admin`, `auditor` or `end_user`.
    pub role: String,
    pub tenant_id: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct NewToken {
    /// What the token is for.
    pub name: String,
    /// The token can read what you can, and change nothing.
    #[serde(default)]
    pub read_only: bool,
    /// Days until it expires, at most 366.
    pub days: u32,
}

#[derive(Serialize, ToSchema)]
pub struct CreatedToken {
    #[serde(flatten)]
    pub record: ApiToken,
    /// Shown once. Only its digest is stored.
    pub token: String,
}

/// Who am I
#[utoipa::path(get, path = "/api/v1/me", tag = "account",
    responses((status = 200, description = "The caller", body = Me), Errors))]
pub async fn me(actor: Actor) -> Json<Me> {
    Json(Me {
        email: actor.email,
        name: actor.name,
        role: actor.role.as_str().into(),
        tenant_id: actor.tenant_id,
    })
}

/// List my API tokens
#[utoipa::path(get, path = "/api/v1/me/tokens", tag = "account",
    responses((status = 200, description = "Your tokens, newest first", body = Vec<ApiToken>), Errors))]
pub async fn list_tokens(
    State(state): State<AppState>,
    actor: Actor,
) -> Result<Json<Vec<ApiToken>>, ApiError> {
    state
        .run(move |s| Ok(s.users.tokens(&actor.user_id)?))
        .await
        .map(Json)
}

/// Create an API token
///
/// The token acts as you, or as an auditor when it is read only. A token
/// cannot create another token.
#[utoipa::path(post, path = "/api/v1/me/tokens", tag = "account", request_body = NewToken,
    responses((status = 201, description = "The token, shown once", body = CreatedToken), Errors))]
pub async fn create_token(
    State(state): State<AppState>,
    actor: Actor,
    Json(new): Json<NewToken>,
) -> Result<(StatusCode, Json<CreatedToken>), ApiError> {
    make_token(&state, &actor, new)
        .await
        .map(|made| (StatusCode::CREATED, Json(made)))
}

pub async fn make_token(
    state: &AppState,
    actor: &Actor,
    new: NewToken,
) -> Result<CreatedToken, ApiError> {
    // Only a browser session has a form token. A stolen API token must not
    // be able to outlive its own expiry.
    if actor.csrf.is_empty() {
        return Err(ApiError::Forbidden);
    }
    let name = new.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(ApiError::Invalid(
            "a token name is 1 to 80 characters".into(),
        ));
    }
    if !(1..=MAX_DAYS).contains(&new.days) {
        return Err(ApiError::Invalid(format!(
            "a token lasts 1 to {MAX_DAYS} days"
        )));
    }
    state
        .audit(
            actor,
            actor.tenant_id.as_deref(),
            "token.create",
            &actor.email,
            serde_json::json!({ "name": name, "read_only": new.read_only, "days": new.days }),
        )
        .await?;
    let id = actor.user_id.clone();
    state
        .run(move |s| {
            if s.users.tokens(&id)?.len() >= MAX_TOKENS {
                return Err(ApiError::Conflict(format!(
                    "you have {MAX_TOKENS} tokens: revoke one first"
                )));
            }
            let user = s.users.get(&id)?.ok_or(ApiError::NotFound)?;
            let (record, token) = s
                .users
                .create_token(&user, &name, new.read_only, new.days)?;
            Ok(CreatedToken { record, token })
        })
        .await
}

/// Revoke an API token
#[utoipa::path(delete, path = "/api/v1/me/tokens/{id}", tag = "account",
    params(("id" = String, Path, description = "Token id")),
    responses((status = 204, description = "Revoked"), Errors))]
pub async fn revoke_token(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    drop_token(&state, &actor, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn drop_token(state: &AppState, actor: &Actor, id: String) -> Result<(), ApiError> {
    let user = actor.user_id.clone();
    let target = id.clone();
    if !state
        .run(move |s| Ok(s.users.revoke_token(&user, &id)?))
        .await?
    {
        return Err(ApiError::NotFound);
    }
    let tenant = actor.tenant_id.as_deref();
    state
        .audit(
            actor,
            tenant,
            "token.revoke",
            &target,
            serde_json::Value::Null,
        )
        .await
}
