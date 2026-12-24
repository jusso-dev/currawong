//! People who can sign in. Nobody can create, change or reset an account
//! that holds more than they do.
use crate::{
    auth::{
        can_manage,
        users::{normalise_email, valid_email, NewUser, User},
        Actor,
    },
    error::ApiError,
    openapi::Errors,
    rbac::parse_role,
    state::AppState,
    tenant::TenantScope,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use currawong_quarantine::Role;
use currawong_store::{Scope, TenantKind};
use rand::Rng;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Deserialize, ToSchema)]
pub struct CreateUser {
    pub email: String,
    pub name: String,
    /// `platform_admin`, `msp_admin`, `tenant_admin`, `auditor` or `end_user`.
    pub role: String,
    /// Required for every role but `platform_admin` and a platform auditor.
    pub tenant_id: Option<String>,
    /// Single sign-on only: no password is made.
    #[serde(default)]
    pub sso_only: bool,
}

/// Fields that are left out stay as they are.
#[derive(Default, Deserialize, ToSchema)]
pub struct UpdateUser {
    pub name: Option<String>,
    pub role: Option<String>,
    pub tenant_id: Option<String>,
    pub disabled: Option<bool>,
}

#[derive(Serialize, ToSchema)]
pub struct UserWithPassword {
    #[serde(flatten)]
    pub user: User,
    /// Shown once. It must be changed at the first sign-in.
    pub one_time_password: Option<String>,
}

/// About 95 bits, in groups that can be read out over the phone.
pub fn one_time_password() -> String {
    // No 0, 1, i, l or o.
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut rng = rand::rngs::OsRng;
    let groups: Vec<String> = (0..4)
        .map(|_| {
            (0..5)
                .map(|_| char::from(ALPHABET[rng.gen_range(0..ALPHABET.len())]))
                .collect()
        })
        .collect();
    groups.join("-")
}

/// A role and the tenant it needs.
fn check_place(state: &AppState, role: Role, tenant: Option<&str>) -> Result<(), ApiError> {
    let invalid = |text: &str| Err(ApiError::Invalid(text.into()));
    match (role, tenant) {
        (Role::PlatformAdmin, Some(_)) => {
            return invalid("a platform administrator belongs to no tenant")
        }
        (Role::PlatformAdmin | Role::Auditor, None) => return Ok(()),
        (_, None) => return invalid("choose the tenant this person belongs to"),
        _ => {}
    }
    let kind = state
        .store
        .tenants
        .get(tenant.unwrap_or_default())
        .map_err(|_| ApiError::Invalid("no such tenant".into()))?
        .kind;
    if role == Role::MspAdmin && kind != TenantKind::Msp {
        return invalid("an MSP administrator must belong to an MSP");
    }
    Ok(())
}

pub fn role_from(text: &str) -> Result<Role, ApiError> {
    parse_role(text).ok_or_else(|| ApiError::Invalid(format!("{text:?} is not a role")))
}

pub async fn all(state: &AppState, scope: Scope) -> Result<Vec<User>, ApiError> {
    state.run(move |s| Ok(s.users.list(&scope)?)).await
}

/// A user the caller may see.
pub async fn one(state: &AppState, actor: &Actor, id: String) -> Result<User, ApiError> {
    let scope = actor.scope.clone();
    state
        .run(move |s| {
            s.users
                .get(&id)?
                .filter(|user| scope.allows(user.tenant_id.as_deref()))
                .ok_or(ApiError::NotFound)
        })
        .await
}

/// The account may be in a tenant the caller cannot see, so it is not said
/// that there is one.
fn address_taken(email: &str) -> ApiError {
    ApiError::Conflict(format!(
        "{email} cannot be used for a new account. If the person has one already, ask whoever runs the gateway"
    ))
}

pub async fn add(
    state: &AppState,
    actor: &Actor,
    new: CreateUser,
) -> Result<UserWithPassword, ApiError> {
    let role = role_from(&new.role)?;
    let email = normalise_email(&new.email);
    if !valid_email(&email) {
        return Err(ApiError::Invalid(format!(
            "{email:?} is not an email address"
        )));
    }
    let name = checked_name(&new.name)?;
    let tenant_id = new.tenant_id.filter(|id| !id.trim().is_empty());
    if !can_manage(actor, role, tenant_id.as_deref()) {
        return Err(ApiError::Forbidden);
    }
    let password = (!new.sso_only).then(one_time_password);
    {
        let tenant = tenant_id.clone();
        let taken = email.clone();
        state
            .run(move |s| {
                check_place(s, role, tenant.as_deref())?;
                match s.users.by_email(&taken)? {
                    Some(_) => Err(address_taken(&taken)),
                    None => Ok(()),
                }
            })
            .await?;
    }
    state
        .audit(
            actor,
            tenant_id.as_deref(),
            "user.create",
            &email,
            serde_json::json!({ "role": role.as_str(), "sso_only": new.sso_only }),
        )
        .await?;
    let made = {
        let password = password.clone();
        let user = NewUser {
            email: email.clone(),
            name,
            role,
            tenant_id,
        };
        state
            .run_slow(move |s| Ok(s.users.create(&user, password.as_deref())?))
            .await?
    };
    let user = made.ok_or_else(|| address_taken(&email))?;
    Ok(UserWithPassword {
        user,
        one_time_password: password,
    })
}

pub async fn change(
    state: &AppState,
    actor: &Actor,
    id: String,
    update: UpdateUser,
) -> Result<User, ApiError> {
    let before = one(state, actor, id).await?;
    let mut after = before.clone();
    if let Some(name) = &update.name {
        after.name = checked_name(name)?;
    }
    if let Some(role) = &update.role {
        after.role = role_from(role)?;
    }
    if let Some(tenant) = update.tenant_id {
        after.tenant_id = Some(tenant).filter(|id| !id.trim().is_empty());
    }
    if let Some(disabled) = update.disabled {
        after.disabled = disabled;
    }
    // Both what they are and what they would become.
    if !can_manage(actor, before.role, before.tenant_id.as_deref())
        || !can_manage(actor, after.role, after.tenant_id.as_deref())
    {
        return Err(ApiError::Forbidden);
    }
    let access = |user: &User| (user.role, user.tenant_id.clone(), user.disabled);
    if before.id == actor.user_id && access(&before) != access(&after) {
        return Err(ApiError::Conflict(
            "you cannot change your own role, tenant or access. Ask another administrator".into(),
        ));
    }
    {
        let (role, tenant) = (after.role, after.tenant_id.clone());
        state
            .run(move |s| check_place(s, role, tenant.as_deref()))
            .await?;
    }
    state
        .audit(
            actor,
            after.tenant_id.as_deref(),
            "user.update",
            &after.email,
            serde_json::json!({
                "from": { "role": before.role.as_str(), "tenant": before.tenant_id, "disabled": before.disabled },
                "to": { "role": after.role.as_str(), "tenant": after.tenant_id, "disabled": after.disabled },
            }),
        )
        .await?;
    // Whoever watches the tenant they left should see them go.
    if before.tenant_id != after.tenant_id {
        let details = serde_json::json!({ "to_another_tenant": true });
        state
            .audit(
                actor,
                before.tenant_id.as_deref(),
                "user.update",
                &after.email,
                details,
            )
            .await?;
    }
    let saved = after.clone();
    if !state.run(move |s| Ok(s.users.update(&saved)?)).await? {
        return Err(last_admin());
    }
    Ok(after)
}

fn last_admin() -> ApiError {
    ApiError::Conflict("this is the only platform administrator who can sign in".into())
}

pub async fn erase(state: &AppState, actor: &Actor, id: String) -> Result<(), ApiError> {
    let user = one(state, actor, id).await?;
    if !can_manage(actor, user.role, user.tenant_id.as_deref()) {
        return Err(ApiError::Forbidden);
    }
    if user.id == actor.user_id {
        return Err(ApiError::Conflict(
            "you cannot delete your own account".into(),
        ));
    }
    let details = serde_json::json!({ "role": user.role.as_str() });
    state
        .audit(
            actor,
            user.tenant_id.as_deref(),
            "user.delete",
            &user.email,
            details,
        )
        .await?;
    if !state.run(move |s| Ok(s.users.delete(&user.id)?)).await? {
        return Err(last_admin());
    }
    Ok(())
}

/// A new one-time password and a new authenticator, for somebody who has
/// lost theirs. Ends their sessions and API tokens, and unlinks single
/// sign-on.
pub async fn start_over(
    state: &AppState,
    actor: &Actor,
    id: String,
) -> Result<UserWithPassword, ApiError> {
    let user = one(state, actor, id).await?;
    if !can_manage(actor, user.role, user.tenant_id.as_deref()) {
        return Err(ApiError::Forbidden);
    }
    if user.id == actor.user_id {
        return Err(ApiError::Conflict(
            "change your own password under Account".into(),
        ));
    }
    state
        .audit(
            actor,
            user.tenant_id.as_deref(),
            "user.reset",
            &user.email,
            serde_json::Value::Null,
        )
        .await?;
    state.throttle.code_succeeded(&user.email);
    let password = one_time_password();
    let (id, new) = (user.id.clone(), password.clone());
    let user = state
        .run_slow(move |s| {
            s.users.clear_totp(&id)?;
            s.users.unlink_subject(&id)?;
            s.users.set_password(&id, &new, true)?;
            s.users.get(&id)?.ok_or(ApiError::NotFound)
        })
        .await?;
    Ok(UserWithPassword {
        user,
        one_time_password: Some(password),
    })
}

fn checked_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 120 || name.chars().any(char::is_control) {
        return Err(ApiError::Invalid("a name is 1 to 120 characters".into()));
    }
    Ok(name.into())
}

/// List users
#[utoipa::path(get, path = "/api/v1/users", tag = "users",
    params(("tenant" = Option<String>, Query, description = "Only this tenant")),
    responses((status = 200, description = "Users the caller may see", body = Vec<User>), Errors))]
pub async fn list(
    State(state): State<AppState>,
    TenantScope(scope): TenantScope,
) -> Result<Json<Vec<User>>, ApiError> {
    all(&state, scope).await.map(Json)
}

/// Create a user
#[utoipa::path(post, path = "/api/v1/users", tag = "users", request_body = CreateUser,
    responses((status = 201, description = "Created", body = UserWithPassword), Errors))]
pub async fn create(
    State(state): State<AppState>,
    actor: Actor,
    Json(new): Json<CreateUser>,
) -> Result<(StatusCode, Json<UserWithPassword>), ApiError> {
    let made = add(&state, &actor, new).await?;
    Ok((StatusCode::CREATED, Json(made)))
}

/// One user
#[utoipa::path(get, path = "/api/v1/users/{id}", tag = "users",
    params(("id" = String, Path, description = "User id")),
    responses((status = 200, description = "The user", body = User), Errors))]
pub async fn get(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<User>, ApiError> {
    one(&state, &actor, id).await.map(Json)
}

/// Change a user
///
/// Changing role, tenant or access signs them out everywhere.
#[utoipa::path(patch, path = "/api/v1/users/{id}", tag = "users",
    params(("id" = String, Path, description = "User id")), request_body = UpdateUser,
    responses((status = 200, description = "Saved", body = User), Errors))]
pub async fn update(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Json(update): Json<UpdateUser>,
) -> Result<Json<User>, ApiError> {
    change(&state, &actor, id, update).await.map(Json)
}

/// Delete a user
#[utoipa::path(delete, path = "/api/v1/users/{id}", tag = "users",
    params(("id" = String, Path, description = "User id")),
    responses((status = 204, description = "Deleted"), Errors))]
pub async fn delete(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    erase(&state, &actor, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Reset a user's password and authenticator
#[utoipa::path(post, path = "/api/v1/users/{id}/reset", tag = "users",
    params(("id" = String, Path, description = "User id")),
    responses((status = 200, description = "A new one-time password", body = UserWithPassword), Errors))]
pub async fn reset(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<UserWithPassword>, ApiError> {
    start_over(&state, &actor, id).await.map(Json)
}
