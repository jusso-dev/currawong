//! Tenants: customers and the MSPs that manage them, and their branding.
use crate::{auth::Actor, error::ApiError, openapi::Errors, state::AppState, tenant::TenantScope};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use currawong_quarantine::Role;
use currawong_store::{branding::check_logo, Branding, NewTenant, Scope, Tenant, TenantKind};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Deserialize, ToSchema)]
pub struct CreateTenant {
    /// Lower-case letters, digits and hyphens. It cannot be changed.
    pub id: String,
    pub name: String,
    /// `customer` (default) or `msp`. Only the platform creates MSPs.
    pub kind: Option<TenantKind>,
    /// The MSP that manages it. An MSP administrator's own by default.
    pub parent_id: Option<String>,
    /// Networks that may relay outbound mail as the tenant.
    #[serde(default)]
    pub trusted_cidrs: Vec<String>,
}

/// Fields that are left out stay as they are.
#[derive(Default, Deserialize, ToSchema)]
pub struct UpdateTenant {
    pub name: Option<String>,
    pub trusted_cidrs: Option<Vec<String>>,
    /// Refuse the tenant's mail and lock its users out.
    pub suspended: Option<bool>,
}

#[derive(Deserialize, ToSchema)]
pub struct BrandingBody {
    pub display_name: String,
    /// `#rrggbb`.
    pub primary_colour: String,
    #[serde(default)]
    pub support_email: String,
    /// Drop the logo.
    #[serde(default)]
    pub remove_logo: bool,
}

#[derive(Serialize, ToSchema)]
pub struct BrandingInfo {
    #[serde(flatten)]
    pub branding: Branding,
    /// The tenant has none of its own and shows its MSP's, or Currawong's.
    pub inherited: bool,
}

pub async fn all(state: &AppState, scope: Scope) -> Result<Vec<Tenant>, ApiError> {
    state.run(move |s| Ok(s.store.tenants.list(&scope)?)).await
}

pub async fn one(state: &AppState, actor: &Actor, id: &str) -> Result<Tenant, ApiError> {
    actor.narrow(Some(id))?;
    let id = id.to_string();
    state.run(move |s| Ok(s.store.tenants.get(&id)?)).await
}

/// Networks decide who may send as a tenant without a password, so only
/// the gateway's operator sets them: an MSP could otherwise claim a network
/// that belongs to somebody else.
fn check_networks(actor: &Actor, asked: bool) -> Result<(), ApiError> {
    if asked && actor.role != Role::PlatformAdmin {
        return Err(ApiError::Invalid(
            "only a platform administrator can set trusted networks. Add an SMTP login instead"
                .into(),
        ));
    }
    Ok(())
}

pub async fn add(state: &AppState, actor: &Actor, new: CreateTenant) -> Result<Tenant, ApiError> {
    let kind = new.kind.unwrap_or(TenantKind::Customer);
    let parent_id = match actor.role {
        Role::PlatformAdmin => new.parent_id.filter(|id| !id.trim().is_empty()),
        _ if kind == TenantKind::Msp => return Err(ApiError::Forbidden),
        _ => Some(actor.target(new.parent_id.as_deref())?),
    };
    check_networks(actor, !new.trusted_cidrs.is_empty())?;
    let tenant = NewTenant {
        id: new.id.trim().into(),
        parent_id,
        kind,
        name: new.name,
        trusted_cidrs: new.trusted_cidrs,
    };
    let details = serde_json::json!({
        "kind": tenant.kind, "parent": tenant.parent_id, "trusted_cidrs": tenant.trusted_cidrs,
    });
    let id = tenant.id.clone();
    let work = state.run(move |s| Ok(s.store.tenants.create(&tenant)?));
    let made = state
        .audited(actor, Some(&id), "tenant.create", &id, details, work)
        .await?;
    state.publish_tenants().await?;
    Ok(made)
}

pub async fn change(
    state: &AppState,
    actor: &Actor,
    id: &str,
    update: UpdateTenant,
) -> Result<Tenant, ApiError> {
    let before = one(state, actor, id).await?;
    check_networks(
        actor,
        update
            .trusted_cidrs
            .as_ref()
            .is_some_and(|nets| *nets != before.trusted_cidrs),
    )?;
    let suspended = update.suspended.unwrap_or(before.suspended);
    if suspended && actor.tenant_id.as_deref() == Some(id) {
        return Err(ApiError::Conflict(
            "you cannot suspend your own tenant".into(),
        ));
    }
    let name = update.name.unwrap_or(before.name);
    let nets = update.trusted_cidrs.unwrap_or(before.trusted_cidrs);
    let details =
        serde_json::json!({ "name": name, "trusted_cidrs": nets, "suspended": suspended });
    state
        .audit(actor, Some(id), "tenant.update", id, details)
        .await?;
    let id = id.to_string();
    let after = state
        .run(move |s| Ok(s.store.tenants.update(&id, &name, &nets, suspended)?))
        .await?;
    state.publish_tenants().await?;
    Ok(after)
}

pub async fn erase(state: &AppState, actor: &Actor, id: &str) -> Result<(), ApiError> {
    one(state, actor, id).await?;
    if actor.tenant_id.as_deref() == Some(id) {
        return Err(ApiError::Conflict(
            "you cannot delete your own tenant".into(),
        ));
    }
    {
        let id = id.to_string();
        state
            .run(move |s| {
                let users = s.users.list(&Scope::tenant(&id))?.len();
                if users > 0 {
                    return Err(ApiError::Conflict(format!(
                        "{id} still has {users} users: delete them first"
                    )));
                }
                Ok(())
            })
            .await?;
    }
    // First: its domains may be somebody else's next.
    super::domains::stop_signing(state, id, None).await?;
    let work = {
        let id = id.to_string();
        state.run(move |s| {
            s.store.tenants.delete(&id)?;
            // What would go on acting for a tenant that is no more. Its
            // messages, held mail and audit log go when theirs do.
            s.store.secrets.forget(&id)?;
            s.store.recipients.forget(&id)?;
            s.store.certificates.forget(&id)?;
            s.relay.forget(&id).map_err(ApiError::internal)?;
            super::policies::forget(s, &id)
        })
    };
    let details = serde_json::Value::Null;
    state
        .audited(actor, Some(id), "tenant.delete", id, details, work)
        .await?;
    state.publish_tenants().await
}

pub async fn look(state: &AppState, actor: &Actor, id: &str) -> Result<BrandingInfo, ApiError> {
    one(state, actor, id).await?;
    let id = id.to_string();
    state
        .run(move |s| {
            let own = s.store.branding.own(&id)?;
            Ok(BrandingInfo {
                inherited: own.is_none(),
                branding: match own {
                    Some(own) => own,
                    None => s.store.branding.resolve(Some(&id))?,
                },
            })
        })
        .await
}

pub async fn brand(
    state: &AppState,
    actor: &Actor,
    id: &str,
    body: BrandingBody,
) -> Result<(), ApiError> {
    let current = look(state, actor, id).await?;
    let kept = (!body.remove_logo && !current.inherited)
        .then_some(current.branding.logo)
        .flatten();
    let branding = Branding {
        display_name: body.display_name.trim().into(),
        primary_colour: body.primary_colour.trim().to_ascii_lowercase(),
        support_email: body.support_email.trim().into(),
        logo: kept,
    };
    branding.validate().map_err(ApiError::Invalid)?;
    let details = serde_json::json!({
        "display_name": branding.display_name, "primary_colour": branding.primary_colour,
        "support_email": branding.support_email,
    });
    state
        .audit(actor, Some(id), "tenant.branding", id, details)
        .await?;
    let id = id.to_string();
    state
        .run(move |s| Ok(s.store.branding.set(&id, &branding)?))
        .await
}

pub async fn brand_logo(
    state: &AppState,
    actor: &Actor,
    id: &str,
    bytes: Vec<u8>,
) -> Result<(), ApiError> {
    let current = look(state, actor, id).await?;
    let logo = check_logo(bytes).map_err(ApiError::Invalid)?;
    let details = serde_json::json!({ "logo": logo.media_type, "bytes": logo.bytes.len() });
    let branding = Branding {
        logo: Some(logo),
        ..current.branding
    };
    state
        .audit(actor, Some(id), "tenant.branding", id, details)
        .await?;
    let id = id.to_string();
    state
        .run(move |s| Ok(s.store.branding.set(&id, &branding)?))
        .await
}

/// List tenants
#[utoipa::path(get, path = "/api/v1/tenants", tag = "tenants",
    responses((status = 200, description = "Tenants the caller may see", body = Vec<Tenant>), Errors))]
pub async fn list(
    State(state): State<AppState>,
    TenantScope(scope): TenantScope,
) -> Result<Json<Vec<Tenant>>, ApiError> {
    all(&state, scope).await.map(Json)
}

/// Create a tenant
#[utoipa::path(post, path = "/api/v1/tenants", tag = "tenants", request_body = CreateTenant,
    responses((status = 201, description = "Created", body = Tenant), Errors))]
pub async fn create(
    State(state): State<AppState>,
    actor: Actor,
    Json(new): Json<CreateTenant>,
) -> Result<(StatusCode, Json<Tenant>), ApiError> {
    let made = add(&state, &actor, new).await?;
    Ok((StatusCode::CREATED, Json(made)))
}

/// One tenant
#[utoipa::path(get, path = "/api/v1/tenants/{id}", tag = "tenants",
    params(("id" = String, Path, description = "Tenant id")),
    responses((status = 200, description = "The tenant", body = Tenant), Errors))]
pub async fn get(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<Tenant>, ApiError> {
    one(&state, &actor, &id).await.map(Json)
}

/// Change a tenant
#[utoipa::path(patch, path = "/api/v1/tenants/{id}", tag = "tenants",
    params(("id" = String, Path, description = "Tenant id")), request_body = UpdateTenant,
    responses((status = 200, description = "Saved", body = Tenant), Errors))]
pub async fn update(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Json(update): Json<UpdateTenant>,
) -> Result<Json<Tenant>, ApiError> {
    change(&state, &actor, &id, update).await.map(Json)
}

/// Delete a tenant
///
/// Only one with no customers, domains or users.
#[utoipa::path(delete, path = "/api/v1/tenants/{id}", tag = "tenants",
    params(("id" = String, Path, description = "Tenant id")),
    responses((status = 204, description = "Deleted"), Errors))]
pub async fn delete(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    erase(&state, &actor, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A tenant's branding
#[utoipa::path(get, path = "/api/v1/tenants/{id}/branding", tag = "tenants",
    params(("id" = String, Path, description = "Tenant id")),
    responses((status = 200, description = "What its users see", body = BrandingInfo), Errors))]
pub async fn branding(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<BrandingInfo>, ApiError> {
    look(&state, &actor, &id).await.map(Json)
}

/// Set a tenant's branding
#[utoipa::path(put, path = "/api/v1/tenants/{id}/branding", tag = "tenants",
    params(("id" = String, Path, description = "Tenant id")), request_body = BrandingBody,
    responses((status = 204, description = "Saved"), Errors))]
pub async fn set_branding(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Json(body): Json<BrandingBody>,
) -> Result<StatusCode, ApiError> {
    brand(&state, &actor, &id, body).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Upload a logo
///
/// PNG or JPEG, up to 128 KB.
#[utoipa::path(put, path = "/api/v1/tenants/{id}/branding/logo", tag = "tenants",
    params(("id" = String, Path, description = "Tenant id")),
    request_body(content = Vec<u8>, content_type = "application/octet-stream"),
    responses((status = 204, description = "Saved"), Errors))]
pub async fn set_logo(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    brand_logo(&state, &actor, &id, body.to_vec()).await?;
    Ok(StatusCode::NO_CONTENT)
}
