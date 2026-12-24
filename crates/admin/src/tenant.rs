//! Tenant scoping. Every handler that reads tenant data takes a
//! [`TenantScope`], which is what the caller may see narrowed by `?tenant=`,
//! and passes it to a store call that cannot be made without one. The store
//! is SQLite, so there is no row level security to fall back on: the type is
//! the control, and `tests/tenancy.rs` walks every route to check it.
use crate::{auth::Actor, error::ApiError};
use axum::{
    extract::{FromRequestParts, Query},
    http::request::Parts,
};
use currawong_store::Scope;
use serde::Deserialize;

pub struct TenantScope(pub Scope);

#[derive(Deserialize)]
struct Wanted {
    #[serde(default)]
    tenant: Option<String>,
}

impl<S: Send + Sync> FromRequestParts<S> for TenantScope {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        let actor = Actor::from_request_parts(parts, state).await?;
        let Query(wanted) = Query::<Wanted>::from_request_parts(parts, state)
            .await
            .map_err(|_| ApiError::Invalid("the query string is not valid".into()))?;
        actor.narrow(wanted.tenant.as_deref()).map(Self)
    }
}

impl Actor {
    /// The caller's scope, or just `tenant` when they may see it.
    pub fn narrow(&self, tenant: Option<&str>) -> Result<Scope, ApiError> {
        match tenant.map(str::trim).filter(|id| !id.is_empty()) {
            None => Ok(self.scope.clone()),
            Some(id) if self.scope.allows(Some(id)) => Ok(Scope::tenant(id)),
            Some(_) => Err(ApiError::NotFound),
        }
    }

    /// The tenant a change applies to: the one asked for, else the caller's own.
    pub fn target(&self, tenant: Option<&str>) -> Result<String, ApiError> {
        self.owner(tenant)?
            .ok_or_else(|| ApiError::Invalid("say which tenant this is for".into()))
    }

    /// As [`Self::target`], with `None` for the platform itself, which only
    /// a platform administrator can change.
    pub fn owner(&self, tenant: Option<&str>) -> Result<Option<String>, ApiError> {
        match tenant.map(str::trim).filter(|id| !id.is_empty()) {
            Some(id) if self.scope.allows(Some(id)) => Ok(Some(id.to_string())),
            Some(_) => Err(ApiError::NotFound),
            None => Ok(self.tenant_id.clone()),
        }
    }
}
