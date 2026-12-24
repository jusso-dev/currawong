//! The running configuration, read only. It comes from the configuration
//! file and `CURRAWONG_` variables, which stay the one place to change it.
use crate::{error::ApiError, openapi::Errors, state::AppState};
use axum::{extract::State, Json};
use serde::Serialize;
use utoipa::ToSchema;

#[derive(Serialize, ToSchema)]
pub struct Settings {
    pub version: String,
    pub hostname: String,
    /// The effective configuration. Secrets read `***`.
    #[schema(value_type = Object)]
    pub config: serde_json::Value,
}

pub fn effective(state: &AppState) -> Result<Settings, ApiError> {
    Ok(Settings {
        version: env!("CARGO_PKG_VERSION").into(),
        hostname: state.cfg.gateway.hostname.clone(),
        config: serde_json::to_value(&*state.cfg).map_err(ApiError::internal)?,
    })
}

/// The effective configuration
#[utoipa::path(get, path = "/api/v1/settings", tag = "settings",
    responses((status = 200, description = "Read only", body = Settings), Errors))]
pub async fn get(State(state): State<AppState>) -> Result<Json<Settings>, ApiError> {
    effective(&state).map(Json)
}
