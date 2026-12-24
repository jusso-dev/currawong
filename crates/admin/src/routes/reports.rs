//! Usage and verdict counts.
use crate::{error::ApiError, openapi::Errors, state::AppState, tenant::TenantScope};
use axum::{
    extract::{Query, State},
    Json,
};
use currawong_store::{messages::VerdictCount, Usage};
use serde::Deserialize;
use utoipa::IntoParams;

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Month {
    /// Only this tenant.
    #[allow(dead_code)]
    pub tenant: Option<String>,
    /// `YYYY-MM`, UTC. Every month by default.
    pub month: Option<String>,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Period {
    /// Only this tenant.
    #[allow(dead_code)]
    pub tenant: Option<String>,
    /// Unix seconds. The last 24 hours by default.
    pub since: Option<i64>,
    /// Unix seconds.
    pub until: Option<i64>,
}

/// Monthly usage per tenant
///
/// Counted hourly from the message log and kept after its rows expire.
#[utoipa::path(get, path = "/api/v1/reports/usage", tag = "reports", params(Month),
    responses((status = 200, description = "Newest month first", body = Vec<Usage>), Errors))]
pub async fn usage(
    State(state): State<AppState>,
    TenantScope(scope): TenantScope,
    Query(query): Query<Month>,
) -> Result<Json<Vec<Usage>>, ApiError> {
    state
        .run(move |s| Ok(s.store.usage.list(&scope, query.month.as_deref())?))
        .await
        .map(Json)
}

/// Verdict counts over a period
#[utoipa::path(get, path = "/api/v1/reports/summary", tag = "reports", params(Period),
    responses((status = 200, description = "Per direction and verdict", body = Vec<VerdictCount>), Errors))]
pub async fn summary(
    State(state): State<AppState>,
    TenantScope(scope): TenantScope,
    Query(query): Query<Period>,
) -> Result<Json<Vec<VerdictCount>>, ApiError> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let since = query.since.unwrap_or(now - 86_400);
    let until = query.until.unwrap_or(now);
    state
        .run(move |s| Ok(s.store.messages.counts(&scope, since, until)?))
        .await
        .map(Json)
}
