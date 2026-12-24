//! Usage and verdict counts.
use crate::{error::ApiError, openapi::Errors, state::AppState, tenant::TenantScope};
use axum::{
    extract::{Query, State},
    Json,
};
use currawong_store::{messages::VerdictCount, trial_report, Scope, TrialReport, Usage};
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
    /// Unix seconds. 24 hours ago by default, or 30 days for a trial.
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

/// The last 30 days unless told otherwise.
pub async fn trial_of(
    state: &AppState,
    scope: Scope,
    since: Option<i64>,
    until: Option<i64>,
) -> Result<TrialReport, ApiError> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let until = until.unwrap_or(now);
    let since = since.unwrap_or(until - 30 * 86_400);
    state
        .run(move |s| Ok(trial_report(&s.store, &scope, since, until)?))
        .await
}

/// What monitored mail would have met
///
/// For tenants in monitor mode, over the last 30 days by default. Examples
/// show the sender and subject only.
#[utoipa::path(get, path = "/api/v1/reports/trial", tag = "reports", params(Period),
    responses((status = 200, description = "The trial report", body = TrialReport), Errors))]
pub async fn trial(
    State(state): State<AppState>,
    TenantScope(scope): TenantScope,
    Query(query): Query<Period>,
) -> Result<Json<TrialReport>, ApiError> {
    trial_of(&state, scope, query.since, query.until)
        .await
        .map(Json)
}
