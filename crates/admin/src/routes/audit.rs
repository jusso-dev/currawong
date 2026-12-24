//! Reading and checking the audit log.
use crate::{error::ApiError, openapi::Errors, state::AppState, tenant::TenantScope};
use axum::{
    extract::{Query, State},
    Json,
};
use currawong_store::{AuditQuery, AuditRow};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

/// Filters. All are optional and combine.
#[derive(Debug, Default, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Filter {
    /// Only this tenant.
    pub tenant: Option<String>,
    pub actor: Option<String>,
    /// For example `policy.update`.
    pub action: Option<String>,
    /// Unix seconds.
    pub since: Option<i64>,
    /// Unix seconds.
    pub until: Option<i64>,
    /// Rows older than this id, for the next page.
    pub before: Option<i64>,
    /// Rows per page, 100 by default and at most 500.
    pub limit: Option<usize>,
}

impl Filter {
    pub fn query(self) -> AuditQuery {
        let text = |value: Option<String>| value.filter(|v| !v.trim().is_empty());
        AuditQuery {
            actor: text(self.actor),
            action: text(self.action),
            since: self.since,
            until: self.until,
            before: self.before,
            limit: self.limit,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct ChainReport {
    pub intact: bool,
    /// Rows that checked out.
    pub rows: u64,
    /// What is wrong, when the chain is not intact.
    pub problem: Option<String>,
}

pub async fn check(state: &AppState) -> Result<ChainReport, ApiError> {
    let log = state.store.audit.clone();
    state
        .run(move |_| {
            Ok(match log.verify_chain() {
                Ok(rows) => ChainReport {
                    intact: true,
                    rows,
                    problem: None,
                },
                Err(err) => {
                    tracing::error!(%err, "the audit log failed its integrity check");
                    ChainReport {
                        intact: false,
                        rows: 0,
                        problem: Some(err.to_string()),
                    }
                }
            })
        })
        .await
}

/// Read the audit log
#[utoipa::path(get, path = "/api/v1/audit", tag = "audit", params(Filter),
    responses((status = 200, description = "Newest first", body = Vec<AuditRow>), Errors))]
pub async fn list(
    State(state): State<AppState>,
    TenantScope(scope): TenantScope,
    Query(filter): Query<Filter>,
) -> Result<Json<Vec<AuditRow>>, ApiError> {
    state
        .run(move |s| Ok(s.store.audit.list(&scope, &filter.query())?))
        .await
        .map(Json)
}

/// Check the audit log for tampering
#[utoipa::path(get, path = "/api/v1/audit/verify", tag = "audit",
    responses((status = 200, description = "The result", body = ChainReport), Errors))]
pub async fn verify(State(state): State<AppState>) -> Result<Json<ChainReport>, ApiError> {
    check(&state).await.map(Json)
}
