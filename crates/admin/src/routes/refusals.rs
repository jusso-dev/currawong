//! Mail that was turned away before the gateway took it.
use crate::{error::ApiError, openapi::Errors, state::AppState, tenant::TenantScope};
use axum::{
    extract::{Query, State},
    Json,
};
use currawong_store::{refusals::cursor, RefusalQuery, RefusalRow, Scope};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

/// Filters. All are optional and combine.
#[derive(Debug, Default, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Filter {
    /// Only this tenant.
    pub tenant: Option<String>,
    /// An address, or a domain for everyone in it and below it.
    pub sender: Option<String>,
    /// An address, or a domain for everyone in it and below it.
    pub recipient: Option<String>,
    /// Address of the server that tried to deliver.
    pub ip: Option<String>,
    /// Unix seconds.
    pub since: Option<i64>,
    /// Unix seconds.
    pub until: Option<i64>,
    /// `next` from the previous page.
    pub cursor: Option<String>,
    /// Rows per page, 100 by default and at most 500.
    pub limit: Option<usize>,
}

#[derive(Serialize, ToSchema)]
pub struct RefusalPage {
    /// Latest first.
    pub items: Vec<RefusalRow>,
    /// Pass as `cursor` for the next page. Absent on the last.
    pub next: Option<String>,
}

pub async fn find(state: &AppState, scope: Scope, filter: Filter) -> Result<RefusalPage, ApiError> {
    let limit = filter.limit.unwrap_or(100).clamp(1, 500);
    let query = RefusalQuery {
        sender: filter.sender,
        recipient: filter.recipient,
        ip: filter.ip,
        since: filter.since,
        until: filter.until,
        cursor: filter.cursor,
        limit: Some(limit),
    };
    let items = state
        .run(move |s| Ok(s.store.refusals.list(&scope, &query)?))
        .await?;
    let next = (items.len() == limit)
        .then(|| items.last().map(cursor))
        .flatten();
    Ok(RefusalPage { items, next })
}

/// Search refused mail
///
/// Mail that was turned away while the sender's server was connected, so it is
/// not among the messages. One row for the same refusal on the same day. Rows
/// that belong to no tenant, such as a server that was turned away before it
/// said who the mail was for, are for platform administrators only.
#[utoipa::path(get, path = "/api/v1/refusals", tag = "messages", params(Filter),
    responses((status = 200, description = "A page of refusals", body = RefusalPage), Errors))]
pub async fn list(
    State(state): State<AppState>,
    TenantScope(scope): TenantScope,
    Query(filter): Query<Filter>,
) -> Result<Json<RefusalPage>, ApiError> {
    find(&state, scope, filter).await.map(Json)
}
