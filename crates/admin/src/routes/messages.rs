//! Message tracking, and removing delivered mail from mailboxes.
use crate::{auth::Actor, error::ApiError, openapi::Errors, state::AppState, tenant::TenantScope};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use currawong_integrations::remediation::Queued;
use currawong_store::{messages::cursor, MessageQuery, MessageRow, Scope};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

/// Filters. All are optional and combine.
#[derive(Debug, Default, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Filter {
    /// Only this tenant.
    pub tenant: Option<String>,
    pub sender: Option<String>,
    pub recipient: Option<String>,
    /// Part of the subject.
    pub subject: Option<String>,
    /// `deliver`, `quarantine`, `reject`, `discard` or `defer`.
    pub verdict: Option<String>,
    /// `inbound` or `outbound`.
    pub direction: Option<String>,
    /// `true` for mail that was only watched, `false` for the rest.
    pub monitor: Option<bool>,
    /// The `Message-ID` header, with its angle brackets.
    pub internet_message_id: Option<String>,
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
pub struct MessagePage {
    /// One row per recipient, newest first.
    pub items: Vec<MessageRow>,
    /// Pass as `cursor` for the next page. Absent on the last.
    pub next: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct Removal {
    /// Why, for the audit log.
    pub reason: String,
    /// Only this recipient. All of them by default.
    #[serde(default)]
    pub recipient: Option<String>,
}

pub async fn find(state: &AppState, scope: Scope, filter: Filter) -> Result<MessagePage, ApiError> {
    let limit = filter.limit.unwrap_or(100).clamp(1, 500);
    let query = MessageQuery {
        sender: filter.sender,
        recipient: filter.recipient,
        subject: filter.subject,
        verdict: filter.verdict,
        direction: filter.direction,
        monitor: filter.monitor,
        internet_message_id: filter.internet_message_id,
        since: filter.since,
        until: filter.until,
        cursor: filter.cursor,
        limit: Some(limit),
        ..MessageQuery::default()
    };
    let items = state
        .run(move |s| Ok(s.store.messages.list(&scope, &query)?))
        .await?;
    let next = (items.len() == limit)
        .then(|| items.last().map(cursor))
        .flatten();
    Ok(MessagePage { items, next })
}

/// The rows of one message the caller may see.
pub async fn rows(state: &AppState, scope: Scope, id: String) -> Result<Vec<MessageRow>, ApiError> {
    let query = MessageQuery {
        id: Some(id),
        limit: Some(500),
        ..MessageQuery::default()
    };
    let rows = state
        .run(move |s| Ok(s.store.messages.list(&scope, &query)?))
        .await?;
    if rows.is_empty() {
        return Err(ApiError::NotFound);
    }
    Ok(rows)
}

/// Search messages
#[utoipa::path(get, path = "/api/v1/messages", tag = "messages", params(Filter),
    responses((status = 200, description = "A page of messages", body = MessagePage), Errors))]
pub async fn list(
    State(state): State<AppState>,
    TenantScope(scope): TenantScope,
    Query(filter): Query<Filter>,
) -> Result<Json<MessagePage>, ApiError> {
    find(&state, scope, filter).await.map(Json)
}

/// One message, a row per recipient
#[utoipa::path(get, path = "/api/v1/messages/{id}", tag = "messages",
    params(("id" = String, Path, description = "Message id")),
    responses((status = 200, description = "Its rows", body = Vec<MessageRow>), Errors))]
pub async fn get(
    State(state): State<AppState>,
    TenantScope(scope): TenantScope,
    Path(id): Path<String>,
) -> Result<Json<Vec<MessageRow>>, ApiError> {
    rows(&state, scope, id).await.map(Json)
}

/// Remove a message from mailboxes
///
/// Copies that still wait for delivery are held instead. Follow the rest in
/// `/api/v1/removals`.
#[utoipa::path(post, path = "/api/v1/messages/{id}/remove", tag = "messages",
    params(("id" = String, Path, description = "Message id")), request_body = Removal,
    responses((status = 202, description = "What will be removed", body = Queued), Errors))]
pub async fn remove(
    State(state): State<AppState>,
    actor: Actor,
    TenantScope(scope): TenantScope,
    Path(id): Path<String>,
    Json(removal): Json<Removal>,
) -> Result<(StatusCode, Json<Queued>), ApiError> {
    let queued = claw_back(&state, &actor, scope, id, removal).await?;
    Ok((StatusCode::ACCEPTED, Json(queued)))
}

pub async fn claw_back(
    state: &AppState,
    actor: &Actor,
    scope: Scope,
    id: String,
    removal: Removal,
) -> Result<Queued, ApiError> {
    rows(state, scope.clone(), id.clone()).await?;
    let query = MessageQuery {
        id: Some(id),
        recipient: removal.recipient,
        ..MessageQuery::default()
    };
    let queued = super::removals::remove(state, actor, scope, query, &removal.reason).await?;
    if queued.queued + queued.held_back == 0 {
        return Err(ApiError::Conflict("there is no copy left to remove".into()));
    }
    Ok(queued)
}
