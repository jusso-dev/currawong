//! Message tracking, and removing delivered mail from mailboxes.
use crate::{auth::Actor, error::ApiError, openapi::Errors, state::AppState, tenant::TenantScope};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use currawong_core::VerdictChange;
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
    /// Only these recipients. All of them when empty.
    #[serde(default)]
    pub recipients: Vec<String>,
}

pub async fn find(state: &AppState, scope: Scope, filter: Filter) -> Result<MessagePage, ApiError> {
    let limit = filter.limit.unwrap_or(100).clamp(1, 500);
    let query = MessageQuery {
        sender: filter.sender,
        recipient: filter.recipient,
        subject: filter.subject,
        verdict: filter.verdict,
        direction: filter.direction,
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

/// Remove a delivered message from mailboxes
///
/// Queues the removal; the outcome per mailbox appears on the message and in
/// the audit log.
#[utoipa::path(post, path = "/api/v1/messages/{id}/remove", tag = "messages",
    params(("id" = String, Path, description = "Message id")), request_body = Removal,
    responses((status = 202, description = "Queued"), Errors))]
pub async fn remove(
    State(state): State<AppState>,
    actor: Actor,
    TenantScope(scope): TenantScope,
    Path(id): Path<String>,
    Json(removal): Json<Removal>,
) -> Result<StatusCode, ApiError> {
    claw_back(&state, &actor, scope, id, removal).await?;
    Ok(StatusCode::ACCEPTED)
}

pub async fn claw_back(
    state: &AppState,
    actor: &Actor,
    scope: Scope,
    id: String,
    removal: Removal,
) -> Result<usize, ApiError> {
    let reason = removal.reason.trim().to_string();
    if reason.is_empty() || reason.chars().count() > 500 {
        return Err(ApiError::Invalid(
            "give a reason of up to 500 characters".into(),
        ));
    }
    let found = rows(state, scope, id.clone()).await?;
    let Some(sink) = state.verdicts.clone() else {
        return Err(ApiError::Conflict(
            "no mailbox provider is set up, so delivered mail cannot be removed".into(),
        ));
    };
    // Only rows the caller can see, whoever else the message went to.
    let wanted: Vec<String> = removal
        .recipients
        .iter()
        .map(|address| currawong_store::recipients::normalise(address))
        .collect();
    let rows: Vec<&MessageRow> = found
        .iter()
        .filter(|row| wanted.is_empty() || wanted.contains(&row.recipient))
        .filter(|row| row.delivery.as_deref() == Some("delivered"))
        .collect();
    let Some(first) = rows.first() else {
        return Err(ApiError::Conflict("no delivered copy to remove".into()));
    };
    let recipients: Vec<String> = rows.iter().map(|row| row.recipient.clone()).collect();
    let (from, tenant) = (first.verdict.clone(), first.tenant_id.clone());
    state
        .audit(
            actor,
            tenant.as_deref(),
            "message.remove",
            &id,
            serde_json::json!({ "recipients": recipients, "reason": reason }),
        )
        .await?;
    let count = recipients.len();
    sink.verdict_changed(VerdictChange {
        message_id: id,
        from,
        to: "quarantine".into(),
        reason,
        changed_by: actor.email.clone(),
        recipients,
    })
    .await;
    Ok(count)
}
