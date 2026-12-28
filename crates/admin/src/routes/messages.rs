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

/// One recipient's copy in the secure portal. Times are Unix seconds.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PortalCopy {
    pub recipient: String,
    /// `waiting`, `opened`, `locked` (too many wrong codes), `withdrawn` or
    /// `expired`.
    pub state: String,
    pub held_at: i64,
    pub expires_at: i64,
    /// When the recipient first opened it.
    pub opened_at: Option<i64>,
    pub withdrawn_at: Option<i64>,
}

impl PortalCopy {
    /// The recipient can open it, or could once it is unlocked.
    pub fn there(&self) -> bool {
        !matches!(self.state.as_str(), "withdrawn" | "expired")
    }
}

#[derive(Deserialize, ToSchema)]
pub struct Withdrawal {
    /// Why, for the audit log.
    pub reason: String,
    /// Only this recipient. All of them by default.
    #[serde(default)]
    pub recipient: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct Withdrawn {
    /// Whose copies can no longer be opened.
    pub recipients: Vec<String>,
}

fn seconds(at: u64) -> i64 {
    i64::try_from(at).unwrap_or(i64::MAX)
}

/// What the portal holds of a message, for the recipients in `rows`.
pub async fn in_portal(state: &AppState, rows: &[MessageRow]) -> Result<Vec<PortalCopy>, ApiError> {
    let (Some(portal), Some(first)) = (state.portal.clone(), rows.first()) else {
        return Ok(Vec::new());
    };
    let id = first.id.clone();
    let mut held = state
        .run(move |s| match s.store.messages.has_copies(&id)? {
            true => portal.held(&id).map_err(ApiError::internal),
            false => Ok(Vec::new()),
        })
        .await?;
    held.retain(|copy| {
        rows.iter()
            .any(|row| row.recipient.eq_ignore_ascii_case(&copy.recipient))
    });
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let copies = held.into_iter().map(|copy| PortalCopy {
        state: match () {
            () if copy.withdrawn_at.is_some() => "withdrawn",
            () if now > seconds(copy.expires_at) => "expired",
            () if copy.locked => "locked",
            () if copy.opened_at.is_some() => "opened",
            () => "waiting",
        }
        .into(),
        recipient: copy.recipient,
        held_at: seconds(copy.created_at),
        expires_at: seconds(copy.expires_at),
        opened_at: copy.opened_at.map(seconds),
        withdrawn_at: copy.withdrawn_at.map(seconds),
    });
    Ok(copies.collect())
}

/// Take a message back from the portal.
pub async fn take_back(
    state: &AppState,
    actor: &Actor,
    scope: Scope,
    id: String,
    asked: Withdrawal,
) -> Result<Withdrawn, ApiError> {
    let reason = super::removals::given(&asked.reason)?;
    let rows = rows(state, scope, id.clone()).await?;
    let only = asked.recipient.as_deref().map(str::trim);
    let recipients: Vec<String> = in_portal(state, &rows)
        .await?
        .into_iter()
        .filter(|copy| copy.there())
        .map(|copy| copy.recipient)
        .filter(|rcpt| only.is_none_or(|one| rcpt.eq_ignore_ascii_case(one)))
        .collect();
    let portal = match &state.portal {
        Some(portal) if !recipients.is_empty() => std::sync::Arc::clone(portal),
        _ => {
            return Err(ApiError::Conflict(
                "the portal has no copy to withdraw".into(),
            ))
        }
    };
    let details = serde_json::json!({ "recipients": recipients, "reason": reason });
    let tenant = rows.first().and_then(|row| row.tenant_id.clone());
    let target = id.clone();
    let change = state.run(move |_| {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        portal
            .withdraw(&id, &recipients, now.max(0) as u64)
            .map_err(ApiError::internal)
    });
    state
        .audited(
            actor,
            tenant.as_deref(),
            "portal.withdraw",
            &target,
            details,
            change,
        )
        .await
        .map(|recipients| Withdrawn { recipients })
}

/// Copies in the secure portal
///
/// One for each recipient, and whether they have opened it. Empty when the
/// message was not sent through the portal, or was held there by a version
/// that did not record it.
#[utoipa::path(get, path = "/api/v1/messages/{id}/portal", tag = "messages",
    params(("id" = String, Path, description = "Message id")),
    responses((status = 200, description = "The copies", body = Vec<PortalCopy>), Errors))]
pub async fn portal(
    State(state): State<AppState>,
    TenantScope(scope): TenantScope,
    Path(id): Path<String>,
) -> Result<Json<Vec<PortalCopy>>, ApiError> {
    let rows = rows(&state, scope, id).await?;
    in_portal(&state, &rows).await.map(Json)
}

/// Withdraw a message from the secure portal
///
/// The copy is deleted and its link stops working. What a recipient has
/// already opened stays with them.
#[utoipa::path(post, path = "/api/v1/messages/{id}/withdraw", tag = "messages",
    params(("id" = String, Path, description = "Message id")), request_body = Withdrawal,
    responses((status = 200, description = "Whose copies went", body = Withdrawn), Errors))]
pub async fn withdraw(
    State(state): State<AppState>,
    actor: Actor,
    TenantScope(scope): TenantScope,
    Path(id): Path<String>,
    Json(asked): Json<Withdrawal>,
) -> Result<Json<Withdrawn>, ApiError> {
    take_back(&state, &actor, scope, id, asked).await.map(Json)
}

#[derive(Deserialize, ToSchema)]
pub struct Unlocking {
    /// Whose copy. Make sure first that it is they who ask.
    pub recipient: String,
}

/// Let a recipient try again after too many wrong codes.
pub async fn let_in(
    state: &AppState,
    actor: &Actor,
    scope: Scope,
    id: String,
    recipient: &str,
) -> Result<(), ApiError> {
    let rows = rows(state, scope, id.clone()).await?;
    let copy = in_portal(state, &rows)
        .await?
        .into_iter()
        .find(|copy| copy.state == "locked" && copy.recipient.eq_ignore_ascii_case(recipient));
    let (Some(copy), Some(portal)) = (copy, state.portal.clone()) else {
        return Err(ApiError::Conflict(
            "there is no locked copy for them".into(),
        ));
    };
    let tenant = rows.first().and_then(|row| row.tenant_id.clone());
    let (message, theirs) = (id.clone(), copy.recipient.clone());
    let change = state.run(move |_| {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        portal
            .unlock_copy(&message, &theirs, now.max(0) as u64)
            .map_err(ApiError::internal)
    });
    let details = serde_json::json!({ "message": id });
    state
        .audited(
            actor,
            tenant.as_deref(),
            "portal.unlock",
            &copy.recipient,
            details,
            change,
        )
        .await
        .map(|_| ())
}

/// Unlock a message in the secure portal
///
/// For a recipient who typed too many wrong codes. They ask for a new code
/// from the same link.
#[utoipa::path(post, path = "/api/v1/messages/{id}/unlock", tag = "messages",
    params(("id" = String, Path, description = "Message id")), request_body = Unlocking,
    responses((status = 204, description = "They can try again"), Errors))]
pub async fn unlock(
    State(state): State<AppState>,
    actor: Actor,
    TenantScope(scope): TenantScope,
    Path(id): Path<String>,
    Json(asked): Json<Unlocking>,
) -> Result<StatusCode, ApiError> {
    let_in(&state, &actor, scope, id, asked.recipient.trim()).await?;
    Ok(StatusCode::NO_CONTENT)
}
