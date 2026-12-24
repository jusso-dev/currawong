//! Held mail. The quarantine store decides who may see and release what;
//! these routes give it the caller.
use crate::{auth::Actor, error::ApiError, openapi::Errors, state::AppState};
use axum::{
    extract::{Path, Query, State},
    Json,
};
use currawong_quarantine::{Item, LinkAction, ListQuery, Page, Principal};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

/// Filters. All are optional and combine.
#[derive(Debug, Default, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Filter {
    /// Only this tenant.
    pub tenant: Option<String>,
    /// For example `spam`, `malware` or `dlp`.
    pub queue: Option<String>,
    pub sender: Option<String>,
    pub recipient: Option<String>,
    /// Part of the subject.
    pub subject: Option<String>,
    /// Unix seconds.
    pub since: Option<i64>,
    /// Unix seconds.
    pub until: Option<i64>,
    /// `next` from the previous page.
    pub cursor: Option<String>,
    /// Items per page, 100 by default and at most 500.
    pub limit: Option<usize>,
    /// Include released, deleted and expired items.
    #[serde(default)]
    pub all: bool,
}

#[derive(Default, Deserialize, ToSchema)]
pub struct ActionBody {
    /// Required to release malware, virus and PSPF items.
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct Released {
    /// The id the released copy travels under.
    pub message_id: Option<String>,
}

fn principal(actor: &Actor, tenant: Option<&str>) -> Result<Principal, ApiError> {
    Ok(Principal {
        scope: actor.narrow(tenant)?,
        ..actor.principal()
    })
}

pub async fn find(state: &AppState, actor: &Actor, filter: Filter) -> Result<Page, ApiError> {
    let principal = principal(actor, filter.tenant.as_deref())?;
    let query = ListQuery {
        queue: filter.queue,
        sender: filter.sender,
        recipient: filter.recipient,
        subject: filter.subject,
        since: filter.since,
        until: filter.until,
        cursor: filter.cursor,
        limit: filter.limit,
        all: filter.all,
    };
    state
        .run(move |s| Ok(s.quarantine.list(&principal, &query)?))
        .await
}

pub async fn item(state: &AppState, actor: &Actor, id: String) -> Result<Item, ApiError> {
    let principal = actor.principal();
    state
        .run(move |s| {
            s.quarantine
                .get(&id)?
                .filter(|item| s.quarantine.can_see(&principal, item))
                .ok_or(ApiError::NotFound)
        })
        .await
}

pub async fn act(
    state: &AppState,
    actor: &Actor,
    id: String,
    action: LinkAction,
    reason: Option<String>,
) -> Result<Option<String>, ApiError> {
    // Not found, rather than forbidden, for items the caller cannot see.
    item(state, actor, id.clone()).await?;
    let released = state
        .quarantine
        .act(
            &state.spool,
            &actor.principal(),
            &id,
            action,
            reason.as_deref(),
            time::OffsetDateTime::now_utc(),
        )
        .await?;
    Ok(released.map(|id| id.to_string()))
}

/// Search held mail
#[utoipa::path(get, path = "/api/v1/quarantine", tag = "quarantine", params(Filter),
    responses((status = 200, description = "A page of held messages", body = Page), Errors))]
pub async fn list(
    State(state): State<AppState>,
    actor: Actor,
    Query(filter): Query<Filter>,
) -> Result<Json<Page>, ApiError> {
    find(&state, &actor, filter).await.map(Json)
}

/// One held message
#[utoipa::path(get, path = "/api/v1/quarantine/{id}", tag = "quarantine",
    params(("id" = String, Path, description = "Item id")),
    responses((status = 200, description = "The item", body = Item), Errors))]
pub async fn get(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<Item>, ApiError> {
    item(&state, &actor, id).await.map(Json)
}

/// Release a held message
///
/// It is delivered to its one recipient without running policy again.
#[utoipa::path(post, path = "/api/v1/quarantine/{id}/release", tag = "quarantine",
    params(("id" = String, Path, description = "Item id")), request_body = ActionBody,
    responses((status = 200, description = "Released", body = Released), Errors))]
pub async fn release(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Json(body): Json<ActionBody>,
) -> Result<Json<Released>, ApiError> {
    let message_id = act(&state, &actor, id, LinkAction::Release, body.reason).await?;
    Ok(Json(Released { message_id }))
}

/// Delete a held message
#[utoipa::path(post, path = "/api/v1/quarantine/{id}/delete", tag = "quarantine",
    params(("id" = String, Path, description = "Item id")), request_body = ActionBody,
    responses((status = 200, description = "Deleted", body = Released), Errors))]
pub async fn delete(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Json(body): Json<ActionBody>,
) -> Result<Json<Released>, ApiError> {
    let message_id = act(&state, &actor, id, LinkAction::Delete, body.reason).await?;
    Ok(Json(Released { message_id }))
}
