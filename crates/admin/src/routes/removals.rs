//! Removing delivered mail from mailboxes: search, remove, and follow each
//! mailbox to its result.
use crate::{auth::Actor, error::ApiError, openapi::Errors, state::AppState, tenant::TenantScope};
use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use currawong_integrations::remediation::{Job, Queued, SearchError};
use currawong_store::{MessageQuery, Scope};
use serde::Deserialize;
use utoipa::{IntoParams, ToSchema};

/// What to remove. At least one of the first four is needed, and all that
/// are given have to match.
#[derive(Debug, Default, Clone, Deserialize, ToSchema)]
#[serde(default)]
pub struct Search {
    /// The whole address.
    pub sender: Option<String>,
    /// The whole address.
    pub recipient: Option<String>,
    /// Part of the subject.
    pub subject: Option<String>,
    /// The `Message-ID` header, with its angle brackets.
    pub internet_message_id: Option<String>,
    /// Unix seconds.
    pub since: Option<i64>,
    /// Unix seconds.
    pub until: Option<i64>,
    /// Only this tenant. Every tenant the caller manages by default.
    pub tenant: Option<String>,
    /// Why, for the audit log.
    pub reason: String,
}

#[derive(Debug, Default, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(default)]
pub struct Filter {
    /// Only this tenant.
    #[allow(dead_code)]
    pub tenant: Option<String>,
    /// `pending`, `removed`, `not_found`, `failed` or `expanded`.
    pub state: Option<String>,
    /// The last `id` of the previous page.
    pub before: Option<i64>,
    /// 100 by default and at most 500.
    pub limit: Option<usize>,
}

/// Remove what `query` matches within `scope`.
pub async fn remove(
    state: &AppState,
    actor: &Actor,
    scope: Scope,
    query: MessageQuery,
    reason: &str,
) -> Result<Queued, ApiError> {
    let reason = reason.trim();
    if reason.is_empty() || reason.chars().count() > 500 {
        return Err(ApiError::Invalid(
            "give a reason of up to 500 characters".into(),
        ));
    }
    state
        .remediator
        .search_and_remove(scope, query, &actor.email, reason)
        .await
        .map_err(|err| match err {
            SearchError::Invalid(_) | SearchError::TooMany => ApiError::Invalid(err.to_string()),
            SearchError::Store(err) => ApiError::internal(err),
        })
}

pub async fn search(state: &AppState, actor: &Actor, search: Search) -> Result<Queued, ApiError> {
    let scope = actor.narrow(search.tenant.as_deref())?;
    let query = MessageQuery {
        sender: search.sender,
        recipient: search.recipient,
        subject: search.subject,
        internet_message_id: search.internet_message_id,
        since: search.since,
        until: search.until,
        ..MessageQuery::default()
    };
    remove(state, actor, scope, query, &search.reason).await
}

pub async fn jobs(state: &AppState, scope: Scope, filter: Filter) -> Result<Vec<Job>, ApiError> {
    let limit = filter.limit.unwrap_or(100).clamp(1, 500);
    state
        .run(move |s| {
            Ok(s.remediator
                .jobs(&scope, filter.state.as_deref(), filter.before, limit)?)
        })
        .await
}

/// Mailbox removals
///
/// One for each mailbox, newest first.
#[utoipa::path(get, path = "/api/v1/removals", tag = "messages", params(Filter),
    responses((status = 200, description = "A page of removals", body = Vec<Job>), Errors))]
pub async fn list(
    State(state): State<AppState>,
    TenantScope(scope): TenantScope,
    Query(filter): Query<Filter>,
) -> Result<Json<Vec<Job>>, ApiError> {
    jobs(&state, scope, filter).await.map(Json)
}

/// Find mail and remove it
///
/// Takes every matching message out of the mailboxes it was delivered to,
/// and holds copies that still wait for delivery.
#[utoipa::path(post, path = "/api/v1/removals", tag = "messages", request_body = Search,
    responses((status = 202, description = "What will be removed", body = Queued), Errors))]
pub async fn create(
    State(state): State<AppState>,
    actor: Actor,
    Json(body): Json<Search>,
) -> Result<(StatusCode, Json<Queued>), ApiError> {
    let queued = search(&state, &actor, body).await?;
    Ok((StatusCode::ACCEPTED, Json(queued)))
}
