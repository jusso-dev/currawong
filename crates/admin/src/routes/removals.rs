//! Removing delivered mail from mailboxes: search, remove, and follow each
//! mailbox to its result.
use crate::{auth::Actor, error::ApiError, openapi::Errors, state::AppState, tenant::TenantScope};
use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use currawong_integrations::remediation::{Job, Queued, SearchError};
use currawong_store::{MessageQuery, MessageRow, Scope};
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
    /// Count what would be removed, and remove nothing.
    pub preview: bool,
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

fn refused(err: SearchError) -> ApiError {
    match err {
        SearchError::Invalid(_) | SearchError::TooMany => ApiError::Invalid(err.to_string()),
        SearchError::Store(err) => ApiError::internal(err),
    }
}

impl Search {
    fn query(&self) -> MessageQuery {
        MessageQuery {
            sender: self.sender.clone(),
            recipient: self.recipient.clone(),
            subject: self.subject.clone(),
            internet_message_id: self.internet_message_id.clone(),
            since: self.since,
            until: self.until,
            ..MessageQuery::default()
        }
    }
}

/// What [`search`] would do, and to which copies.
pub async fn preview(
    state: &AppState,
    actor: &Actor,
    search: &Search,
) -> Result<(Queued, Vec<MessageRow>), ApiError> {
    let scope = actor.narrow(search.tenant.as_deref())?;
    state
        .remediator
        .preview(scope, search.query())
        .await
        .map_err(refused)
}

/// A reason that somebody gave.
pub fn given(reason: &str) -> Result<&str, ApiError> {
    let reason = reason.trim();
    if reason.is_empty() || reason.chars().count() > 500 {
        return Err(ApiError::Invalid(
            "give a reason of up to 500 characters".into(),
        ));
    }
    Ok(reason)
}

/// Remove what `query` matches within `scope`.
pub async fn remove(
    state: &AppState,
    actor: &Actor,
    scope: Scope,
    query: MessageQuery,
    reason: &str,
) -> Result<Queued, ApiError> {
    let reason = given(reason)?;
    state
        .remediator
        .search_and_remove(scope, query, &actor.email, reason)
        .await
        .map_err(refused)
}

pub async fn search(state: &AppState, actor: &Actor, search: Search) -> Result<Queued, ApiError> {
    let scope = actor.narrow(search.tenant.as_deref())?;
    let query = search.query();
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
/// Set `preview` to see what would be removed without removing anything.
/// Takes every matching message out of the mailboxes it was delivered to,
/// and holds copies that still wait for delivery.
#[utoipa::path(post, path = "/api/v1/removals", tag = "messages", request_body = Search,
    responses((status = 200, description = "What would be removed (`preview`)", body = Queued),
        (status = 202, description = "What will be removed", body = Queued), Errors))]
pub async fn create(
    State(state): State<AppState>,
    actor: Actor,
    Json(body): Json<Search>,
) -> Result<(StatusCode, Json<Queued>), ApiError> {
    if body.preview {
        let (counts, _) = preview(&state, &actor, &body).await?;
        return Ok((StatusCode::OK, Json(counts)));
    }
    let queued = search(&state, &actor, body).await?;
    Ok((StatusCode::ACCEPTED, Json(queued)))
}
