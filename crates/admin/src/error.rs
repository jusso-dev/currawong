//! One error type for the API and the UI. Messages are written for the
//! person reading them; causes that are ours to fix are logged, not shown.
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use currawong_integrations::feeds::FeedError;
use currawong_policy::PolicyError;
use currawong_quarantine::QuarantineError;
use currawong_store::{StoreError, TenantError};
use serde::Serialize;
use utoipa::ToSchema;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    Unauthenticated,
    Forbidden,
    /// Also returned for things in another tenant, so ids cannot be probed.
    NotFound,
    Invalid(String),
    Conflict(String),
    TooManyRequests,
    Internal,
}

/// Every error from `/api/v1` has this body.
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorBody {
    /// Stable and machine readable, for example `not_found`.
    pub code: String,
    pub message: String,
}

impl ApiError {
    pub fn internal(err: impl std::fmt::Display) -> Self {
        tracing::error!(%err, "admin request failed");
        Self::Internal
    }

    pub fn status(&self) -> StatusCode {
        match self {
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Invalid(_) => StatusCode::BAD_REQUEST,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Unauthenticated => "unauthenticated",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::Invalid(_) => "invalid",
            Self::Conflict(_) => "conflict",
            Self::TooManyRequests => "too_many_requests",
            Self::Internal => "internal",
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::Unauthenticated => "Sign in first.".into(),
            Self::Forbidden => "Your role does not allow this.".into(),
            Self::NotFound => "Not found.".into(),
            Self::Invalid(text) | Self::Conflict(text) => sentence(text),
            Self::TooManyRequests => "Too many attempts. Try again in 15 minutes.".into(),
            Self::Internal => {
                "Something went wrong on the gateway. The cause is in its log.".into()
            }
        }
    }
}

/// `the thing failed` as `The thing failed.`
fn sentence(text: &str) -> String {
    let first = text.split_whitespace().next().unwrap_or_default();
    // An address or a domain name stays as it is written.
    if first.contains(['@', '.']) {
        let text = text.trim();
        let end = if text.ends_with(['.', '!', '?']) {
            ""
        } else {
            "."
        };
        return format!("{text}{end}");
    }
    let mut chars = text.trim().chars();
    let mut out: String = match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => return String::new(),
    };
    if !out.ends_with(['.', '!', '?', ':']) {
        out.push('.');
    }
    out
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ErrorBody {
            code: self.code().into(),
            message: self.message(),
        };
        (self.status(), Json(body)).into_response()
    }
}

impl From<StoreError> for ApiError {
    fn from(err: StoreError) -> Self {
        Self::internal(err)
    }
}

impl From<FeedError> for ApiError {
    fn from(err: FeedError) -> Self {
        Self::internal(err)
    }
}

impl From<TenantError> for ApiError {
    fn from(err: TenantError) -> Self {
        match err {
            TenantError::Invalid(text) => Self::Invalid(text),
            TenantError::NotFound => Self::NotFound,
            TenantError::Conflict(text) => Self::Conflict(text),
            TenantError::Store(err) => Self::internal(err),
        }
    }
}

impl From<QuarantineError> for ApiError {
    fn from(err: QuarantineError) -> Self {
        match err {
            QuarantineError::NotFound => Self::NotFound,
            QuarantineError::Forbidden => Self::Forbidden,
            QuarantineError::BadRequest(text) => Self::Invalid(text),
            QuarantineError::Conflict => {
                Self::Conflict("this message was already released or deleted".into())
            }
            other => Self::internal(other),
        }
    }
}

impl From<PolicyError> for ApiError {
    fn from(err: PolicyError) -> Self {
        match err {
            PolicyError::Invalid(text) => Self::Invalid(text),
            PolicyError::Toml(text) => Self::Invalid(text),
            PolicyError::Store(text) => Self::internal(text),
        }
    }
}
