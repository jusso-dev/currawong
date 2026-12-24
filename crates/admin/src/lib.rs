//! The admin API and web UI, and the public pages beside them: the click
//! service (`routes::click`) and the encryption portal (`routes::portal`).
pub mod audit;
pub mod auth;
pub mod error;
pub mod onboarding;
pub mod openapi;
pub mod rbac;
pub mod routes;
pub mod server;
pub mod state;
pub mod tenant;

use axum::{
    http::{header, HeaderName, HeaderValue},
    middleware::{from_fn_with_state, map_response},
    response::Response,
    routing::get,
    Json, Router,
};
use error::ApiError;
use state::AppState;
use utoipa::OpenApi;

/// Everything on `admin.listen`.
pub fn router(state: AppState) -> Router {
    let mut router = Router::new();
    for route in routes::table() {
        router = router.route(route.path, route.handler);
    }
    router
        .route(
            "/api/v1/openapi.json",
            get(|| async { Json(openapi::ApiDoc::openapi()) }),
        )
        .route("/static/{name}", get(routes::ui::asset))
        .merge(routes::ui::sign_in::router())
        .fallback(not_found)
        .layer(axum::extract::DefaultBodyLimit::max(auth::MAX_FORM))
        .layer(from_fn_with_state(state.clone(), auth::authenticate))
        .layer(map_response(harden))
        .with_state(state)
}

async fn not_found(req: axum::extract::Request) -> Response {
    let err = ApiError::NotFound;
    if req.uri().path().starts_with("/api/") {
        axum::response::IntoResponse::into_response(err)
    } else {
        routes::ui::error_page(req.extensions().get(), &err)
    }
}

/// No inline script or style, no framing, and nothing kept by caches.
async fn harden(mut response: Response) -> Response {
    let headers = response.headers_mut();
    for (name, value) in [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
             connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
        (
            header::STRICT_TRANSPORT_SECURITY,
            "max-age=31536000; includeSubDomains",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "same-origin"),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("permissions-policy"),
            "camera=(), microphone=(), geolocation=()",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    response
}
