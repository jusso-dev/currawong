//! How the parts outside the gateway are doing: Exchange servers, mail flow,
//! directory syncs, threat feeds and the sandbox.
use crate::{
    auth::Actor, error::ApiError, openapi::Errors, rbac::Permission, state::AppState,
    tenant::TenantScope,
};
use axum::{
    extract::{Path, State},
    Json,
};
use currawong_core::Direction;
use currawong_integrations::{
    directory_sync::SyncStatus,
    feeds::{FeedStatus, FeedStore},
};
use currawong_scan::sandbox::SandboxCache;
use currawong_smtp::exchange_health::ProbeResult;
use currawong_store::Scope;
use serde::Serialize;
use utoipa::ToSchema;

/// The last look at one Exchange server for one domain.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ServerCheck {
    pub tenant_id: Option<String>,
    pub domain: String,
    /// `host` or `host:port`.
    pub host: String,
    pub ok: bool,
    /// Unix seconds.
    pub checked_at: i64,
    /// What is wrong and what to do about it.
    pub problem: Option<String>,
    /// Mail flows, but this needs attention soon.
    pub warning: Option<String>,
    pub certificate_names: Vec<String>,
    /// Negative once it has expired.
    pub certificate_days_left: Option<i64>,
    /// For the route's `tls_pins`: pins the certificate's key, so it still
    /// matches after a renewal that keeps the key.
    pub key_pin: Option<String>,
    pub latency_ms: u64,
}

impl ServerCheck {
    pub fn new(tenant_id: Option<String>, domain: &str, at: i64, result: ProbeResult) -> Self {
        Self {
            tenant_id,
            domain: domain.into(),
            ok: result.passed(),
            checked_at: at,
            certificate_days_left: result.cert_expiry_days,
            key_pin: result
                .certificate
                .as_ref()
                .map(|seen| seen.key_pin.to_string()),
            certificate_names: result
                .certificate
                .map(|seen| seen.names)
                .unwrap_or_default(),
            host: result.host,
            problem: result.problem,
            warning: result.warning,
            latency_ms: result.latency_ms,
        }
    }
}

/// When mail last flowed between the gateway and a tenant's Exchange servers.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Flow {
    pub tenant_id: String,
    /// `inbound` or `outbound`.
    pub direction: String,
    /// Unix seconds. Absent when none has been seen.
    pub last: Option<i64>,
    /// Nothing for longer than `exchange.health.flow_window_mins` of
    /// business hours.
    pub stalled: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Health {
    pub servers: Vec<ServerCheck>,
    pub flows: Vec<Flow>,
    pub directories: Vec<SyncStatus>,
    /// Shared by every tenant, so shown to platform administrators only.
    pub feeds: Option<Vec<FeedStatus>>,
    /// Files waiting for a sandbox result. Platform administrators only.
    pub sandbox_pending: Option<u64>,
}

pub async fn look(state: &AppState, actor: &Actor, scope: Scope) -> Result<Health, ApiError> {
    let platform = actor.can(Permission::PlatformRead);
    let mut servers: Vec<ServerCheck> = state
        .exchange
        .hosts()
        .into_iter()
        .filter(|host| scope.allows(host.tenant_id.as_deref()))
        .map(|host| ServerCheck::new(host.tenant_id, &host.domain, host.checked_at, host.result))
        .collect();
    servers.sort_by(|a, b| (a.ok, &a.domain, &a.host).cmp(&(b.ok, &b.domain, &b.host)));
    let flows = state
        .exchange
        .flows()
        .into_iter()
        .filter(|flow| scope.allows(Some(&flow.tenant_id)))
        .map(|flow| Flow {
            direction: match flow.direction {
                Direction::Inbound => "inbound",
                Direction::Outbound => "outbound",
            }
            .into(),
            tenant_id: flow.tenant_id,
            last: flow.last,
            stalled: flow.stalled,
        })
        .collect();
    let (directories, sandbox_pending) = state
        .run(move |s| {
            let pending = (platform && s.cfg.sandbox.enabled)
                .then(|| SandboxCache::new(s.store.db.clone())?.pending())
                .transpose()?;
            Ok((s.directory.status(&scope)?, pending))
        })
        .await?;
    let feeds = if platform {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let store = FeedStore::new(state.store.db.clone())?;
        Some(store.statuses(now).await?)
    } else {
        None
    };
    Ok(Health {
        servers,
        flows,
        directories,
        feeds,
        sandbox_pending,
    })
}

pub async fn import_feed(state: &AppState, actor: &Actor, name: &str) -> Result<usize, ApiError> {
    if !state.cfg.feeds.iter().any(|feed| feed.name == name) {
        return Err(ApiError::NotFound);
    }
    let Some(feeds) = &state.feeds else {
        return Err(ApiError::NotFound);
    };
    state
        .audit(actor, None, "feed.import", name, serde_json::Value::Null)
        .await?;
    feeds
        .import(name)
        .await
        .map_err(|err| ApiError::Conflict(format!("{name} was not imported: {err}")))
}

/// Health of everything the gateway relies on
///
/// The results of the last scheduled checks.
#[utoipa::path(get, path = "/api/v1/health", tag = "health",
    responses((status = 200, description = "Servers with problems first", body = Health), Errors))]
pub async fn get(
    State(state): State<AppState>,
    actor: Actor,
    TenantScope(scope): TenantScope,
) -> Result<Json<Health>, ApiError> {
    look(&state, &actor, scope).await.map(Json)
}

#[derive(Serialize, ToSchema)]
pub struct Imported {
    /// The feed's indicators in use after the import.
    pub indicators: usize,
}

/// Import a threat feed now
#[utoipa::path(post, path = "/api/v1/feeds/{name}/import", tag = "health",
    params(("name" = String, Path, description = "The feed's name in the configuration")),
    responses((status = 200, description = "Imported", body = Imported), Errors))]
pub async fn import(
    State(state): State<AppState>,
    actor: Actor,
    Path(name): Path<String>,
) -> Result<Json<Imported>, ApiError> {
    let indicators = import_feed(&state, &actor, &name).await?;
    Ok(Json(Imported { indicators }))
}
