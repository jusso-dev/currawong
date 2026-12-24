//! What the admin server needs, shared by every request.
use crate::{
    auth::{
        oidc::Provider,
        throttle::Throttle,
        users::{Lifetimes, UserStore},
    },
    error::ApiError,
};
use async_trait::async_trait;
use currawong_core::{
    config::{Config, DomainRoute},
    VerdictSink,
};
use currawong_quarantine::QuarantineStore;
use currawong_spool::Spool;
use currawong_store::State as Store;
use ipnet::IpNet;
use std::sync::Arc;

/// TXT lookups for domain verification.
#[async_trait]
pub trait TxtLookup: Send + Sync {
    /// Every TXT string at `name`; empty when there is none.
    async fn txt(&self, name: &str) -> Result<Vec<String>, String>;
}

/// Asks the mail server behind a route whether it will take our mail.
#[async_trait]
pub trait RouteCheck: Send + Sync {
    async fn check(&self, route: &DomainRoute) -> RouteReport;
}

#[derive(Debug, Clone, Default)]
pub struct RouteReport {
    pub ok: bool,
    pub lines: Vec<RouteLine>,
}

#[derive(Debug, Clone)]
pub struct RouteLine {
    pub host: String,
    pub ok: bool,
    /// Plain words for the person setting it up.
    pub message: String,
}

impl RouteReport {
    pub fn problems(&self) -> Vec<String> {
        self.lines
            .iter()
            .filter(|line| !line.ok)
            .map(|line| format!("{}: {}.", line.host, line.message.trim_end_matches('.')))
            .collect()
    }
}

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

pub struct Inner {
    pub cfg: Arc<Config>,
    pub store: Store,
    pub users: UserStore,
    pub quarantine: QuarantineStore,
    pub spool: Arc<Spool>,
    pub dns: Arc<dyn TxtLookup>,
    /// Removes delivered mail when an administrator asks. `None` when no
    /// mailbox provider is configured.
    pub verdicts: Option<Arc<dyn VerdictSink>>,
    /// Run before a domain is activated. `None` skips it.
    pub route_check: Option<Arc<dyn RouteCheck>>,
    pub providers: Vec<Provider>,
    pub throttle: Throttle,
    /// Argon2 checks in flight: each needs about 19 MiB and a core.
    pub verify_slots: tokio::sync::Semaphore,
    pub proxies: Vec<IpNet>,
}

impl std::ops::Deref for AppState {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.0
    }
}

/// The parts the daemon supplies.
pub struct Parts {
    pub cfg: Arc<Config>,
    pub store: Store,
    pub quarantine: QuarantineStore,
    pub spool: Arc<Spool>,
    pub dns: Arc<dyn TxtLookup>,
    pub verdicts: Option<Arc<dyn VerdictSink>>,
    pub route_check: Option<Arc<dyn RouteCheck>>,
}

impl AppState {
    pub fn new(parts: Parts) -> Result<Self, String> {
        let admin = &parts.cfg.admin;
        let users = UserStore::new(
            parts.store.db.clone(),
            parts.store.sealer.clone(),
            Lifetimes {
                idle: i64::from(admin.session_idle_minutes) * 60,
                max: i64::from(admin.session_max_hours) * 3600,
            },
        )
        .map_err(|err| err.to_string())?;
        let providers = admin
            .oidc
            .iter()
            .map(Provider::new)
            .collect::<Result<Vec<_>, _>>()?;
        let proxies = admin
            .trusted_proxies
            .iter()
            .map(|net| {
                net.parse()
                    .map_err(|err| format!("admin.trusted_proxies {net}: {err}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self(Arc::new(Inner {
            cfg: parts.cfg,
            store: parts.store,
            users,
            quarantine: parts.quarantine,
            spool: parts.spool,
            dns: parts.dns,
            verdicts: parts.verdicts,
            route_check: parts.route_check,
            providers,
            throttle: Throttle::default(),
            verify_slots: tokio::sync::Semaphore::new(4),
            proxies,
        })))
    }

    /// Database work, off the async threads.
    pub async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce(&AppState) -> Result<T, ApiError> + Send + 'static,
    ) -> Result<T, ApiError> {
        let state = self.clone();
        tokio::task::spawn_blocking(move || work(&state))
            .await
            .map_err(ApiError::internal)?
    }

    /// Password hashing and checking: slow, so few at once.
    pub async fn run_slow<T: Send + 'static>(
        &self,
        work: impl FnOnce(&AppState) -> Result<T, ApiError> + Send + 'static,
    ) -> Result<T, ApiError> {
        let _permit = self
            .verify_slots
            .acquire()
            .await
            .map_err(ApiError::internal)?;
        self.run(work).await
    }

    /// Publish tenants and domains to the rest of the gateway. Called after
    /// every change to them, and at start-up.
    pub async fn publish_tenants(&self) -> Result<(), ApiError> {
        self.run(|state| {
            state.cfg.overlay.set(state.store.tenants.overlay()?);
            Ok(())
        })
        .await
    }
}
