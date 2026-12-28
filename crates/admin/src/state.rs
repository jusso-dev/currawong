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
use currawong_core::config::{Config, DomainRoute};
use currawong_dlp::encrypt::PortalStore;
use currawong_integrations::{directory_sync::DirectorySync, remediation::Remediator};
use currawong_quarantine::QuarantineStore;
use currawong_smtp::{
    exchange_health::{DomainCheck, HealthBoard},
    relay::Relay,
};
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

/// A DKIM key of the gateway's, and whether DNS has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningKey {
    pub selector: String,
    pub name: String,
    pub value: String,
    /// `pending`, `active` or `retired`.
    pub state: String,
    pub published: Result<bool, String>,
    /// Unix seconds: how long a retired key has to stay in DNS.
    pub until: Option<i64>,
}

/// What other servers find when a domain's mail comes through this gateway.
#[async_trait]
pub trait SendingCheck: Send + Sync {
    /// Host names, best first. Empty when there are none.
    async fn mx(&self, domain: &str) -> Result<Vec<String>, String>;
    /// `pass`, `fail`, `softfail`, `neutral`, `none`, `temperror` or
    /// `permerror`.
    async fn spf(&self, domain: &str, ip: std::net::IpAddr) -> Result<String, String>;
    /// This gateway signs outgoing mail when it has a key.
    fn signs(&self) -> bool;
    /// A key that waits is looked for in DNS only when `look` is set. Asked
    /// for before anybody could publish it, the answer "not there" is
    /// remembered by name servers for as long as an hour.
    async fn signing_keys(
        &self,
        tenant: &str,
        domain: &str,
        look: bool,
    ) -> Result<Vec<SigningKey>, String>;
    /// A new key that waits to be activated, with a selector that starts with
    /// `month`. `None` when there is one already.
    async fn make_key(
        &self,
        tenant: &str,
        domain: &str,
        month: &str,
    ) -> Result<Option<SigningKey>, String>;
    /// Sign no more as this tenant, for one domain or for all.
    async fn retire_keys(&self, tenant: &str, domain: Option<&str>) -> Result<(), String>;
    /// Sign with it from now on, and no more with the one before. `false` when
    /// DNS does not have it, and then nothing changes.
    async fn activate_key(
        &self,
        tenant: &str,
        domain: &str,
        selector: &str,
    ) -> Result<bool, String>;
}

/// Asks the mail servers behind a route whether they will take our mail.
#[async_trait]
pub trait RouteCheck: Send + Sync {
    /// `vetted`: the gateway's operator set the route, so its servers may
    /// have private addresses. `None` for a platform that is not probed.
    async fn check(&self, route: &DomainRoute, vetted: bool) -> Option<DomainCheck>;
}

/// Downloads a threat feed when asked.
#[async_trait]
pub trait FeedImport: Send + Sync {
    /// The feed's indicators in use afterwards.
    async fn import(&self, name: &str) -> Result<usize, String>;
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
    /// Removes delivered mail when an administrator asks.
    pub remediator: Arc<Remediator>,
    pub directory: Arc<DirectorySync>,
    /// The logins that the SMTP listeners check.
    pub relay: Arc<Relay>,
    /// The last Exchange health checks. Empty when they are off.
    pub exchange: HealthBoard,
    /// `None` when no feed is configured.
    pub feeds: Option<Arc<dyn FeedImport>>,
    /// Messages held for their recipients. `None` when the portal is off.
    pub portal: Option<Arc<PortalStore>>,
    /// Run before a domain is activated. `None` skips it.
    pub route_check: Option<Arc<dyn RouteCheck>>,
    /// Looks at MX, SPF and DKIM. `None` when nobody can.
    pub sending: Option<Arc<dyn SendingCheck>>,
    pub providers: Vec<Provider>,
    pub throttle: Throttle,
    /// Argon2 checks in flight: each needs about 19 MiB and a core.
    pub verify_slots: Arc<tokio::sync::Semaphore>,
    /// Checks of a domain's records in flight.
    pub dns_slots: tokio::sync::Semaphore,
    /// Publishing reads, then sets: one at a time, so an older view cannot
    /// replace a newer one.
    publishing: std::sync::Mutex<()>,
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
    pub remediator: Arc<Remediator>,
    pub directory: Arc<DirectorySync>,
    pub relay: Arc<Relay>,
    pub exchange: HealthBoard,
    pub feeds: Option<Arc<dyn FeedImport>>,
    pub portal: Option<Arc<PortalStore>>,
    pub route_check: Option<Arc<dyn RouteCheck>>,
    pub sending: Option<Arc<dyn SendingCheck>>,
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
            remediator: parts.remediator,
            directory: parts.directory,
            relay: parts.relay,
            exchange: parts.exchange,
            feeds: parts.feeds,
            portal: parts.portal,
            route_check: parts.route_check,
            sending: parts.sending,
            providers,
            throttle: Throttle::default(),
            verify_slots: Arc::new(tokio::sync::Semaphore::new(4)),
            dns_slots: tokio::sync::Semaphore::new(4),
            publishing: std::sync::Mutex::default(),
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
        let permit = Arc::clone(&self.verify_slots)
            .acquire_owned()
            .await
            .map_err(ApiError::internal)?;
        // The work goes on when the client hangs up, so it keeps the permit.
        self.run(move |state| {
            let _permit = permit;
            work(state)
        })
        .await
    }

    /// Publish tenants and domains to the rest of the gateway. Called after
    /// every change to them, and at start-up.
    pub async fn publish_tenants(&self) -> Result<(), ApiError> {
        self.run(|state| {
            let _alone = state.publishing.lock().unwrap_or_else(|e| e.into_inner());
            state.cfg.overlay.set(state.store.tenants.overlay()?);
            Ok(())
        })
        .await
    }
}
