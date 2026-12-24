//! Mailbox platforms: finding and removing a delivered message, listing the
//! people who can receive mail, and choosing the platform for a recipient.
use crate::{gworkspace::GoogleWorkspace, m365::M365};
use async_trait::async_trait;
use currawong_core::{
    config::{normalise_domain, LiveHandle, MailboxesConfig, RemovalMode, TenantConfig},
    ResidencyError, ResidencyGuard,
};
use currawong_store::{
    recipients::normalise, Lookup, Recipient, RecipientDirectory, RecipientLocation, State,
};
use std::{collections::BTreeMap, sync::Arc, time::Duration};

#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    /// The platform answered and has no such mailbox. Not a fault.
    #[error("no mailbox has this address")]
    NoMailbox,
    #[error("the platform is busy and asked to wait {} seconds", .0.as_secs())]
    Busy(Duration),
    /// Affects every mailbox on the platform until someone fixes it.
    #[error("credentials: {0}")]
    Auth(String),
    #[error("not reachable: {0}")]
    Unreachable(String),
    /// This mailbox only, and worth another try.
    #[error("{0}")]
    Retry(String),
    /// Trying again would give the same answer.
    #[error("{0}")]
    Refused(String),
    #[error(transparent)]
    Residency(#[from] ResidencyError),
}

impl ProviderError {
    pub fn is_final(&self) -> bool {
        matches!(self, Self::Refused(_) | Self::Residency(_))
    }

    /// Other mailboxes on the platform would fail the same way.
    pub fn is_outage(&self) -> bool {
        matches!(self, Self::Busy(_) | Self::Auth(_) | Self::Unreachable(_))
    }
}

/// One copy of a message in a mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// The platform's own name for the mailbox.
    pub mailbox: String,
    pub id: String,
    /// EWS needs it beside the id. Empty elsewhere.
    pub change_key: String,
    /// Unix seconds. `None` when the platform does not say.
    pub received_at: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    pub items: Vec<Item>,
    /// Copies already in the quarantine folder or the trash.
    pub already_removed: usize,
}

/// Who a group address delivers to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Members {
    pub addresses: Vec<String>,
    /// The group keeps a copy of its own that no API can remove.
    pub keeps_copy: bool,
}

/// Microsoft Graph, Gmail or Exchange Web Services.
#[async_trait]
pub trait MailboxProvider: Send + Sync {
    /// `m365`, `google_workspace` or `exchange_ews`: the event's `provider`
    /// and the recipient directory's source.
    fn name(&self) -> &'static str;

    /// Copies of the message anywhere the user could have moved it. Only
    /// items whose Message-ID is exactly `internet_message_id` are returned.
    async fn find(&self, mailbox: &str, internet_message_id: &str) -> Result<Found, ProviderError>;

    /// Move the item out of the user's sight. Never deletes it for good.
    async fn remove(&self, item: &Item, mode: RemovalMode) -> Result<(), ProviderError>;

    /// The members of the group at `address`, or `None` when it is not a group.
    async fn members(&self, address: &str) -> Result<Option<Members>, ProviderError>;

    /// Every address that accepts mail. An error when the list may be
    /// incomplete: `recipients.validate` would refuse whoever is missing.
    async fn sync_directory(&self) -> Result<Vec<Recipient>, ProviderError>;
}

type Provider = Arc<dyn MailboxProvider>;

#[derive(Clone, Default)]
struct Platforms {
    domains: Vec<String>,
    cloud: Option<Provider>,
    on_prem: Option<Provider>,
    sync: bool,
}

/// The platforms to ask about one recipient, in order. The next is asked only
/// when the one before says it has no such mailbox.
pub struct Route {
    /// The mailbox's primary address.
    pub mailbox: String,
    pub providers: Vec<Provider>,
}

/// Chooses the platform for each recipient.
pub struct Router {
    tenants: BTreeMap<String, Platforms>,
    directory: RecipientDirectory,
    live: LiveHandle,
}

impl Router {
    pub fn new(directory: RecipientDirectory) -> Self {
        Self {
            tenants: BTreeMap::new(),
            directory,
            live: LiveHandle::default(),
        }
    }

    /// Count domains added in the admin UI as their tenant's own.
    pub fn with_live(mut self, live: LiveHandle) -> Self {
        self.live = live;
        self
    }

    /// `cloud` is Microsoft 365 or Google Workspace; `on_prem` is Exchange
    /// Server. `sync` reads the directory from `cloud` on a schedule.
    pub fn with_tenant(
        mut self,
        tenant: &TenantConfig,
        cloud: Option<Provider>,
        on_prem: Option<Provider>,
        sync: bool,
    ) -> Self {
        let domains = tenant.domains.iter().map(|d| normalise_domain(d)).collect();
        self.tenants.insert(
            tenant.id.clone(),
            Platforms {
                domains,
                cloud,
                on_prem,
                sync,
            },
        );
        self
    }

    pub fn from_config(
        cfg: &MailboxesConfig,
        tenants: &[TenantConfig],
        guard: &Arc<ResidencyGuard>,
        state: &State,
    ) -> Result<Self, ProviderError> {
        check_build(cfg).map_err(ProviderError::Refused)?;
        let mut router = Self::new(state.recipients.clone());
        for tenant in tenants {
            let on_prem = on_premises(cfg, &tenant.id, guard, state)?;
            let (mut cloud, mut sync) = (None, false);
            if let Some(m365) = cfg.m365.iter().find(|c| c.tenant == tenant.id) {
                let hybrid = on_prem.is_some();
                let provider = M365::new(m365, &cfg.quarantine_folder, hybrid, guard, state)?;
                cloud = Some(Arc::new(provider) as Provider);
                sync = m365.sync_directory;
            }
            if let Some(google) = cfg.google_workspace.iter().find(|c| c.tenant == tenant.id) {
                cloud = Some(Arc::new(GoogleWorkspace::new(google, guard, state)?) as Provider);
                sync = google.sync_directory;
            }
            router = router.with_tenant(tenant, cloud, on_prem, sync);
        }
        Ok(router)
    }

    /// Whether `address` is in one of the tenant's own domains.
    pub fn owns(&self, tenant: &str, address: &str) -> bool {
        let address = normalise(address);
        let Some((_, domain)) = address.rsplit_once('@') else {
            return false;
        };
        self.tenants
            .get(tenant)
            .is_some_and(|platforms| platforms.domains.iter().any(|d| d == domain))
            || self
                .live
                .load()
                .domains
                .iter()
                .any(|live| live.tenant_id == tenant && live.domain == domain)
    }

    /// Cloud mailboxes go to Graph or Gmail and on-premises ones to EWS, with
    /// no second choice. When the location is not known and the tenant has
    /// both, the on-premises server is asked first, as it is for mail
    /// delivery; the cloud is asked only when that server has no such
    /// mailbox. A cloud mailbox is never tried over EWS.
    pub fn route(&self, tenant: &str, address: &str) -> Result<Route, ProviderError> {
        let refused = |text: String| ProviderError::Refused(text);
        let platforms = self
            .tenants
            .get(tenant)
            .ok_or_else(|| refused("no mailbox platform is set up for this tenant".into()))?;
        let known = self
            .directory
            .lookup(address)
            .map_err(|err| ProviderError::Retry(err.to_string()))?;
        let (mailbox, location) = match known {
            // Another tenant's entry says nothing about this one.
            Lookup::Known {
                tenant_id,
                recipient,
            } if tenant_id == tenant => (recipient.mailbox, recipient.location),
            _ => (normalise(address), RecipientLocation::Auto),
        };
        let (cloud, on_prem) = (platforms.cloud.clone(), platforms.on_prem.clone());
        let providers: Vec<Provider> = match location {
            RecipientLocation::Cloud => cloud.into_iter().collect(),
            RecipientLocation::OnPrem => on_prem.into_iter().collect(),
            RecipientLocation::Auto => on_prem.into_iter().chain(cloud).collect(),
        };
        if providers.is_empty() {
            return Err(refused(match location {
                RecipientLocation::Cloud => format!(
                    "this is a cloud mailbox and tenant {tenant} has no Microsoft 365 or \
                     Google Workspace connection"
                ),
                RecipientLocation::OnPrem => format!(
                    "this is an on-premises mailbox and tenant {tenant} has no Exchange \
                     Web Services connection"
                ),
                RecipientLocation::Auto => {
                    format!("tenant {tenant} has no mailbox platform configured")
                }
            }));
        }
        Ok(Route { mailbox, providers })
    }

    /// Tenants whose directory is read from the cloud platform.
    pub fn directories(&self) -> Vec<(String, Provider)> {
        self.tenants
            .iter()
            .filter(|(_, platforms)| platforms.sync)
            .filter_map(|(id, platforms)| Some((id.clone(), platforms.cloud.clone()?)))
            .collect()
    }
}

/// Settings this binary cannot honour. Part of `--check-config`.
pub fn check_build(cfg: &MailboxesConfig) -> Result<(), String> {
    if !cfg!(feature = "ews") && !cfg.exchange_ews.is_empty() {
        return Err(
            "mailboxes.exchange_ews is configured, but this build of currawongd has no EWS \
             support. Install the packaged build, or build with `--features ews`"
                .into(),
        );
    }
    Ok(())
}

#[cfg(feature = "ews")]
fn on_premises(
    cfg: &MailboxesConfig,
    tenant: &str,
    guard: &Arc<ResidencyGuard>,
    state: &State,
) -> Result<Option<Provider>, ProviderError> {
    cfg.exchange_ews
        .iter()
        .find(|c| c.tenant == tenant)
        .map(|c| {
            crate::exchange_ews::ExchangeEws::new(c, &cfg.quarantine_folder, guard, state)
                .map(|provider| Arc::new(provider) as Provider)
        })
        .transpose()
}

#[cfg(not(feature = "ews"))]
fn on_premises(
    _: &MailboxesConfig,
    _: &str,
    _: &Arc<ResidencyGuard>,
    _: &State,
) -> Result<Option<Provider>, ProviderError> {
    Ok(None)
}
