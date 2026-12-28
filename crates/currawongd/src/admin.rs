//! The admin server, and the `currawongd admin` commands that work without it.
use crate::{exchange::Probers, ThreatIntel};
use currawong_admin::{
    auth::users::{normalise_email, valid_email, Lifetimes, NewUser, UserStore},
    rbac::parse_role,
    routes::users::one_time_password,
    server::{self, Acceptor},
    state::{AppState, FeedImport, Parts, SendingCheck, SigningKey, TxtLookup},
};
use currawong_auth::{generate, now_secs, AuthChecker, KeyStore, StoredKey, RETIRED_PUBLISH_SECS};
use currawong_core::{
    config::Config,
    vitals::{self, Dkim},
};
use currawong_dlp::encrypt::PortalStore;
use currawong_integrations::{directory_sync::DirectorySync, remediation::Remediator};
use currawong_quarantine::{QuarantineStore, Role};
use currawong_smtp::{
    dns::{DnsLookup, HickoryDns},
    exchange_health::HealthBoard,
    relay::Relay,
    tls::TlsManager,
};
use currawong_spool::Spool;
use currawong_store::{AuditEntry, State, TenantKind};
use std::{sync::Arc, time::Duration};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

/// Give the configuration file's tenants their rows, and publish the
/// tenants and domains in the database. Needed whether or not the admin
/// server runs: they keep receiving mail.
pub fn publish_tenants(cfg: &Config, state: &State) -> Result<(), String> {
    state
        .tenants
        .sync_managed(&cfg.relay.tenants)
        .and_then(|()| state.tenants.overlay())
        .map(|overlay| cfg.overlay.set(overlay))
        .map_err(|err| err.to_string())
}

struct Txt(HickoryDns);

#[async_trait::async_trait]
impl TxtLookup for Txt {
    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        self.0.lookup_txt(name).await.map_err(|err| err.to_string())
    }
}

/// Looks at a domain as other mail servers do, and keeps its signing keys.
struct Sending {
    dns: HickoryDns,
    auth: AuthChecker,
    /// The store that mail is signed from: it forgets what it had in memory
    /// when a key changes. `None` when this gateway does not sign.
    keys: Option<Arc<KeyStore>>,
}

fn signing_key(key: &StoredKey, published: Result<bool, String>) -> SigningKey {
    let until = |retired: u64| (retired + RETIRED_PUBLISH_SECS) as i64;
    SigningKey {
        published,
        selector: key.selector.clone(),
        name: key.dns_name(),
        value: key.public_txt.clone(),
        state: key.state().into(),
        until: key.retired_at.map(until),
    }
}

impl Sending {
    async fn with_keys<T: Send + 'static>(
        &self,
        work: impl FnOnce(&KeyStore) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        let keys = self.keys.clone().ok_or("this gateway does not sign")?;
        tokio::task::spawn_blocking(move || work(&keys))
            .await
            .map_err(|err| err.to_string())?
    }
}

/// Whether DNS has `key`. A record that is not there is an answer, and an error
/// is not.
async fn published(
    dns: &dyn DnsLookup,
    auth: &AuthChecker,
    key: &StoredKey,
) -> Result<bool, String> {
    match dns.lookup_txt(&key.dns_name()).await {
        Err(err) => Err(err.to_string()),
        Ok(found) if found.is_empty() => Ok(false),
        Ok(_) => auth.dkim_record_published(key).await,
    }
}

/// Whether DNS has each of the `active` keys. A failed lookup says nothing
/// about the record, so one that was missing the `last` time still is.
async fn look_up_keys(
    active: &[StoredKey],
    dns: &dyn DnsLookup,
    auth: &AuthChecker,
    last: &Dkim,
) -> Dkim {
    let mut found = Dkim::default();
    for key in active {
        let name = key.dns_name();
        match published(dns, auth, key).await {
            Ok(true) => found.good += 1,
            Ok(false) => {
                tracing::error!(%name, "DNS does not have a DKIM key that mail is signed with");
                found.missing.push(name);
            }
            Err(err) => {
                tracing::warn!(%name, %err, "DKIM record not looked up");
                match last.missing.contains(&name) {
                    true => found.missing.push(name),
                    false => found.unknown += 1,
                }
            }
        }
    }
    found
}

/// Every hour: see whether DNS still has the keys that mail is signed with,
/// for the admin UI.
pub async fn watch_signing_keys(
    keys: Arc<KeyStore>,
    dns: Arc<HickoryDns>,
    auth: AuthChecker,
    shutdown: CancellationToken,
) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    let mut last = Dkim::default();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tick.tick() => {}
        }
        let store = Arc::clone(&keys);
        let active = match tokio::task::spawn_blocking(move || store.active()).await {
            Ok(Ok(active)) => active,
            Ok(Err(err)) => {
                tracing::error!(%err, "DKIM keys not read");
                continue;
            }
            Err(_) => continue,
        };
        last = look_up_keys(&active, dns.as_ref(), &auth, &last).await;
        let found = last.clone();
        vitals::update(|seen| seen.dkim = Some(found));
    }
}

#[async_trait::async_trait]
impl SendingCheck for Sending {
    async fn mx(&self, domain: &str) -> Result<Vec<String>, String> {
        let mut found = self.dns.lookup_mx(domain).await?;
        found.sort();
        Ok(found.into_iter().map(|(_, host)| host).collect())
    }

    async fn spf(&self, domain: &str, ip: std::net::IpAddr) -> Result<String, String> {
        Ok(self.auth.spf(domain, ip).await)
    }

    fn signs(&self) -> bool {
        self.keys.is_some()
    }

    async fn signing_keys(
        &self,
        tenant: &str,
        domain: &str,
        look: bool,
    ) -> Result<Vec<SigningKey>, String> {
        if !self.signs() {
            return Ok(Vec::new());
        }
        let (tenant, domain) = (tenant.to_string(), domain.to_string());
        let found = self
            .with_keys(move |keys| keys.publishable_keys(&tenant, &domain, now_secs()))
            .await?;
        let mut all = Vec::new();
        for key in found {
            let published = match key.state() {
                "active" => published(&self.dns, &self.auth, &key).await,
                "pending" if look => published(&self.dns, &self.auth, &key).await,
                _ => Ok(false),
            };
            all.push(signing_key(&key, published));
        }
        Ok(all)
    }

    async fn make_key(
        &self,
        tenant: &str,
        domain: &str,
        month: &str,
    ) -> Result<Option<SigningKey>, String> {
        let (tenant, domain) = (tenant.to_string(), domain.to_string());
        let month = month.to_string();
        let made = self.with_keys(move |keys| {
            // RSA: not every receiver can check Ed25519.
            keys.insert_new(generate(&tenant, &domain, &month, "rsa")?, &month)
        });
        Ok(made.await?.map(|key| signing_key(&key, Ok(false))))
    }

    async fn retire_keys(&self, tenant: &str, domain: Option<&str>) -> Result<(), String> {
        if !self.signs() {
            return Ok(());
        }
        let (tenant, domain) = (tenant.to_string(), domain.map(str::to_string));
        self.with_keys(move |keys| keys.retire_all(&tenant, domain.as_deref(), now_secs()))
            .await
    }

    async fn activate_key(
        &self,
        tenant: &str,
        domain: &str,
        selector: &str,
    ) -> Result<bool, String> {
        let (tenant, domain, selector) =
            (tenant.to_string(), domain.to_string(), selector.to_string());
        let key = self
            .with_keys(move |keys| keys.find(&tenant, &domain, &selector))
            .await?
            .filter(|key| key.state() == "pending")
            .ok_or("no such key waits")?;
        if !published(&self.dns, &self.auth, &key).await? {
            return Ok(false);
        }
        self.with_keys(move |keys| keys.activate(&key.id, now_secs()))
            .await?;
        Ok(true)
    }
}

/// What the admin server shares with the rest of the daemon.
pub struct AdminParts {
    pub cfg: Arc<Config>,
    pub state: State,
    pub quarantine: QuarantineStore,
    pub spool: Arc<Spool>,
    pub tls: Option<Arc<TlsManager>>,
    pub remediator: Arc<Remediator>,
    pub directory: Arc<DirectorySync>,
    pub relay: Arc<Relay>,
    /// Empty when the scheduled Exchange checks are off.
    pub exchange: HealthBoard,
    pub feeds: Option<Arc<ThreatIntel>>,
    /// The store the portal itself uses: changes to a record take its lock.
    pub portal: Option<Arc<PortalStore>>,
    /// `None` when outgoing mail is not signed here.
    pub keys: Option<Arc<KeyStore>>,
}

/// Bind `admin.listen` and serve until shutdown. Does nothing when
/// `admin.enabled` is off.
pub async fn start(parts: AdminParts, shutdown: CancellationToken) -> Result<(), String> {
    let admin = parts.cfg.admin.clone();
    if !admin.enabled {
        return Ok(());
    }
    let acceptor: Option<Acceptor> = match (admin.tls, parts.tls) {
        (false, _) => None,
        (true, Some(tls)) => Some(Arc::new(move || tls.acceptor().as_ref().clone())),
        (true, None) => return Err("admin.tls is on and the gateway has no certificate".into()),
    };
    let dns = HickoryDns::system().map_err(|err| err.to_string())?;
    let parts_cfg = Arc::clone(&parts.cfg);
    let probers = Probers::new(&parts.cfg, Arc::new(dns));
    let app = AppState::new(Parts {
        cfg: parts.cfg,
        store: parts.state,
        quarantine: parts.quarantine,
        spool: parts.spool,
        dns: Arc::new(Txt(HickoryDns::system().map_err(|err| err.to_string())?)),
        remediator: parts.remediator,
        directory: parts.directory,
        relay: parts.relay,
        exchange: parts.exchange,
        feeds: parts.feeds.map(|feeds| feeds as Arc<dyn FeedImport>),
        portal: parts.portal,
        sending: Some(Arc::new(Sending {
            dns: HickoryDns::system().map_err(|err| err.to_string())?,
            auth: AuthChecker::new(&parts_cfg.auth.authserv_id)?,
            keys: parts.keys,
        })),
        route_check: Some(Arc::new(probers)),
    })?;
    if !app
        .users
        .has_platform_admin()
        .map_err(|err| err.to_string())?
    {
        tracing::warn!(
            "nobody can administer this gateway yet: run `currawongd admin create-user`"
        );
    }
    let listener = TcpListener::bind(&admin.listen)
        .await
        .map_err(|err| format!("admin.listen {}: {err}", admin.listen))?;
    tracing::info!(bind = %admin.listen, url = %admin.base_url, "admin listening");
    let router = currawong_admin::router(app);
    tokio::spawn(async move {
        if let Err(err) = server::serve(listener, acceptor, router, shutdown).await {
            tracing::error!(%err, "admin server stopped");
        }
    });
    Ok(())
}

/// Hourly: count usage per tenant from the message log.
pub async fn count_usage(state: State, shutdown: CancellationToken) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tick.tick() => {}
        }
        let usage = state.usage.clone();
        let now = time::OffsetDateTime::now_utc();
        match tokio::task::spawn_blocking(move || usage.roll_up(now)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => tracing::error!(%err, "usage not counted, will retry"),
            Err(err) => tracing::error!(%err, "usage not counted, will retry"),
        }
    }
}

#[derive(clap::Subcommand)]
pub enum AdminCommand {
    /// Create an account and print its one-time password.
    CreateUser {
        #[arg(long)]
        email: String,
        #[arg(long)]
        name: String,
        /// platform_admin, msp_admin, tenant_admin, auditor or end_user.
        #[arg(long, default_value = "platform_admin")]
        role: String,
        /// The tenant the person belongs to. Every role but platform_admin
        /// and a platform-wide auditor needs one.
        #[arg(long)]
        tenant: Option<String>,
    },
    /// Print a new one-time password and clear the authenticator.
    ResetUser {
        #[arg(long)]
        email: String,
    },
    /// Check the audit log for changed or missing entries.
    VerifyAudit,
}

/// The daemon may be running. Files that root makes here are handed to the
/// user it runs as (`handover`).
pub fn run(cfg: &Config, command: AdminCommand) -> Result<String, String> {
    let state = State::open(&cfg.state).map_err(|err| err.to_string())?;
    let fail = |err: currawong_store::StoreError| err.to_string();
    state
        .tenants
        .sync_managed(&cfg.relay.tenants)
        .map_err(fail)?;
    let lifetimes = Lifetimes {
        idle: i64::from(cfg.admin.session_idle_minutes) * 60,
        max: i64::from(cfg.admin.session_max_hours) * 3600,
    };
    let users = UserStore::new(state.db.clone(), state.sealer.clone(), lifetimes).map_err(fail)?;
    let note = |action: &str, tenant: Option<&str>, email: &str| {
        let entry = AuditEntry::new("command line", tenant, action, email);
        state.audit.append(&entry).map(|_| ()).map_err(fail)
    };
    let tell = |email: &str, password: &str| {
        format!(
            "{email}\none-time password: {password}\n\nIt works once, at {}. They then choose \
             their own password and set up an authenticator app.\n",
            if cfg.admin.base_url.is_empty() {
                "the admin address (set admin.base_url)"
            } else {
                &cfg.admin.base_url
            }
        )
    };
    match command {
        AdminCommand::CreateUser {
            email,
            name,
            role,
            tenant,
        } => {
            let email = normalise_email(&email);
            if !valid_email(&email) {
                return Err(format!("{email:?} is not an email address"));
            }
            let role = parse_role(&role).ok_or_else(|| format!("{role:?} is not a role"))?;
            match (role, &tenant) {
                (Role::PlatformAdmin, Some(_)) => {
                    return Err("a platform administrator belongs to no tenant".into())
                }
                (Role::PlatformAdmin | Role::Auditor, None) => {}
                (_, None) => return Err(format!("--tenant is needed for {}", role.as_str())),
                (role, Some(id)) => {
                    let found = state
                        .tenants
                        .get(id)
                        .map_err(|err| format!("{id}: {err}"))?;
                    if role == Role::MspAdmin && found.kind != TenantKind::Msp {
                        return Err(format!("{id} is not an MSP"));
                    }
                }
            }
            let password = one_time_password();
            let new = NewUser {
                email: email.clone(),
                name,
                role,
                tenant_id: tenant.clone(),
            };
            users
                .create(&new, Some(&password))
                .map_err(fail)?
                .ok_or_else(|| format!("{email} already has an account: use reset-user"))?;
            note("user.create", tenant.as_deref(), &email)?;
            Ok(tell(&email, &password))
        }
        AdminCommand::ResetUser { email } => {
            let user = users
                .by_email(&email)
                .map_err(fail)?
                .ok_or_else(|| format!("{email} has no account"))?;
            note("user.reset", user.tenant_id.as_deref(), &user.email)?;
            let password = one_time_password();
            users.clear_totp(&user.id).map_err(fail)?;
            users.unlink_subject(&user.id).map_err(fail)?;
            users
                .set_password(&user.id, &password, true)
                .map_err(fail)?;
            Ok(tell(&user.email, &password))
        }
        AdminCommand::VerifyAudit => state
            .audit
            .verify_chain()
            .map(|rows| format!("the audit log is intact: {rows} entries checked\n"))
            .map_err(|err| err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_administrator_is_made_on_the_command_line() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.state.database = dir.path().join("state.sqlite");
        cfg.state.key_path = dir.path().join("state.key");
        let create = |email: &str, role: &str, tenant: Option<&str>| {
            run(
                &cfg,
                AdminCommand::CreateUser {
                    email: email.into(),
                    name: "Root".into(),
                    role: role.into(),
                    tenant: tenant.map(str::to_string),
                },
            )
        };
        let out = create("Root@Example.com.au", "platform_admin", None).unwrap();
        assert!(out.starts_with("root@example.com.au\none-time password: "));
        for (role, tenant) in [
            ("platform_admin", None),
            ("king", None),
            ("tenant_admin", None),
            ("tenant_admin", Some("missing")),
            ("platform_admin", Some("missing")),
        ] {
            assert!(
                create("root@example.com.au", role, tenant).is_err(),
                "{role}"
            );
        }
        let reset = AdminCommand::ResetUser {
            email: "root@example.com.au".into(),
        };
        assert_ne!(run(&cfg, reset).unwrap(), out);
        let checked = run(&cfg, AdminCommand::VerifyAudit).unwrap();
        assert!(checked.contains("2 entries"), "{checked}");
    }

    #[tokio::test]
    async fn a_failed_lookup_is_not_a_missing_dkim_record() {
        let make = |domain| generate("acme", domain, "s1", "ed25519").unwrap();
        let keys = [make("a.example"), make("b.example")];
        let auth = AuthChecker::new("gw.example").unwrap();
        let mut dns = currawong_smtp::dns::MapDns::new();
        dns.nxdomain.insert(keys[0].dns_name());
        dns.bogus.insert(keys[1].dns_name());
        let first = look_up_keys(&keys, &dns, &auth, &Dkim::default()).await;
        assert_eq!(first.missing, [keys[0].dns_name()]);
        assert_eq!((first.good, first.unknown), (0, 1));

        // Still missing when nothing answers.
        dns.nxdomain.clear();
        dns.bogus.insert(keys[0].dns_name());
        let second = look_up_keys(&keys, &dns, &auth, &first).await;
        assert_eq!(second, first);
    }
}
