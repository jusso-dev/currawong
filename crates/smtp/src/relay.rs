//! Trusted networks and SMTP AUTH credentials for outbound relay.
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use currawong_core::{
    config::{LiveHandle, TenantConfig},
    secret::private_database,
};
use currawong_integrations::export::{self, Event, EventKind};
use dashmap::DashMap;
use ipnet::IpNet;
use rusqlite::{params, Connection, OptionalExtension};
use std::{
    net::IpAddr,
    path::Path,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

/// Failed AUTH attempts one source (an IPv4 address or an IPv6 /64) or one
/// username may make inside `FAILURE_WINDOW`.
const MAX_FAILURES: u32 = 10;
const FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
/// Failure counters kept at once. When full, expired windows are swept at
/// most once a minute and new keys are not tracked until there is room.
const MAX_TRACKED: usize = 10_000;
const SWEEP_EVERY: Duration = Duration::from_secs(60);
/// Argon2 verifications in flight at once. Each needs about 19 MiB and a core.
pub const MAX_CONCURRENT_VERIFY: usize = 4;

/// Result of `Relay::login`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Login {
    Accepted(AuthContext),
    Rejected,
    /// Too many recent failures for this source or username. No verify ran.
    Locked,
    Unavailable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthContext {
    pub tenant_id: String,
    pub principal: String,
    pub senders: Senders,
}

/// The MAIL FROM addresses a connection may use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Senders {
    /// A trusted network: any address in the tenant's domains, and others
    /// where `Config::relays_foreign_senders` says so.
    Network,
    /// The SMTP AUTH login of a mail server: any address in the tenant's
    /// domains, and the null sender for its bounces.
    Domains,
    /// Any other SMTP AUTH login: only these, in lower case.
    Listed(Vec<String>),
}

/// An SMTP AUTH login as an operator sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayLogin {
    pub tenant_id: String,
    pub username: String,
    pub senders: Senders,
}

/// Stored in place of an address for [`Senders::Domains`].
const ANY_SENDER: &str = "*";

#[derive(Debug, Clone)]
pub struct Tenant {
    pub id: String,
    pub domains: Vec<String>,
    pub cidrs: Vec<IpNet>,
}

pub struct Relay {
    tenants: Vec<Tenant>,
    /// Tenants and domains added while running.
    live: LiveHandle,
    conn: Option<Mutex<Connection>>,
    failures: DashMap<String, (u32, Instant)>,
    last_sweep: Mutex<Instant>,
    verify_slots: tokio::sync::Semaphore,
    in_flight: AtomicUsize,
    peak_in_flight: AtomicUsize,
    verifies: AtomicU64,
}

impl Relay {
    pub fn open(database: &Path, tenants: &[TenantConfig]) -> Result<Self, String> {
        let tenants = tenants
            .iter()
            .map(|tenant| {
                let cidrs = tenant
                    .trusted_cidrs
                    .iter()
                    .map(|cidr| {
                        cidr.parse::<IpNet>()
                            .map_err(|err| format!("{cidr}: {err}"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Tenant {
                    id: tenant.id.clone(),
                    domains: tenant
                        .domains
                        .iter()
                        .map(|domain| domain.to_ascii_lowercase())
                        .collect(),
                    cidrs,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        if let Some(parent) = database.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
            }
        }
        private_database(database).map_err(|err| err.to_string())?;
        let conn = Connection::open(database).map_err(|err| err.to_string())?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS relay_credentials (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                username TEXT NOT NULL UNIQUE,
                argon2_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS relay_addresses (
                username TEXT NOT NULL,
                address TEXT NOT NULL,
                PRIMARY KEY (username, address)
            );",
        )
        .map_err(|err| err.to_string())?;
        Ok(Self {
            tenants,
            live: LiveHandle::default(),
            conn: Some(Mutex::new(conn)),
            failures: DashMap::new(),
            last_sweep: Mutex::new(Instant::now()),
            verify_slots: tokio::sync::Semaphore::new(MAX_CONCURRENT_VERIFY),
            in_flight: AtomicUsize::new(0),
            peak_in_flight: AtomicUsize::new(0),
            verifies: AtomicU64::new(0),
        })
    }

    pub fn empty() -> Self {
        Self {
            tenants: Vec::new(),
            live: LiveHandle::default(),
            conn: None,
            failures: DashMap::new(),
            last_sweep: Mutex::new(Instant::now()),
            verify_slots: tokio::sync::Semaphore::new(MAX_CONCURRENT_VERIFY),
            in_flight: AtomicUsize::new(0),
            peak_in_flight: AtomicUsize::new(0),
            verifies: AtomicU64::new(0),
        }
    }

    /// Also use the tenants the admin API adds (`Config::overlay`).
    pub fn with_live(mut self, live: LiveHandle) -> Self {
        self.live = live;
        self
    }

    /// `ip` is in the tenant's own trusted networks.
    pub fn trusts(&self, tenant_id: &str, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.tenants
            .iter()
            .filter(|tenant| tenant.id == tenant_id)
            .any(|tenant| tenant.cidrs.iter().any(|net| net.contains(&ip)))
    }

    /// The tenant whose trusted network holds `ip`: the longest prefix, and
    /// the configuration file on a tie. A suspended tenant has none. Later
    /// steps ask `LiveView::trusted_tenant`, which has to give the same answer.
    pub fn tenant_for_ip(&self, ip: IpAddr) -> Option<Tenant> {
        let ip = ip.to_canonical();
        let live = self.live.load();
        let configured = self
            .tenants
            .iter()
            .filter(|tenant| !live.suspended.contains(&tenant.id))
            .filter_map(|tenant| {
                let nets = tenant.cidrs.iter().filter(|net| net.contains(&ip));
                Some((tenant, nets.map(|net| net.prefix_len()).max()?))
            })
            .max_by_key(|(_, len)| *len);
        match (configured, live.tenant_for_ip(ip)) {
            (Some((tenant, len)), Some((_, live_len))) if len >= live_len => Some(tenant.clone()),
            (_, Some((tenant, _))) => Some(Tenant {
                id: tenant.id.clone(),
                domains: Vec::new(),
                cidrs: tenant.nets.clone(),
            }),
            (Some((tenant, _)), None) => Some(tenant.clone()),
            (None, None) => None,
        }
    }

    /// Whether the tenant may send as `domain`. A domain added in the admin
    /// UI counts only once it is verified and active.
    pub fn owns_domain(&self, tenant_id: &str, domain: &str) -> bool {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        let live = self.live.load();
        if live.suspended.iter().any(|id| id == tenant_id) {
            return false;
        }
        self.tenants.iter().any(|tenant| {
            tenant.id == tenant_id
                && tenant
                    .domains
                    .iter()
                    .any(|owned| owned.eq_ignore_ascii_case(&domain))
        }) || live
            .domains
            .iter()
            .any(|owned| owned.tenant_id == tenant_id && owned.domain == domain)
    }

    pub fn upsert_credential(
        &self,
        tenant_id: &str,
        username: &str,
        password: &str,
    ) -> Result<(), String> {
        let hash = hash_password(password)?;
        let id = format!("{tenant_id}:{username}");
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO relay_credentials (id, tenant_id, username, argon2_hash)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET argon2_hash = excluded.argon2_hash",
                params![id, tenant_id, username, hash],
            )
            .map_err(|err| err.to_string())?;
            Ok(())
        })
    }

    /// Let `username` send as `address` as well as its own login address.
    pub fn add_sender_address(&self, username: &str, address: &str) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO relay_addresses (username, address) VALUES (?1, ?2)",
                params![username, address.to_ascii_lowercase()],
            )
            .map_err(|err| err.to_string())?;
            Ok(())
        })
    }

    /// Create a login. False when there is one of that name already, in any
    /// tenant and any spelling: failures are counted without regard to case.
    pub fn add_login(&self, login: &RelayLogin, password: &str) -> Result<bool, String> {
        let hash = hash_password(password)?;
        let addresses = match &login.senders {
            Senders::Listed(addresses) => addresses.clone(),
            _ => vec![ANY_SENDER.into()],
        };
        self.write(|conn| {
            let RelayLogin {
                tenant_id,
                username,
                ..
            } = login;
            let added = conn.execute(
                "INSERT INTO relay_credentials (id, tenant_id, username, argon2_hash)
                 SELECT ?1, ?2, ?3, ?4 WHERE NOT EXISTS
                     (SELECT 1 FROM relay_credentials WHERE lower(username) = lower(?3))",
                params![format!("{tenant_id}:{username}"), tenant_id, username, hash],
            )?;
            if added == 0 {
                return Ok(false);
            }
            // Left by a login that was removed by hand.
            conn.execute(
                "DELETE FROM relay_addresses WHERE username = ?1",
                params![username],
            )?;
            for address in &addresses {
                conn.execute(
                    "INSERT OR IGNORE INTO relay_addresses (username, address) VALUES (?1, ?2)",
                    params![username, address.to_ascii_lowercase()],
                )?;
            }
            Ok(true)
        })
    }

    pub fn set_password(&self, username: &str, password: &str) -> Result<(), String> {
        let hash = hash_password(password)?;
        self.write(|conn| {
            conn.execute(
                "UPDATE relay_credentials SET argon2_hash = ?2 WHERE username = ?1",
                params![username, hash],
            )
            .map(|_| ())
        })
    }

    pub fn remove_login(&self, username: &str) -> Result<(), String> {
        self.write(|conn| {
            for table in ["relay_credentials", "relay_addresses"] {
                conn.execute(
                    &format!("DELETE FROM {table} WHERE username = ?1"),
                    params![username],
                )?;
            }
            Ok(())
        })
    }

    /// Remove every login of a tenant that is no more.
    pub fn forget(&self, tenant: &str) -> Result<(), String> {
        self.write(|conn| {
            conn.execute(
                "DELETE FROM relay_addresses WHERE username IN
                     (SELECT username FROM relay_credentials WHERE tenant_id = ?1)",
                params![tenant],
            )?;
            conn.execute(
                "DELETE FROM relay_credentials WHERE tenant_id = ?1",
                params![tenant],
            )?;
            Ok(())
        })
    }

    /// Every login, by tenant and then name.
    pub fn logins(&self) -> Result<Vec<RelayLogin>, String> {
        let found: Vec<(String, String)> = self.read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT tenant_id, username FROM relay_credentials ORDER BY tenant_id, username",
            )?;
            let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            rows.collect()
        })?;
        found
            .into_iter()
            .map(|(tenant_id, username)| self.described(tenant_id, username))
            .collect()
    }

    /// A login by name, without regard to case.
    pub fn find_login(&self, username: &str) -> Result<Option<RelayLogin>, String> {
        if self.conn.is_none() {
            return Ok(None);
        }
        let found = self.read(|conn| {
            conn.query_row(
                "SELECT tenant_id, username FROM relay_credentials WHERE lower(username) = lower(?1)",
                params![username],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
        })?;
        found
            .map(|(tenant_id, username)| self.described(tenant_id, username))
            .transpose()
    }

    fn described(&self, tenant_id: String, username: String) -> Result<RelayLogin, String> {
        Ok(RelayLogin {
            senders: self.senders_of(&username)?,
            tenant_id,
            username,
        })
    }

    /// The login itself when it is an address, plus what was listed for it.
    fn senders_of(&self, username: &str) -> Result<Senders, String> {
        let listed: Vec<String> = self.read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT address FROM relay_addresses WHERE username = ?1 ORDER BY address",
            )?;
            let rows = stmt.query_map(params![username], |row| row.get(0))?;
            rows.collect()
        })?;
        if listed.iter().any(|address| address == ANY_SENDER) {
            return Ok(Senders::Domains);
        }
        let own = username.to_ascii_lowercase();
        let mut all: Vec<String> = own.contains('@').then(|| own.clone()).into_iter().collect();
        all.extend(listed.into_iter().filter(|address| *address != own));
        Ok(Senders::Listed(all))
    }

    /// Check a username and password. This is blocking (SQLite and Argon2),
    /// so async callers run it on a blocking thread. Unknown users are
    /// verified against a dummy hash so they take as long as a wrong password.
    pub fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<AuthContext>, String> {
        if self.conn.is_none() {
            return Ok(None);
        }
        let row: Option<(String, String)> = self.with_conn(|conn| {
            conn.query_row(
                "SELECT tenant_id, argon2_hash FROM relay_credentials WHERE username = ?1",
                params![username],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|err| err.to_string())
        })?;
        let (tenant_id, hash) = match row {
            Some((tenant_id, hash)) => (Some(tenant_id), hash),
            None => (None, dummy_hash().to_string()),
        };
        let parsed = PasswordHash::new(&hash).map_err(|err| err.to_string())?;
        self.verifies.fetch_add(1, Ordering::SeqCst);
        let verified = Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok();
        Ok(match tenant_id {
            Some(tenant_id) if verified => Some(AuthContext {
                tenant_id,
                principal: username.to_string(),
                senders: self.senders_of(username)?,
            }),
            _ => None,
        })
    }

    /// Check a login without blocking the runtime: refuse at once when the
    /// source or username is locked out, cap concurrent Argon2 work, count
    /// failures, and clear both counters on success.
    pub async fn login(self: &Arc<Self>, ip: IpAddr, username: String, password: String) -> Login {
        let user = user_key(&username);
        let tried = username.clone();
        if self.auth_locked(ip) || self.locked(&user) {
            return Login::Locked;
        }
        let Ok(_permit) = self.verify_slots.acquire().await else {
            return Login::Unavailable("verifier closed".into());
        };
        let running = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_in_flight.fetch_max(running, Ordering::SeqCst);
        let relay = Arc::clone(self);
        let checked = tokio::task::spawn_blocking(move || relay.authenticate(&username, &password))
            .await
            .map_err(|err| err.to_string())
            .and_then(|result| result);
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        match checked {
            Ok(Some(context)) => {
                self.failures.remove(&ip_key(ip));
                self.failures.remove(&user);
                Login::Accepted(context)
            }
            Ok(None) => {
                self.record_auth_failure(ip);
                if self.record_failure(user) {
                    self.report_locked_username(ip, tried).await;
                }
                Login::Rejected
            }
            Err(err) => Login::Unavailable(err),
        }
    }

    /// True when `ip` (or its IPv6 /64) has used up its failed AUTH attempts.
    pub fn auth_locked(&self, ip: IpAddr) -> bool {
        self.locked(&ip_key(ip))
    }

    pub fn username_locked(&self, username: &str) -> bool {
        self.locked(&user_key(username))
    }

    /// End the lock-out of a username, once it has a new password.
    pub fn unlock(&self, username: &str) {
        self.failures.remove(&user_key(username));
    }

    pub fn record_auth_failure(&self, ip: IpAddr) {
        if self.record_failure(ip_key(ip)) {
            tracing::warn!(%ip, "too many failed SMTP logins, address locked out");
            export::emit(locked(ip, None));
        }
    }

    /// Say that `username` is locked out, when it is a login. Text that is not
    /// one could be a password typed in the wrong place, and locks nobody out.
    async fn report_locked_username(self: &Arc<Self>, ip: IpAddr, username: String) {
        let relay = Arc::clone(self);
        let found = tokio::task::spawn_blocking(move || relay.find_login(&username))
            .await
            .map_err(|err| err.to_string())
            .and_then(|result| result);
        match found {
            Ok(Some(login)) => {
                tracing::warn!(
                    %ip, tenant = %login.tenant_id, username = %login.username,
                    "too many failed SMTP logins, username locked out"
                );
                export::emit(locked(ip, Some((&login.tenant_id, login.username.clone()))));
            }
            Ok(None) => {}
            Err(err) => tracing::warn!(%err, "could not look up a locked SMTP login"),
        }
    }

    /// Argon2 verifications run so far, including dummy ones.
    pub fn verify_count(&self) -> u64 {
        self.verifies.load(Ordering::SeqCst)
    }

    /// Most Argon2 verifications that have run at once.
    pub fn peak_verifications(&self) -> usize {
        self.peak_in_flight.load(Ordering::SeqCst)
    }

    fn locked(&self, key: &str) -> bool {
        self.failures
            .get(key)
            .is_some_and(|entry| entry.1.elapsed() < FAILURE_WINDOW && entry.0 >= MAX_FAILURES)
    }

    /// Count a failure. True for the one that locks `key` out.
    fn record_failure(&self, key: String) -> bool {
        if !self.failures.contains_key(&key) && self.failures.len() >= MAX_TRACKED {
            self.sweep();
            if self.failures.len() >= MAX_TRACKED {
                return false;
            }
        }
        let mut entry = self.failures.entry(key).or_insert((0, Instant::now()));
        if entry.1.elapsed() >= FAILURE_WINDOW {
            *entry = (0, Instant::now());
        }
        entry.0 = entry.0.saturating_add(1);
        entry.0 == MAX_FAILURES
    }

    fn sweep(&self) {
        {
            let mut last = self.last_sweep.lock().expect("sweep clock");
            if last.elapsed() < SWEEP_EVERY {
                return;
            }
            *last = Instant::now();
        }
        self.failures
            .retain(|_, entry| entry.1.elapsed() < FAILURE_WINDOW);
    }

    fn read<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> Result<T, String> {
        self.with_conn(|conn| f(conn).map_err(|err| err.to_string()))
    }

    /// Run `f` in a transaction.
    fn write<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> Result<T, String> {
        self.with_conn(|conn| {
            let done = conn.unchecked_transaction().and_then(|tx| {
                let out = f(&tx)?;
                tx.commit()?;
                Ok(out)
            });
            done.map_err(|err| err.to_string())
        })
    }

    fn with_conn<T>(&self, f: impl FnOnce(&Connection) -> Result<T, String>) -> Result<T, String> {
        let conn = self
            .conn
            .as_ref()
            .ok_or_else(|| "relay database is not configured".to_string())?;
        let conn = conn.lock().map_err(|_| "relay database lock poisoned")?;
        f(&conn)
    }
}

/// The event for a lock-out: of the login and its tenant, or of the address.
fn locked(ip: IpAddr, login: Option<(&str, String)>) -> Event {
    let scope = if login.is_some() {
        "username"
    } else {
        "address"
    };
    let (tenant, username) = login.unzip();
    Event::new(
        tenant,
        EventKind::LoginLocked {
            scope: scope.into(),
            remote_ip: ip.to_canonical().to_string(),
            username,
            failures: MAX_FAILURES,
        },
    )
}

/// IPv4 addresses are counted alone; IPv6 by /64, since one host owns a /64.
pub fn ip_key(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => format!("ip:{v4}"),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("ip:{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

fn user_key(username: &str) -> String {
    format!("user:{}", username.to_ascii_lowercase())
}

fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|err| err.to_string())
}

/// A valid hash of a random password, so unknown users cost one Argon2 verify.
fn dummy_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| {
        let salt = SaltString::generate(&mut OsRng);
        let mut password = [0u8; 32];
        argon2::password_hash::rand_core::RngCore::fill_bytes(&mut OsRng, &mut password);
        Argon2::default()
            .hash_password(&password, &salt)
            .map(|hash| hash.to_string())
            .expect("argon2 hashes a random password")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failures_lock_an_address_and_ipv6_counts_by_64() {
        let relay = Relay::empty();
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let mapped: IpAddr = "::ffff:203.0.113.9".parse().unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(!relay.auth_locked(ip));
            relay.record_auth_failure(mapped);
        }
        assert!(relay.auth_locked(ip));
        assert!(!relay.auth_locked("203.0.113.10".parse().unwrap()));
        for n in 0..MAX_FAILURES as u16 {
            relay.record_auth_failure(IpAddr::from([0x2001, 0xdb8, 0, 7, 0, 0, 0, n + 1]));
        }
        assert!(relay.auth_locked("2001:db8:0:7::ffff".parse().unwrap()));
        assert!(!relay.auth_locked("2001:db8:0:8::1".parse().unwrap()));
    }

    fn relay_with_ada(dir: &Path) -> Arc<Relay> {
        let relay = Relay::open(&dir.join("relay.sqlite"), &[]).unwrap();
        relay.upsert_credential("ten", "ada", "right").unwrap();
        Arc::new(relay)
    }

    #[tokio::test]
    async fn unknown_user_still_runs_a_verify() {
        let dir = tempfile::tempdir().unwrap();
        let relay = relay_with_ada(dir.path());
        let before = relay.verify_count();
        assert!(relay.authenticate("nobody", "right").unwrap().is_none());
        assert_eq!(
            relay.verify_count(),
            before + 1,
            "unknown user skipped Argon2"
        );
        assert!(relay.authenticate("ada", "wrong").unwrap().is_none());
        assert_eq!(relay.verify_count(), before + 2);
        let context = relay.authenticate("ada", "right").unwrap().unwrap();
        assert_eq!(context.tenant_id, "ten");
    }

    #[tokio::test]
    async fn login_counts_per_user_and_success_resets_the_source() {
        let dir = tempfile::tempdir().unwrap();
        let relay = relay_with_ada(dir.path());
        let home: IpAddr = "198.51.100.1".parse().unwrap();
        for _ in 0..MAX_FAILURES - 1 {
            assert_eq!(
                relay.login(home, "ada".into(), "wrong".into()).await,
                Login::Rejected
            );
        }
        assert!(matches!(
            relay.login(home, "ada".into(), "right".into()).await,
            Login::Accepted(_)
        ));
        assert!(
            !relay.failures.contains_key(&ip_key(home)),
            "success clears the source"
        );
        // Ten wrong guesses from ten different addresses lock the username.
        for n in 0..MAX_FAILURES as u8 {
            let ip = IpAddr::from([203, 0, 113, n + 1]);
            assert_eq!(
                relay.login(ip, "ADA".into(), "wrong".into()).await,
                Login::Rejected
            );
        }
        let before = relay.verify_count();
        assert_eq!(
            relay.login(home, "ada".into(), "right".into()).await,
            Login::Locked
        );
        assert_eq!(
            relay.verify_count(),
            before,
            "a locked login runs no verify"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_verifications_are_capped() {
        let dir = tempfile::tempdir().unwrap();
        let relay = relay_with_ada(dir.path());
        let mut tasks = Vec::new();
        for n in 0..16u8 {
            let relay = Arc::clone(&relay);
            tasks.push(tokio::spawn(async move {
                relay
                    .login(IpAddr::from([192, 0, 2, n]), format!("user{n}"), "x".into())
                    .await
            }));
        }
        for task in tasks {
            assert_eq!(task.await.unwrap(), Login::Rejected);
        }
        assert!(relay.peak_verifications() <= MAX_CONCURRENT_VERIFY);
        assert!(relay.peak_verifications() >= 1);
    }

    #[test]
    fn full_failure_table_does_not_sweep_on_every_failure() {
        let relay = Relay::empty();
        for n in 0..MAX_TRACKED as u32 {
            relay.record_failure(format!("user:u{n}"));
        }
        relay.record_failure("user:extra".into());
        assert_eq!(relay.failures.len(), MAX_TRACKED, "new keys wait for room");
    }

    /// Mail is given a tenant when it arrives, and later steps look the tenant
    /// up again. Two answers would judge one tenant's mail by another's rules.
    #[test]
    fn later_steps_find_the_tenant_the_listener_found() {
        use currawong_core::{
            config::{LiveTenant, Overlay},
            Config,
        };
        let configured = |id: &str, cidr: &str| TenantConfig {
            id: id.into(),
            trusted_cidrs: vec![cidr.into()],
            ..TenantConfig::default()
        };
        let live = |id: &str, net: &str| LiveTenant {
            id: id.into(),
            nets: vec![net.parse().unwrap()],
        };
        let mut cfg = Config::default();
        cfg.relay.tenants = vec![
            configured("file", "192.0.2.0/24"),
            configured("gone", "198.51.100.0/28"),
        ];
        cfg.overlay.set(Overlay {
            tenants: vec![
                live("tie", "192.0.2.0/24"),
                live("narrow", "192.0.2.64/26"),
                live("wide", "198.51.100.0/24"),
            ],
            suspended: vec!["gone".into()],
            ..Overlay::default()
        });
        let dir = tempfile::tempdir().unwrap();
        let relay = Relay::open(&dir.path().join("relay.sqlite"), &cfg.relay.tenants)
            .unwrap()
            .with_live(cfg.overlay.clone());
        for (ip, expected) in [
            ("192.0.2.1", Some("file")),
            ("::ffff:192.0.2.1", Some("file")),
            ("192.0.2.65", Some("narrow")),
            ("198.51.100.1", Some("wide")),
            ("203.0.113.1", None),
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            let arrival = relay.tenant_for_ip(ip).map(|tenant| tenant.id);
            let later = cfg.live().trusted_tenant(ip).map(|tenant| tenant.id);
            assert_eq!(arrival.as_deref(), expected, "{ip}");
            assert_eq!(later, arrival, "{ip}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn password_hashes_are_closed_to_other_users() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.sqlite");
        let relay = Relay::open(&path, &[]).unwrap();
        relay.upsert_credential("t", "user", "password").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
    }
}
