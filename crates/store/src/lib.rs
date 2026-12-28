//! Gateway state in one SQLite file (`state.database`): the message log, the
//! recipient directory, the audit log and sealed secrets.
//!
//! Kept out of `currawong-core` so the sandboxed parser worker never links
//! SQLite. Calls are synchronous and short; async code goes through
//! [`StateDb::call`], which runs them on a blocking thread.
pub mod audit;
pub mod branding;
pub mod certificates;
pub mod import;
pub mod messages;
pub mod recipients;
pub mod refusals;
pub mod seal;
pub mod tenants;
pub mod trial;
pub mod trials;
pub mod usage;

pub use audit::{AuditEntry, AuditLog, AuditQuery, AuditRow, ChainError};
pub use branding::{Branding, BrandingStore};
pub use certificates::{CertificateRow, CertificateStore, NewCertificate};
pub use import::{import_recipients, ImportReport};
pub use messages::{MessageLog, MessageQuery, MessageRow, NewMessage};
pub use recipients::{Lookup, Recipient, RecipientDirectory, RecipientLocation};
pub use refusals::{NewRefusal, RefusalLog, RefusalQuery, RefusalRow};
pub use seal::{Sealer, SecretStore};
pub use tenants::{Domain, NewTenant, Tenant, TenantError, TenantKind, TenantStore};
pub use trial::{trial_report, TrialReport};
pub use trials::{Trial, TrialCount, TrialLog};
pub use usage::{Usage, UsageStore};

use currawong_core::config::StateConfig;
use rusqlite::Connection;
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("state database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("state store: {0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// Named SQL steps. A step runs once per database, in order, in a
/// transaction; its name is what records that it ran, so modules can add
/// steps without agreeing on numbers.
pub type Migrations = &'static [(&'static str, &'static str)];

/// Connections for searches. One slow search holds up other searches, not mail.
const SEARCHERS: usize = 3;

#[derive(Clone)]
pub struct StateDb {
    conn: Arc<Mutex<Connection>>,
    /// Read-only connections, which do not wait for writers: the first for
    /// lookups mail depends on, the rest for searches. None in memory.
    readers: Arc<Vec<Mutex<Connection>>>,
}

impl StateDb {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| StoreError::Other(format!("{}: {err}", parent.display())))?;
        }
        currawong_core::secret::private_database(path)
            .map_err(|err| StoreError::Other(err.to_string()))?;
        let conn = Connection::open(path)?;
        // WAL lets the admin UI read while the pipeline writes.
        conn.pragma_update(None, "journal_mode", "WAL")?;
        let mut db = Self::from_connection(conn)?;
        let readers = (0..=SEARCHERS)
            .map(|_| {
                let conn = Connection::open(path)?;
                conn.busy_timeout(Duration::from_secs(10))?;
                conn.pragma_update(None, "query_only", "ON")?;
                Ok(Mutex::new(conn))
            })
            .collect::<Result<_>>()?;
        db.readers = Arc::new(readers);
        Ok(db)
    }

    pub fn in_memory() -> Result<Self> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(conn: Connection) -> Result<Self> {
        conn.busy_timeout(Duration::from_secs(10))?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_steps (
                name TEXT PRIMARY KEY,
                applied_at INTEGER NOT NULL
            );",
        )?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            readers: Arc::default(),
        })
    }

    pub fn migrate(&self, steps: Migrations) -> Result<()> {
        self.with(|conn| {
            for (name, sql) in steps {
                let tx = conn.transaction()?;
                let fresh = tx.execute(
                    "INSERT OR IGNORE INTO schema_steps (name, applied_at) VALUES (?1, unixepoch())",
                    [name],
                )?;
                if fresh == 1 {
                    tx.execute_batch(sql)?;
                }
                tx.commit()?;
            }
            Ok(())
        })
    }

    pub fn with<T>(&self, f: impl FnOnce(&mut Connection) -> Result<T>) -> Result<T> {
        // A panic in another caller leaves SQLite itself consistent.
        let mut conn = self.conn.lock().unwrap_or_else(|err| err.into_inner());
        f(&mut conn)
    }

    /// A lookup by key that mail waits for. It cannot write, and waits for
    /// neither writers nor searches.
    pub fn look<T>(&self, f: impl FnOnce(&mut Connection) -> Result<T>) -> Result<T> {
        let Some(reader) = self.readers.first() else {
            return self.with(f);
        };
        f(&mut reader.lock().unwrap_or_else(|err| err.into_inner()))
    }

    /// A search or report, which may be slow. It cannot write.
    pub fn search<T>(&self, f: impl FnOnce(&mut Connection) -> Result<T>) -> Result<T> {
        let Some((last, others)) = self.readers.get(1..).and_then(|all| all.split_last()) else {
            return self.with(f);
        };
        for reader in others {
            if let Ok(mut conn) = reader.try_lock() {
                return f(&mut conn);
            }
        }
        f(&mut last.lock().unwrap_or_else(|err| err.into_inner()))
    }

    /// [`Self::with`] on a blocking thread.
    pub async fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let db = self.clone();
        tokio::task::spawn_blocking(move || db.with(f))
            .await
            .map_err(|err| StoreError::Other(err.to_string()))?
    }
}

/// Which tenants' rows a caller may see. Every read that can cross tenants
/// takes one, so a missing filter is a type error and not a leak.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// Platform administrators and the daemon itself. Includes rows with no tenant.
    All,
    /// Only these tenants. Rows with no tenant are not included.
    Tenants(Vec<String>),
}

impl Scope {
    pub fn tenant(id: &str) -> Self {
        Self::Tenants(vec![id.to_string()])
    }

    pub fn allows(&self, tenant: Option<&str>) -> bool {
        match self {
            Self::All => true,
            Self::Tenants(ids) => tenant.is_some_and(|t| ids.iter().any(|id| id == t)),
        }
    }

    /// A SQL condition on `column` and its parameters, to append to `args`.
    pub fn sql(&self, column: &str, args: &mut Vec<rusqlite::types::Value>) -> String {
        match self {
            Self::All => "1".into(),
            Self::Tenants(ids) if ids.is_empty() => "0".into(),
            Self::Tenants(ids) => {
                let marks: Vec<String> = ids
                    .iter()
                    .map(|id| {
                        args.push(id.clone().into());
                        format!("?{}", args.len())
                    })
                    .collect();
                format!("{column} IN ({})", marks.join(","))
            }
        }
    }
}

/// Everything in the state database, opened once and shared.
#[derive(Clone)]
pub struct State {
    pub db: StateDb,
    pub sealer: Sealer,
    pub messages: MessageLog,
    pub refusals: RefusalLog,
    pub trials: TrialLog,
    pub recipients: RecipientDirectory,
    pub audit: AuditLog,
    pub secrets: SecretStore,
    pub tenants: TenantStore,
    pub branding: BrandingStore,
    pub certificates: CertificateStore,
    pub usage: UsageStore,
}

impl State {
    pub fn open(cfg: &StateConfig) -> Result<Self> {
        let db = StateDb::open(&cfg.database)?;
        let sealer = Sealer::load_or_create(&cfg.key_path)?;
        Self::with(db, sealer)
    }

    /// In memory with a random key, for tests.
    pub fn in_memory() -> Result<Self> {
        Self::with(StateDb::in_memory()?, Sealer::random())
    }

    fn with(db: StateDb, sealer: Sealer) -> Result<Self> {
        Ok(Self {
            messages: MessageLog::new(db.clone())?,
            refusals: RefusalLog::new(db.clone())?,
            trials: TrialLog::new(db.clone())?,
            recipients: RecipientDirectory::new(db.clone())?,
            audit: AuditLog::new(db.clone(), sealer.derive("audit-chain"))?,
            secrets: SecretStore::new(db.clone(), sealer.clone())?,
            tenants: TenantStore::new(db.clone())?,
            branding: BrandingStore::new(db.clone())?,
            certificates: CertificateStore::new(db.clone())?,
            usage: UsageStore::new(db.clone())?,
            db,
            sealer,
        })
    }
}

pub(crate) fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_run_once_and_a_failing_step_is_not_recorded() {
        const GOOD: Migrations = &[(
            "t/1",
            "CREATE TABLE t (n INTEGER); INSERT INTO t VALUES (1);",
        )];
        const BAD: Migrations = &[("t/2", "INSERT INTO t VALUES (2); SELECT * FROM missing;")];
        let db = StateDb::in_memory().unwrap();
        db.migrate(GOOD).unwrap();
        db.migrate(GOOD).unwrap();
        assert!(db.migrate(BAD).is_err());
        let (rows, steps): (i64, i64) = db
            .with(|c| {
                Ok((
                    c.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))?,
                    c.query_row(
                        "SELECT COUNT(*) FROM schema_steps WHERE name = 't/2'",
                        [],
                        |r| r.get(0),
                    )?,
                ))
            })
            .unwrap();
        assert_eq!((rows, steps), (1, 0));
    }

    #[test]
    fn state_reopens_with_the_same_key_and_refuses_another() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = StateConfig {
            database: dir.path().join("state.sqlite"),
            key_path: dir.path().join("state.key"),
            ..StateConfig::default()
        };
        let state = State::open(&cfg).unwrap();
        state.secrets.put("m365/a", b"s3cret").unwrap();
        drop(state);
        let state = State::open(&cfg).unwrap();
        assert_eq!(
            state.secrets.get("m365/a").unwrap().unwrap().as_slice(),
            b"s3cret"
        );
        drop(state);
        std::fs::remove_file(&cfg.key_path).unwrap();
        let state = State::open(&cfg).unwrap();
        assert!(state.secrets.get("m365/a").is_err());
    }

    #[test]
    fn an_empty_scope_sees_nothing() {
        let mut args = Vec::new();
        assert_eq!(Scope::Tenants(vec![]).sql("tenant_id", &mut args), "0");
        assert!(!Scope::Tenants(vec![]).allows(None));
        assert!(!Scope::tenant("a").allows(None));
        assert!(Scope::tenant("a").allows(Some("a")));
        assert!(!Scope::tenant("a").allows(Some("b")));
    }
}
