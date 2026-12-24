//! Append-only audit log. Each row carries an HMAC over its fields and the
//! row before it, so a changed, removed or reordered row breaks the chain
//! for anyone without the state key. A MACed head record catches rows cut
//! from the end.
use crate::{Migrations, Result, Scope, StateDb, StoreError};
use hmac::{Hmac, Mac};
use rusqlite::{params, types::Value as Sql, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::sync::Arc;
use utoipa::ToSchema;
use zeroize::Zeroizing;

const MIGRATIONS: Migrations = &[(
    "audit/1",
    "CREATE TABLE audit_log (
        id INTEGER PRIMARY KEY,
        ts INTEGER NOT NULL,
        actor TEXT NOT NULL,
        tenant_id TEXT,
        action TEXT NOT NULL,
        target TEXT NOT NULL,
        details_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        hash TEXT NOT NULL
    );
    CREATE INDEX audit_log_tenant ON audit_log (tenant_id, id);
    CREATE TABLE audit_head (
        one INTEGER PRIMARY KEY CHECK (one = 1),
        last_id INTEGER NOT NULL,
        mac TEXT NOT NULL
    );
    CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
        BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
    CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
        BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;",
)];

/// `prev_hash` of the first row.
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Something that happened. Never put a secret or message content in `details`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct AuditEntry {
    /// A user's address or account name, or `system`.
    pub actor: String,
    pub tenant_id: Option<String>,
    /// Dotted, for example `policy.update` or `remediation.remove`.
    pub action: String,
    pub target: String,
    #[serde(default)]
    #[schema(value_type = Object)]
    pub details: serde_json::Value,
}

impl AuditEntry {
    pub fn new(actor: &str, tenant_id: Option<&str>, action: &str, target: &str) -> Self {
        Self {
            actor: actor.into(),
            tenant_id: tenant_id.map(str::to_string),
            action: action.into(),
            target: target.into(),
            details: serde_json::Value::Null,
        }
    }

    pub fn details(mut self, details: serde_json::Value) -> Self {
        self.details = details;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct AuditRow {
    pub id: i64,
    /// Unix seconds.
    pub ts: i64,
    #[serde(flatten)]
    pub entry: AuditEntry,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuditQuery {
    pub actor: Option<String>,
    pub action: Option<String>,
    pub since: Option<i64>,
    pub until: Option<i64>,
    /// Rows older than this id, for the next page.
    pub before: Option<i64>,
    /// Default 100, at most 500.
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    #[error("audit row {0} was changed, or its predecessor was removed")]
    Broken(i64),
    #[error("audit rows were removed from the end of the log (expected row {0})")]
    Truncated(i64),
    #[error("audit log could not be read: {0}")]
    Unreadable(String),
}

#[derive(Clone)]
pub struct AuditLog {
    db: StateDb,
    key: Arc<Zeroizing<[u8; 32]>>,
}

impl AuditLog {
    pub fn new(db: StateDb, key: Zeroizing<[u8; 32]>) -> Result<Self> {
        db.migrate(MIGRATIONS)?;
        Ok(Self {
            db,
            key: Arc::new(key),
        })
    }

    pub fn append(&self, entry: &AuditEntry) -> Result<i64> {
        self.append_at(entry, crate::now())
    }

    fn append_at(&self, entry: &AuditEntry, ts: i64) -> Result<i64> {
        let details = entry.details.to_string();
        self.db.with(|conn| {
            let tx = conn.transaction()?;
            let last: Option<(i64, String)> = tx
                .query_row(
                    "SELECT id, hash FROM audit_log ORDER BY id DESC LIMIT 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let (last_id, prev) = last.unwrap_or((0, GENESIS.into()));
            let id = last_id + 1;
            let hash = self.row_hash(id, ts, entry, &details, &prev);
            tx.execute(
                "INSERT INTO audit_log
                    (id, ts, actor, tenant_id, action, target, details_json, prev_hash, hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    id,
                    ts,
                    entry.actor,
                    entry.tenant_id,
                    entry.action,
                    entry.target,
                    details,
                    prev,
                    hash
                ],
            )?;
            tx.execute(
                "INSERT INTO audit_head (one, last_id, mac) VALUES (1, ?1, ?2)
                 ON CONFLICT (one) DO UPDATE SET last_id = ?1, mac = ?2",
                params![id, self.head_mac(id, &hash)],
            )?;
            tx.commit()?;
            Ok(id)
        })
    }

    /// Checks every row and the head. Returns how many rows were checked.
    pub fn verify_chain(&self) -> std::result::Result<u64, ChainError> {
        self.db
            .search(|conn| {
                // The rows and the head as of one moment.
                let seen = conn.transaction()?;
                Ok(self.verify(&seen))
            })
            .map_err(|err| ChainError::Unreadable(err.to_string()))?
    }

    fn verify(&self, conn: &Connection) -> std::result::Result<u64, ChainError> {
        let unreadable = |err: rusqlite::Error| ChainError::Unreadable(err.to_string());
        let mut stmt = conn
            .prepare(&format!("SELECT {COLUMNS} FROM audit_log ORDER BY id"))
            .map_err(unreadable)?;
        let mut rows = stmt.query([]).map_err(unreadable)?;
        let (mut expected, mut prev) = (1i64, GENESIS.to_string());
        while let Some(row) = rows.next().map_err(unreadable)? {
            let details: String = row.get(6).map_err(unreadable)?;
            let id: i64 = row.get(0).map_err(unreadable)?;
            // A value of another type, or details that are not JSON, was not written by us.
            let row = row_from(row).map_err(|_| ChainError::Broken(id))?;
            let hash = self.row_hash(row.id, row.ts, &row.entry, &details, &prev);
            if row.id != expected || row.prev_hash != prev || row.hash != hash {
                return Err(ChainError::Broken(row.id));
            }
            prev = hash;
            expected += 1;
        }
        let count = expected - 1;
        let head: Option<(i64, String)> = conn
            .query_row("SELECT last_id, mac FROM audit_head", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()
            .map_err(unreadable)?;
        match head {
            None if count == 0 => Ok(0),
            Some((last, mac)) if last == count && mac == self.head_mac(last, &prev) => {
                Ok(count as u64)
            }
            Some((last, _)) => Err(ChainError::Truncated(last)),
            None => Err(ChainError::Truncated(count)),
        }
    }

    /// Newest first.
    pub fn list(&self, scope: &Scope, query: &AuditQuery) -> Result<Vec<AuditRow>> {
        let mut args: Vec<Sql> = Vec::new();
        let mut sql = format!(
            "SELECT {COLUMNS} FROM audit_log WHERE {}",
            scope.sql("tenant_id", &mut args)
        );
        for (clause, value) in [
            ("actor =", query.actor.clone().map(Sql::from)),
            ("action =", query.action.clone().map(Sql::from)),
            ("ts >=", query.since.map(Sql::from)),
            ("ts <=", query.until.map(Sql::from)),
            ("id <", query.before.map(Sql::from)),
        ] {
            if let Some(value) = value {
                args.push(value);
                sql.push_str(&format!(" AND {clause} ?{}", args.len()));
            }
        }
        let limit = query.limit.unwrap_or(100).clamp(1, 500);
        sql.push_str(&format!(" ORDER BY id DESC LIMIT {limit}"));
        self.db.search(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(args), row_from)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    fn row_hash(&self, id: i64, ts: i64, e: &AuditEntry, details: &str, prev: &str) -> String {
        let mut mac = self.mac(b"row");
        mac.update(&id.to_be_bytes());
        mac.update(&ts.to_be_bytes());
        // Length-prefixed, so text cannot move between fields unnoticed.
        for field in [
            Some(e.actor.as_str()),
            e.tenant_id.as_deref(),
            Some(e.action.as_str()),
            Some(e.target.as_str()),
            Some(details),
            Some(prev),
        ] {
            match field {
                Some(text) => {
                    mac.update(&[1]);
                    mac.update(&(text.len() as u64).to_be_bytes());
                    mac.update(text.as_bytes());
                }
                None => mac.update(&[0]),
            }
        }
        hex::encode(mac.finalize().into_bytes())
    }

    fn head_mac(&self, id: i64, hash: &str) -> String {
        let mut mac = self.mac(b"head");
        mac.update(&id.to_be_bytes());
        mac.update(hash.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    fn mac(&self, purpose: &[u8]) -> Hmac<Sha256> {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(self.key.as_ref().as_ref()).expect("any key length");
        mac.update(purpose);
        mac
    }
}

const COLUMNS: &str = "id, ts, actor, tenant_id, action, target, details_json, prev_hash, hash";

fn row_from(row: &rusqlite::Row) -> rusqlite::Result<AuditRow> {
    let details: String = row.get(6)?;
    let details = serde_json::from_str(&details).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(6, rusqlite::types::Type::Text, err.into())
    })?;
    Ok(AuditRow {
        id: row.get(0)?,
        ts: row.get(1)?,
        entry: AuditEntry {
            actor: row.get(2)?,
            tenant_id: row.get(3)?,
            action: row.get(4)?,
            target: row.get(5)?,
            details,
        },
        prev_hash: row.get(7)?,
        hash: row.get(8)?,
    })
}

impl From<ChainError> for StoreError {
    fn from(err: ChainError) -> Self {
        StoreError::Other(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Sealer;

    fn log() -> (StateDb, AuditLog) {
        let db = StateDb::in_memory().unwrap();
        let log = AuditLog::new(db.clone(), Sealer::random().derive("audit-chain")).unwrap();
        for n in 0..5 {
            let tenant = (n % 2 == 0).then_some("a");
            log.append(
                &AuditEntry::new(
                    "admin@example.com.au",
                    tenant,
                    "policy.update",
                    &format!("p{n}"),
                )
                .details(serde_json::json!({ "n": n })),
            )
            .unwrap();
        }
        (db, log)
    }

    fn tamper(db: &StateDb, sql: &str) {
        db.with(|conn| {
            conn.execute_batch(
                "DROP TRIGGER audit_log_no_update; DROP TRIGGER audit_log_no_delete;",
            )?;
            conn.execute_batch(sql)?;
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn an_untouched_chain_verifies() {
        let (_, log) = log();
        assert_eq!(log.verify_chain(), Ok(5));
    }

    #[test]
    fn any_changed_field_breaks_the_chain() {
        for change in [
            "actor = 'someone'",
            "ts = ts + 1",
            "tenant_id = 'b'",
            "tenant_id = NULL",
            "action = 'policy.read'",
            "target = 'p9'",
            "details_json = '{\"n\":9}'",
            "details_json = 'not json'",
            "hash = prev_hash",
        ] {
            let (db, log) = log();
            tamper(&db, &format!("UPDATE audit_log SET {change} WHERE id = 3"));
            assert_eq!(log.verify_chain(), Err(ChainError::Broken(3)), "{change}");
        }
    }

    #[test]
    fn removed_rows_are_noticed_wherever_they_were() {
        let (db, log1) = log();
        tamper(&db, "DELETE FROM audit_log WHERE id = 2");
        assert_eq!(log1.verify_chain(), Err(ChainError::Broken(3)));
        let (db, log2) = log();
        tamper(&db, "DELETE FROM audit_log WHERE id = 5");
        assert_eq!(log2.verify_chain(), Err(ChainError::Truncated(5)));
        // Pointing the head at the shorter log needs the key.
        let (db, log3) = log();
        tamper(
            &db,
            "DELETE FROM audit_log WHERE id = 5; UPDATE audit_head SET last_id = 4",
        );
        assert_eq!(log3.verify_chain(), Err(ChainError::Truncated(4)));
        let (db, log4) = log();
        tamper(
            &db,
            "DELETE FROM audit_log; DELETE FROM audit_head WHERE last_id = 0",
        );
        assert_eq!(log4.verify_chain(), Err(ChainError::Truncated(5)));
    }

    #[test]
    fn the_table_refuses_updates_and_deletes() {
        let (db, _) = log();
        for sql in ["UPDATE audit_log SET actor = 'x'", "DELETE FROM audit_log"] {
            assert!(db.with(|conn| Ok(conn.execute(sql, [])?)).is_err(), "{sql}");
        }
    }

    #[test]
    fn listing_is_scoped_and_pages() {
        let (_, log) = log();
        let all = log.list(&Scope::All, &AuditQuery::default()).unwrap();
        assert_eq!(
            all.iter().map(|r| r.id).collect::<Vec<_>>(),
            [5, 4, 3, 2, 1]
        );
        let mine = log
            .list(&Scope::tenant("a"), &AuditQuery::default())
            .unwrap();
        assert_eq!(mine.iter().map(|r| r.id).collect::<Vec<_>>(), [5, 3, 1]);
        let page = log
            .list(
                &Scope::All,
                &AuditQuery {
                    before: Some(4),
                    limit: Some(2),
                    ..AuditQuery::default()
                },
            )
            .unwrap();
        assert_eq!(page.iter().map(|r| r.id).collect::<Vec<_>>(), [3, 2]);
        assert!(log
            .list(&Scope::tenant("b"), &AuditQuery::default())
            .unwrap()
            .is_empty());
    }
}
