//! The S/MIME certificates of people outside, which mail to them is encrypted
//! with. Each belongs to the tenant that sends the mail: one tenant's idea of
//! somebody's certificate never decides who can read another's mail.
use crate::{recipients::normalise, Migrations, Result, Scope, StateDb};
use rusqlite::{params, OptionalExtension, Row};
use serde::Serialize;
use utoipa::ToSchema;

const MIGRATIONS: Migrations = &[(
    "smime_certificates/1",
    "CREATE TABLE smime_certificates (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tenant_id TEXT NOT NULL,
        address TEXT NOT NULL,
        pem TEXT NOT NULL,
        names TEXT NOT NULL,
        issuer TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        added_at INTEGER NOT NULL,
        added_by TEXT NOT NULL,
        UNIQUE (tenant_id, address)
    );",
)];

/// Seconds before a certificate expires when it is time to ask somebody outside
/// for a new one.
pub const EXPIRES_SOON: i64 = 30 * 86_400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCertificate {
    pub tenant_id: String,
    pub address: String,
    pub pem: String,
    pub names: Vec<String>,
    pub issuer: String,
    pub fingerprint: String,
    pub expires_at: i64,
    pub added_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct CertificateRow {
    pub id: i64,
    pub tenant_id: String,
    /// Mail to this address is encrypted with it.
    pub address: String,
    /// The addresses it was issued to.
    pub names: Vec<String>,
    pub issuer: String,
    /// SHA-256.
    pub fingerprint: String,
    /// Unix seconds.
    pub expires_at: i64,
    pub added_at: i64,
    pub added_by: String,
}

const COLUMNS: &str =
    "id, tenant_id, address, names, issuer, fingerprint, expires_at, added_at, added_by";

fn row(row: &Row) -> rusqlite::Result<CertificateRow> {
    let names: String = row.get(3)?;
    Ok(CertificateRow {
        id: row.get(0)?,
        tenant_id: row.get(1)?,
        address: row.get(2)?,
        names: names.lines().map(str::to_string).collect(),
        issuer: row.get(4)?,
        fingerprint: row.get(5)?,
        expires_at: row.get(6)?,
        added_at: row.get(7)?,
        added_by: row.get(8)?,
    })
}

#[derive(Clone)]
pub struct CertificateStore {
    db: StateDb,
}

impl CertificateStore {
    pub fn new(db: StateDb) -> Result<Self> {
        db.migrate(MIGRATIONS)?;
        Ok(Self { db })
    }

    /// In place of the one the tenant has for that address, if any. The new one
    /// has an id of its own, so whoever still looks at the old one cannot remove
    /// it by mistake.
    pub fn put(&self, new: &NewCertificate) -> Result<CertificateRow> {
        let address = normalise(&new.address);
        self.db.with(|conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "DELETE FROM smime_certificates WHERE tenant_id = ?1 AND address = ?2",
                [&new.tenant_id, &address],
            )?;
            let made = tx.query_row(
                &format!(
                    "INSERT INTO smime_certificates (tenant_id, address, pem, names, issuer,
                        fingerprint, expires_at, added_at, added_by)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) RETURNING {COLUMNS}"
                ),
                params![
                    new.tenant_id,
                    address,
                    new.pem,
                    new.names.join("\n"),
                    new.issuer,
                    new.fingerprint,
                    new.expires_at,
                    crate::now(),
                    new.added_by,
                ],
                row,
            )?;
            tx.commit()?;
            Ok(made)
        })
    }

    /// By address.
    pub fn list(&self, scope: &Scope) -> Result<Vec<CertificateRow>> {
        let mut args = Vec::new();
        let within = scope.sql("tenant_id", &mut args);
        self.db.search(|conn| {
            conn.prepare(&format!(
                "SELECT {COLUMNS} FROM smime_certificates WHERE {within}
                 ORDER BY address, tenant_id"
            ))?
            .query_map(rusqlite::params_from_iter(args), row)?
            .collect::<rusqlite::Result<_>>()
            .map_err(Into::into)
        })
    }

    pub fn get(&self, scope: &Scope, id: i64) -> Result<Option<CertificateRow>> {
        let found = self.db.look(|conn| {
            Ok(conn
                .query_row(
                    &format!("SELECT {COLUMNS} FROM smime_certificates WHERE id = ?1"),
                    [id],
                    row,
                )
                .optional()?)
        })?;
        Ok(found.filter(|one| scope.allows(Some(&one.tenant_id))))
    }

    /// What `tenant` encrypts mail to `address` with, as PEM.
    pub fn find(&self, tenant: &str, address: &str) -> Result<Option<String>> {
        self.db.look(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT pem FROM smime_certificates WHERE tenant_id = ?1 AND address = ?2",
                )?
                .query_row([tenant, &normalise(address)], |row| row.get(0))
                .optional()?)
        })
    }

    pub fn remove(&self, id: i64) -> Result<()> {
        self.db.with(|conn| {
            conn.execute("DELETE FROM smime_certificates WHERE id = ?1", [id])?;
            Ok(())
        })
    }

    /// All of a tenant that is no more.
    pub fn forget(&self, tenant: &str) -> Result<()> {
        self.db.with(|conn| {
            conn.execute(
                "DELETE FROM smime_certificates WHERE tenant_id = ?1",
                [tenant],
            )?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_tenant_has_one_certificate_for_an_address() {
        let store = CertificateStore::new(StateDb::in_memory().unwrap()).unwrap();
        let put = |tenant: &str, pem: &str| {
            let new = NewCertificate {
                tenant_id: tenant.into(),
                address: "Ops@Partner.example".into(),
                pem: pem.into(),
                names: vec!["ops@partner.example".into(), "help@partner.example".into()],
                issuer: "CA".into(),
                fingerprint: "AB".into(),
                expires_at: 9,
                added_by: "jo@acme.example".into(),
            };
            store.put(&new).unwrap()
        };
        let first = put("acme", "one");
        assert_eq!(first.names.len(), 2);
        let other = put("globex", "theirs");
        let second = put("acme", "two");
        assert_ne!(second.id, first.id);
        let find = |tenant| store.find(tenant, "OPS@partner.example").unwrap();
        assert_eq!(find("acme").as_deref(), Some("two"));
        assert_eq!(find("globex").as_deref(), Some("theirs"));
        assert_eq!(find("initech"), None);

        let acme = Scope::tenant("acme");
        assert_eq!(store.list(&acme).unwrap(), std::slice::from_ref(&second));
        assert_eq!(store.list(&Scope::All).unwrap().len(), 2);
        assert_eq!(store.get(&acme, other.id).unwrap(), None);
        assert_eq!(store.get(&acme, second.id).unwrap(), Some(second.clone()));
        store.remove(second.id).unwrap();
        assert_eq!(find("acme"), None);
        store.forget("globex").unwrap();
        assert!(store.list(&Scope::All).unwrap().is_empty());
    }
}
