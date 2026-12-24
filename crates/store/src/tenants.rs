//! Tenants, their MSP parents, and the domains they have proved they own.
//!
//! The configuration file's tenants are copied in at start-up (`managed`),
//! so every tenant has a row, but their settings still come from the file.
use crate::{Migrations, Result, Scope, StateDb, StoreError};
use currawong_core::config::{
    normalise_domain, DomainRoute, LiveDomain, LiveTenant, Overlay, TenantConfig,
};
use ipnet::IpNet;
use rand::RngCore;
use rusqlite::{params, types::Value as Sql, OptionalExtension};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

const MIGRATIONS: Migrations = &[
    (
        "tenants/1",
        "CREATE TABLE tenants (
        id TEXT PRIMARY KEY,
        parent_id TEXT REFERENCES tenants (id),
        kind TEXT NOT NULL CHECK (kind IN ('msp', 'customer')),
        name TEXT NOT NULL,
        trusted_cidrs TEXT NOT NULL DEFAULT '[]',
        suspended INTEGER NOT NULL DEFAULT 0,
        managed INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
    );
    CREATE INDEX tenants_parent ON tenants (parent_id);
    CREATE TABLE domains (
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL REFERENCES tenants (id),
        token TEXT NOT NULL,
        route_json TEXT,
        route_vetted INTEGER NOT NULL DEFAULT 0,
        verified_at INTEGER,
        active INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (domain, tenant_id)
    );
    -- Several tenants may claim a domain; only one can prove it.
    CREATE UNIQUE INDEX domains_verified ON domains (domain) WHERE verified_at IS NOT NULL;",
    ),
    (
        "tenants/2",
        "CREATE TABLE deleted_tenants (id TEXT PRIMARY KEY, deleted_at INTEGER NOT NULL);",
    ),
];

/// The TXT record that proves a domain: `_currawong.<domain>`.
pub const TXT_LABEL: &str = "_currawong";
const TXT_PREFIX: &str = "currawong-verify=";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TenantKind {
    /// A managed service provider. Its administrators also manage its customers.
    Msp,
    Customer,
}

impl TenantKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Msp => "msp",
            Self::Customer => "customer",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Tenant {
    pub id: String,
    /// The MSP that manages this customer.
    pub parent_id: Option<String>,
    pub kind: TenantKind,
    pub name: String,
    /// Networks that may relay outbound mail for the tenant.
    pub trusted_cidrs: Vec<String>,
    /// Mail for a suspended tenant is refused and its users cannot sign in.
    pub suspended: bool,
    /// From the configuration file: domains and networks are edited there.
    pub managed: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTenant {
    pub id: String,
    pub parent_id: Option<String>,
    pub kind: TenantKind,
    pub name: String,
    pub trusted_cidrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Domain {
    pub domain: String,
    pub tenant_id: String,
    /// Publish this as TXT at `_currawong.<domain>`.
    pub txt_value: String,
    pub route: Option<DomainRoute>,
    /// A platform administrator set the route, so it may be a private address.
    pub route_vetted: bool,
    pub verified_at: Option<i64>,
    /// Mail is accepted. Only a verified domain with a route can be active.
    pub active: bool,
    pub created_at: i64,
}

impl Domain {
    pub fn txt_name(&self) -> String {
        format!("{TXT_LABEL}.{}", self.domain)
    }
}

/// A request the data does not allow, in words for the person asking.
#[derive(Debug, thiserror::Error)]
pub enum TenantError {
    #[error("{0}")]
    Invalid(String),
    #[error("not found")]
    NotFound,
    #[error("{0}")]
    Conflict(String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<rusqlite::Error> for TenantError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Store(err.into())
    }
}

type Outcome<T> = std::result::Result<T, TenantError>;

/// Ids appear in URLs, logs and secret names.
pub fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.starts_with('-')
        && !id.ends_with('-')
}

fn valid_domain(domain: &str) -> bool {
    domain.contains('.')
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && !domain
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
}

/// Networks that may relay as the tenant. A very wide one would let
/// strangers send as the tenant, so it is refused.
fn check_cidrs(cidrs: &[String]) -> Outcome<Vec<String>> {
    cidrs
        .iter()
        .map(|text| {
            let text = text.trim();
            let net: IpNet = text
                .parse()
                .or_else(|_| text.parse::<std::net::IpAddr>().map(IpNet::from))
                .map_err(|_| {
                    TenantError::Invalid(format!("{text:?} is not an IP address or network"))
                })?;
            let widest = if net.addr().is_ipv4() { 16 } else { 32 };
            if net.prefix_len() < widest {
                return Err(TenantError::Invalid(format!(
                    "{net} is too wide: use a /{widest} or smaller"
                )));
            }
            Ok(net.trunc().to_string())
        })
        .collect()
}

#[derive(Clone)]
pub struct TenantStore {
    db: StateDb,
}

/// Says the same for an id in use and one that was, whoever has it.
fn id_taken(id: &str) -> TenantError {
    TenantError::Conflict(format!("the id {id} cannot be used: choose another"))
}

impl TenantStore {
    pub fn new(db: StateDb) -> Result<Self> {
        db.migrate(MIGRATIONS)?;
        Ok(Self { db })
    }

    fn with<T>(&self, f: impl FnOnce(&mut rusqlite::Connection) -> Outcome<T>) -> Outcome<T> {
        self.db.with(|conn| Ok(f(conn)))?
    }

    /// Give every tenant in the configuration file a row.
    pub fn sync_managed(&self, tenants: &[TenantConfig]) -> Result<()> {
        self.db.with(|conn| {
            let tx = conn.transaction()?;
            let before: Vec<String> = tx
                .prepare("SELECT id FROM tenants WHERE managed = 1")?
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            tx.execute("UPDATE tenants SET managed = 0", [])?;
            for tenant in tenants {
                tx.execute(
                    "INSERT INTO tenants (id, kind, name, managed, created_at)
                     VALUES (?1, 'customer', ?1, 1, ?2)
                     ON CONFLICT (id) DO UPDATE SET managed = 1",
                    params![tenant.id, crate::now()],
                )?;
            }
            // Whoever made a tenant with this id before the operator put it
            // in the file does not manage it from then on.
            for tenant in tenants.iter().filter(|t| !before.contains(&t.id)) {
                tx.execute(
                    "UPDATE tenants SET parent_id = NULL WHERE id = ?1",
                    [&tenant.id],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    pub fn create(&self, new: &NewTenant) -> Outcome<Tenant> {
        if !valid_id(&new.id) {
            return Err(TenantError::Invalid(
                "a tenant id is 1 to 64 lower-case letters, digits and hyphens".into(),
            ));
        }
        let name = checked_name(&new.name)?;
        let cidrs = check_cidrs(&new.trusted_cidrs)?;
        self.with(|conn| {
            check_parent(conn, &new.id, new.kind, new.parent_id.as_deref())?;
            let used: bool = conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM deleted_tenants WHERE id = ?1)",
                [&new.id],
                |row| row.get(0),
            )?;
            if used {
                return Err(id_taken(&new.id));
            }
            let added = conn.execute(
                "INSERT OR IGNORE INTO tenants
                    (id, parent_id, kind, name, trusted_cidrs, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    new.id,
                    new.parent_id,
                    new.kind.as_str(),
                    name,
                    serde_json::to_string(&cidrs).expect("strings serialise"),
                    crate::now()
                ],
            )?;
            if added == 0 {
                return Err(id_taken(&new.id));
            }
            Ok(())
        })?;
        self.get(&new.id)
    }

    pub fn get(&self, id: &str) -> Outcome<Tenant> {
        self.with(|conn| {
            conn.query_row(
                &format!("SELECT {TENANT_COLUMNS} FROM tenants WHERE id = ?1"),
                [id],
                tenant_from,
            )
            .optional()?
            .ok_or(TenantError::NotFound)
        })
    }

    pub fn list(&self, scope: &Scope) -> Result<Vec<Tenant>> {
        let mut args: Vec<Sql> = Vec::new();
        let sql = format!(
            "SELECT {TENANT_COLUMNS} FROM tenants WHERE {} ORDER BY name COLLATE NOCASE, id",
            scope.sql("id", &mut args)
        );
        self.db.with(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(args), tenant_from)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// The tenant and, for an MSP, its customers.
    pub fn family(&self, id: &str) -> Result<Vec<String>> {
        self.db.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id FROM tenants WHERE id = ?1
                 UNION SELECT id FROM tenants WHERE parent_id = ?1 ORDER BY id",
            )?;
            let rows = stmt.query_map([id], |row| row.get(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Change a tenant's name, networks and suspension.
    pub fn update(
        &self,
        id: &str,
        name: &str,
        trusted_cidrs: &[String],
        suspended: bool,
    ) -> Outcome<Tenant> {
        let name = checked_name(name)?;
        let cidrs = check_cidrs(trusted_cidrs)?;
        let current = self.get(id)?;
        if current.managed && cidrs != current.trusted_cidrs {
            return Err(TenantError::Conflict(format!(
                "the networks of {id} are set in the configuration file"
            )));
        }
        self.with(|conn| {
            conn.execute(
                "UPDATE tenants SET name = ?2, trusted_cidrs = ?3, suspended = ?4 WHERE id = ?1",
                params![
                    id,
                    name,
                    serde_json::to_string(&cidrs).expect("strings serialise"),
                    suspended
                ],
            )?;
            Ok(())
        })?;
        self.get(id)
    }

    /// Move a customer to another MSP, or to none.
    pub fn set_parent(&self, id: &str, parent: Option<&str>) -> Outcome<Tenant> {
        let tenant = self.get(id)?;
        self.with(|conn| {
            check_parent(conn, id, tenant.kind, parent)?;
            conn.execute(
                "UPDATE tenants SET parent_id = ?2 WHERE id = ?1",
                params![id, parent],
            )?;
            Ok(())
        })?;
        self.get(id)
    }

    /// Only a tenant with no customers and no domains can go. Its id is never
    /// used again: its messages, held mail and audit log are kept for as long
    /// as any other, and belong to nobody else. Its recipients and the
    /// secrets of its mailbox platforms go now.
    pub fn delete(&self, id: &str) -> Outcome<()> {
        if self.get(id)?.managed {
            return Err(TenantError::Conflict(format!(
                "{id} is set in the configuration file: remove it there"
            )));
        }
        self.with(|conn| {
            let tx = conn.transaction()?;
            let (children, domains): (i64, i64) = tx.query_row(
                "SELECT (SELECT COUNT(*) FROM tenants WHERE parent_id = ?1),
                        (SELECT COUNT(*) FROM domains WHERE tenant_id = ?1)",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            if children > 0 || domains > 0 {
                return Err(TenantError::Conflict(format!(
                    "{id} still has {children} customers and {domains} domains: remove them first"
                )));
            }
            tx.execute("DELETE FROM tenants WHERE id = ?1", [id])?;
            tx.execute(
                "INSERT OR REPLACE INTO deleted_tenants (id, deleted_at) VALUES (?1, ?2)",
                params![id, crate::now()],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Claim a domain for a tenant. It receives nothing until it is verified.
    pub fn add_domain(&self, tenant: &str, domain: &str) -> Outcome<Domain> {
        let domain = normalise_domain(domain);
        if !valid_domain(&domain) {
            return Err(TenantError::Invalid(format!(
                "{domain:?} is not a domain name (use the xn-- form for international names)"
            )));
        }
        self.get(tenant)?;
        let mut token = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut token);
        self.with(|conn| {
            // The same answer whoever holds it, so a claim cannot be used to
            // find out who else is a customer.
            conn.execute(
                "INSERT OR IGNORE INTO domains (domain, tenant_id, token, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![domain, tenant, hex::encode(token), crate::now()],
            )?;
            Ok(())
        })?;
        self.domain(tenant, &domain)
    }

    pub fn domain(&self, tenant: &str, domain: &str) -> Outcome<Domain> {
        let domain = normalise_domain(domain);
        self.with(|conn| {
            conn.query_row(
                &format!(
                    "SELECT {DOMAIN_COLUMNS} FROM domains WHERE tenant_id = ?1 AND domain = ?2"
                ),
                [tenant, &domain],
                domain_from,
            )
            .optional()?
            .ok_or(TenantError::NotFound)
        })
    }

    /// The tenant that has proved `domain`.
    pub fn verified_owner(&self, domain: &str) -> Result<Option<String>> {
        let domain = normalise_domain(domain);
        self.db.with(|conn| {
            Ok(conn
                .query_row(
                    "SELECT tenant_id FROM domains WHERE domain = ?1 AND verified_at IS NOT NULL",
                    [domain],
                    |row| row.get(0),
                )
                .optional()?)
        })
    }

    pub fn domains(&self, scope: &Scope) -> Result<Vec<Domain>> {
        let mut args: Vec<Sql> = Vec::new();
        let sql = format!(
            "SELECT {DOMAIN_COLUMNS} FROM domains WHERE {} ORDER BY domain, tenant_id",
            scope.sql("tenant_id", &mut args)
        );
        self.db.with(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(args), domain_from)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// `records` are the TXT records at `_currawong.<domain>`, looked up now.
    pub fn verify_domain(&self, tenant: &str, domain: &str, records: &[String]) -> Outcome<Domain> {
        let claim = self.domain(tenant, domain)?;
        if claim.verified_at.is_some() {
            return Ok(claim);
        }
        if !records.iter().any(|txt| txt.trim() == claim.txt_value) {
            return Err(TenantError::Conflict(format!(
                "no TXT record at {} has the value {}. DNS changes can take a while to appear",
                claim.txt_name(),
                claim.txt_value
            )));
        }
        self.with(|conn| {
            conn.execute(
                "UPDATE domains SET verified_at = ?3 WHERE tenant_id = ?1 AND domain = ?2",
                params![tenant, claim.domain, crate::now()],
            )
            .map_err(|err| match err.sqlite_error_code() {
                Some(rusqlite::ErrorCode::ConstraintViolation) => TenantError::Conflict(format!(
                    "{} is already verified on this gateway. Contact the gateway operator",
                    claim.domain
                )),
                _ => err.into(),
            })?;
            Ok(())
        })?;
        self.domain(tenant, domain)
    }

    /// Changing where mail goes switches the domain off until it is
    /// activated again, so the new route is checked first.
    pub fn set_route(
        &self,
        tenant: &str,
        domain: &str,
        route: &DomainRoute,
        vetted: bool,
    ) -> Outcome<Domain> {
        let claim = self.domain(tenant, domain)?;
        if normalise_domain(&route.domain) != claim.domain {
            return Err(TenantError::Invalid(
                "the route is for another domain".into(),
            ));
        }
        let json =
            serde_json::to_string(route).map_err(|err| StoreError::Other(err.to_string()))?;
        self.with(|conn| {
            conn.execute(
                "UPDATE domains SET route_json = ?3, route_vetted = ?4, active = 0
                 WHERE tenant_id = ?1 AND domain = ?2",
                params![tenant, claim.domain, json, vetted],
            )?;
            Ok(())
        })?;
        self.domain(tenant, domain)
    }

    pub fn set_active(&self, tenant: &str, domain: &str, active: bool) -> Outcome<Domain> {
        let claim = self.domain(tenant, domain)?;
        if active && claim.verified_at.is_none() {
            return Err(TenantError::Conflict(format!(
                "{} is not verified yet",
                claim.domain
            )));
        }
        // The domain's MX points here, so without a route mail would loop.
        if active && claim.route.is_none() {
            return Err(TenantError::Conflict(format!(
                "set where mail for {} is delivered first",
                claim.domain
            )));
        }
        self.with(|conn| {
            conn.execute(
                "UPDATE domains SET active = ?3 WHERE tenant_id = ?1 AND domain = ?2",
                params![tenant, claim.domain, active],
            )?;
            Ok(())
        })?;
        self.domain(tenant, domain)
    }

    pub fn remove_domain(&self, tenant: &str, domain: &str) -> Outcome<()> {
        let claim = self.domain(tenant, domain)?;
        self.with(|conn| {
            conn.execute(
                "DELETE FROM domains WHERE tenant_id = ?1 AND domain = ?2",
                [tenant, claim.domain.as_str()],
            )?;
            Ok(())
        })
    }

    /// What the gateway acts on: tenants with networks, and verified domains
    /// that are switched on. An MSP's suspension covers its customers.
    pub fn overlay(&self) -> Result<Overlay> {
        let tenants = self.list(&Scope::All)?;
        let off: Vec<&str> = tenants
            .iter()
            .filter(|t| t.suspended)
            .map(|t| t.id.as_str())
            .collect();
        let suspended = tenants
            .iter()
            .filter(|t| t.suspended || t.parent_id.as_deref().is_some_and(|p| off.contains(&p)))
            .map(|t| t.id.clone())
            .collect();
        let domains = self
            .domains(&Scope::All)?
            .into_iter()
            .filter(|d| d.active && d.verified_at.is_some())
            .map(|d| LiveDomain {
                domain: d.domain,
                tenant_id: d.tenant_id,
                route: d.route,
                vetted: d.route_vetted,
            })
            .collect();
        let tenants = tenants
            .into_iter()
            .map(|t| LiveTenant {
                nets: t
                    .trusted_cidrs
                    .iter()
                    .filter_map(|net| net.parse().ok())
                    .collect(),
                id: t.id,
            })
            .collect();
        Ok(Overlay {
            tenants,
            domains,
            suspended,
        })
    }
}

fn checked_name(name: &str) -> Outcome<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 120 || name.chars().any(char::is_control) {
        return Err(TenantError::Invalid(
            "a tenant name is 1 to 120 characters".into(),
        ));
    }
    Ok(name.to_string())
}

/// Two levels only: a customer's parent is an MSP, and an MSP has no parent.
fn check_parent(
    conn: &rusqlite::Connection,
    id: &str,
    kind: TenantKind,
    parent: Option<&str>,
) -> Outcome<()> {
    let Some(parent) = parent else {
        return Ok(());
    };
    if kind == TenantKind::Msp || parent == id {
        return Err(TenantError::Invalid(
            "an MSP cannot be placed under another tenant".into(),
        ));
    }
    let parent_kind: Option<String> = conn
        .query_row("SELECT kind FROM tenants WHERE id = ?1", [parent], |row| {
            row.get(0)
        })
        .optional()?;
    match parent_kind.as_deref() {
        Some("msp") => Ok(()),
        _ => Err(TenantError::Invalid(format!("{parent} is not an MSP"))),
    }
}

const TENANT_COLUMNS: &str =
    "id, parent_id, kind, name, trusted_cidrs, suspended, managed, created_at";

fn tenant_from(row: &rusqlite::Row) -> rusqlite::Result<Tenant> {
    let kind: String = row.get(2)?;
    Ok(Tenant {
        id: row.get(0)?,
        parent_id: row.get(1)?,
        kind: if kind == "msp" {
            TenantKind::Msp
        } else {
            TenantKind::Customer
        },
        name: row.get(3)?,
        trusted_cidrs: json(row, 4)?,
        suspended: row.get(5)?,
        managed: row.get(6)?,
        created_at: row.get(7)?,
    })
}

const DOMAIN_COLUMNS: &str =
    "domain, tenant_id, token, route_json, verified_at, active, created_at, route_vetted";

fn domain_from(row: &rusqlite::Row) -> rusqlite::Result<Domain> {
    let token: String = row.get(2)?;
    let route = match row.get::<_, Option<String>>(3)? {
        Some(_) => Some(json(row, 3)?),
        None => None,
    };
    Ok(Domain {
        domain: row.get(0)?,
        tenant_id: row.get(1)?,
        txt_value: format!("{TXT_PREFIX}{token}"),
        route,
        verified_at: row.get(4)?,
        active: row.get(5)?,
        created_at: row.get(6)?,
        route_vetted: row.get(7)?,
    })
}

fn json<T: serde::de::DeserializeOwned>(row: &rusqlite::Row, index: usize) -> rusqlite::Result<T> {
    let text: String = row.get(index)?;
    serde_json::from_str(&text).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(index, rusqlite::types::Type::Text, err.into())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> TenantStore {
        let store = TenantStore::new(StateDb::in_memory().unwrap()).unwrap();
        for (id, kind, parent) in [
            ("msp-one", TenantKind::Msp, None),
            ("msp-two", TenantKind::Msp, None),
            ("acme", TenantKind::Customer, Some("msp-one")),
            ("bravo", TenantKind::Customer, Some("msp-two")),
        ] {
            store
                .create(&NewTenant {
                    id: id.into(),
                    parent_id: parent.map(str::to_string),
                    kind,
                    name: id.to_uppercase(),
                    trusted_cidrs: Vec::new(),
                })
                .unwrap();
        }
        store
    }

    fn route(domain: &str) -> DomainRoute {
        DomainRoute {
            domain: domain.into(),
            next_hop: "10.0.0.5".into(),
            platform: None,
        }
    }

    #[test]
    fn a_domain_receives_mail_only_once_verified_routed_and_active() {
        let store = store();
        let claim = store.add_domain("acme", "Acme.Example.").unwrap();
        assert_eq!(claim.txt_name(), "_currawong.acme.example");
        assert!(claim.txt_value.starts_with("currawong-verify="));
        assert!(store.overlay().unwrap().domains.is_empty());
        store
            .set_route("acme", "acme.example", &route("acme.example"), true)
            .unwrap();
        assert!(matches!(
            store.set_active("acme", "acme.example", true),
            Err(TenantError::Conflict(_))
        ));
        let wrong = ["v=spf1 -all".to_string(), "currawong-verify=".to_string()];
        assert!(store.verify_domain("acme", "acme.example", &wrong).is_err());
        assert!(store.verify_domain("acme", "acme.example", &[]).is_err());
        store
            .verify_domain(
                "acme",
                "acme.example",
                std::slice::from_ref(&claim.txt_value),
            )
            .unwrap();
        assert!(
            store.overlay().unwrap().domains.is_empty(),
            "not active yet"
        );
        store.set_active("acme", "acme.example", true).unwrap();
        let overlay = store.overlay().unwrap();
        assert_eq!(overlay.domains[0].domain, "acme.example");
        assert_eq!(overlay.domains[0].tenant_id, "acme");
        // A new route is checked again before mail uses it.
        store
            .set_route("acme", "acme.example", &route("acme.example"), true)
            .unwrap();
        assert!(store.overlay().unwrap().domains.is_empty());
    }

    #[test]
    fn a_domain_can_be_claimed_by_many_and_proved_by_one() {
        let store = store();
        let mine = store.add_domain("acme", "shared.example").unwrap();
        let theirs = store.add_domain("bravo", "shared.example").unwrap();
        assert_ne!(mine.txt_value, theirs.txt_value);
        // Another tenant's record proves nothing for this one.
        assert!(store
            .verify_domain(
                "bravo",
                "shared.example",
                std::slice::from_ref(&mine.txt_value)
            )
            .is_err());
        store
            .verify_domain("acme", "shared.example", &[mine.txt_value])
            .unwrap();
        assert!(matches!(
            store.verify_domain("bravo", "shared.example", &[theirs.txt_value]),
            Err(TenantError::Conflict(_))
        ));
        assert_eq!(
            store.verified_owner("shared.example").unwrap().as_deref(),
            Some("acme")
        );
    }

    #[test]
    fn the_hierarchy_has_two_levels_and_families_do_not_overlap() {
        let store = store();
        assert_eq!(store.family("msp-one").unwrap(), ["acme", "msp-one"]);
        assert_eq!(store.family("acme").unwrap(), ["acme"]);
        assert!(store.family("nobody").unwrap().is_empty());
        for (kind, parent) in [
            (TenantKind::Customer, "acme"),
            (TenantKind::Msp, "msp-one"),
            (TenantKind::Customer, "nobody"),
        ] {
            let new = NewTenant {
                id: "new".into(),
                parent_id: Some(parent.into()),
                kind,
                name: "New".into(),
                trusted_cidrs: Vec::new(),
            };
            assert!(matches!(store.create(&new), Err(TenantError::Invalid(_))));
        }
        assert!(store.delete("msp-one").is_err(), "still has a customer");
        store.delete("acme").unwrap();
        store.delete("msp-one").unwrap();
    }

    #[test]
    fn suspending_an_msp_suspends_its_customers() {
        let store = store();
        store.update("msp-one", "MSP One", &[], true).unwrap();
        let mut off = store.overlay().unwrap().suspended;
        off.sort();
        assert_eq!(off, ["acme", "msp-one"]);
    }

    #[test]
    fn wide_networks_and_bad_names_are_refused() {
        let store = store();
        let set = |net: &str| store.update("acme", "Acme", &[net.to_string()], false);
        for bad in ["0.0.0.0/0", "10.0.0.0/8", "::/0", "2001::/16", "office"] {
            assert!(matches!(set(bad), Err(TenantError::Invalid(_))), "{bad}");
        }
        assert_eq!(set("192.0.2.7").unwrap().trusted_cidrs, ["192.0.2.7/32"]);
        for bad in [
            "",
            "localhost",
            "a..b",
            "-a.example",
            "10.0.0.1",
            "a b.example",
        ] {
            assert!(store.add_domain("acme", bad).is_err(), "{bad}");
        }
        for bad in ["", "Acme", "a/b", "-a", "a-", "a.b"] {
            assert!(!valid_id(bad), "{bad}");
        }
    }

    #[test]
    fn tenants_from_the_configuration_file_are_kept_in_step() {
        let store = store();
        let configured = |id: &str| TenantConfig {
            id: id.into(),
            domains: Vec::new(),
            trusted_cidrs: Vec::new(),
            ..TenantConfig::default()
        };
        store.sync_managed(&[configured("agency")]).unwrap();
        assert!(store.get("agency").unwrap().managed);
        assert!(store.delete("agency").is_err());
        store.sync_managed(&[]).unwrap();
        assert!(!store.get("agency").unwrap().managed);
        store.delete("agency").unwrap();
    }

    #[test]
    fn an_id_is_never_used_for_two_tenants() {
        let store = store();
        let new = NewTenant {
            id: "cobalt".into(),
            parent_id: None,
            kind: TenantKind::Customer,
            name: "Acme".into(),
            trusted_cidrs: Vec::new(),
        };
        store.create(&new).unwrap();
        let taken = store.create(&new).unwrap_err().to_string();
        store.delete("cobalt").unwrap();
        let used = store.create(&new).unwrap_err().to_string();
        assert_eq!(taken, used, "an answer that says nothing about whose it is");
    }

    #[test]
    fn the_configuration_file_takes_a_tenant_from_whoever_guessed_its_id() {
        let store = store();
        let new = |id: &str, kind, parent: Option<&str>| NewTenant {
            id: id.into(),
            parent_id: parent.map(str::to_string),
            kind,
            name: id.into(),
            trusted_cidrs: Vec::new(),
        };
        store.create(&new("msp", TenantKind::Msp, None)).unwrap();
        store
            .create(&new("agency", TenantKind::Customer, Some("msp")))
            .unwrap();
        let file = [TenantConfig {
            id: "agency".into(),
            ..TenantConfig::default()
        }];
        store.sync_managed(&file).unwrap();
        assert_eq!(store.family("msp").unwrap(), ["msp"]);
        // The operator may give it to an MSP afterwards.
        store.set_parent("agency", Some("msp")).unwrap();
        store.sync_managed(&file).unwrap();
        assert_eq!(store.family("msp").unwrap(), ["agency", "msp"]);
    }
}
