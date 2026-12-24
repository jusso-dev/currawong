//! Known mailboxes per tenant: from directory sync (Microsoft Graph, Google),
//! a CSV export, or entries an administrator added. Used to refuse mail to
//! addresses that do not exist and to pick the mailbox platform in a hybrid
//! organisation.
use crate::{Migrations, Result, Scope, StateDb};
use rusqlite::{params, types::Value as Sql};
use serde::{Deserialize, Serialize};

const MIGRATIONS: Migrations = &[(
    "recipients/1",
    "CREATE TABLE recipients (
        tenant_id TEXT NOT NULL,
        source TEXT NOT NULL,
        address TEXT NOT NULL,
        domain TEXT NOT NULL,
        mailbox TEXT NOT NULL,
        name TEXT NOT NULL,
        vip INTEGER NOT NULL,
        location TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        -- Orders updates made within the same second.
        revision INTEGER NOT NULL,
        PRIMARY KEY (tenant_id, source, address)
    ) WITHOUT ROWID;
    CREATE INDEX recipients_address ON recipients (address);
    CREATE INDEX recipients_domain ON recipients (domain);",
)];

/// Where a hybrid organisation keeps this mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecipientLocation {
    OnPrem,
    Cloud,
    /// Not known. Mail goes to the on-premises servers, which route it.
    #[default]
    Auto,
}

impl RecipientLocation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OnPrem => "on_prem",
            Self::Cloud => "cloud",
            Self::Auto => "auto",
        }
    }

    fn parse(text: &str) -> Self {
        match text {
            "on_prem" => Self::OnPrem,
            "cloud" => Self::Cloud,
            _ => Self::Auto,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Recipient {
    pub address: String,
    /// The mailbox's primary address. Equal to `address` unless this is an
    /// alias; empty is read as `address`.
    #[serde(default)]
    pub mailbox: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub vip: bool,
    #[serde(default)]
    pub location: RecipientLocation,
}

impl Recipient {
    pub fn new(address: &str) -> Self {
        Self {
            address: address.into(),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Known {
        tenant_id: String,
        recipient: Recipient,
    },
    /// The directory covers this domain and the address is not in it.
    Unknown,
    /// Nothing is known about the domain: this says nothing about the address.
    NoData,
}

/// Lower case, with any `+tag` kept: whether a tag is an alias is up to the
/// mailbox platform.
pub fn normalise(address: &str) -> String {
    address
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim_end_matches('.')
        .to_lowercase()
}

#[derive(Clone)]
pub struct RecipientDirectory {
    db: StateDb,
}

impl RecipientDirectory {
    pub fn new(db: StateDb) -> Result<Self> {
        db.migrate(MIGRATIONS)?;
        Ok(Self { db })
    }

    /// Replace everything `source` said about the tenant, in one
    /// transaction: people it no longer lists are gone, other sources are
    /// not touched. Returns how many addresses are stored. Entries that are
    /// not addresses are skipped.
    pub fn replace(&self, tenant: &str, source: &str, entries: &[Recipient]) -> Result<usize> {
        let now = crate::now();
        self.db.with(|conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "DELETE FROM recipients WHERE tenant_id = ?1 AND source = ?2",
                [tenant, source],
            )?;
            let revision: i64 = tx.query_row(
                "SELECT COALESCE(MAX(revision), 0) + 1 FROM recipients",
                [],
                |row| row.get(0),
            )?;
            {
                let mut insert = tx.prepare(
                    "INSERT OR REPLACE INTO recipients
                        (tenant_id, source, address, domain, mailbox, name, vip, location,
                         updated_at, revision)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )?;
                for entry in entries {
                    let address = normalise(&entry.address);
                    let Some((local, domain)) = address.rsplit_once('@') else {
                        continue;
                    };
                    if local.is_empty() || domain.is_empty() {
                        continue;
                    }
                    let mailbox = match normalise(&entry.mailbox) {
                        empty if empty.is_empty() => address.clone(),
                        mailbox => mailbox,
                    };
                    insert.execute(params![
                        tenant,
                        source,
                        address,
                        domain,
                        mailbox,
                        entry.name,
                        entry.vip,
                        entry.location.as_str(),
                        now,
                        revision
                    ])?;
                }
            }
            let stored: i64 = tx.query_row(
                "SELECT COUNT(*) FROM recipients WHERE tenant_id = ?1 AND source = ?2",
                [tenant, source],
                |row| row.get(0),
            )?;
            tx.commit()?;
            Ok(stored as usize)
        })
    }

    /// When several sources know the address, one that knows where the
    /// mailbox is wins, then the most recently updated.
    pub fn lookup(&self, address: &str) -> Result<Lookup> {
        let address = normalise(address);
        let domain = address.rsplit_once('@').map(|(_, d)| d.to_string());
        self.db.with(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT tenant_id, address, mailbox, name, vip, location FROM recipients
                 WHERE address = ?1 ORDER BY location = 'auto', revision DESC LIMIT 1",
            )?;
            let mut rows = stmt.query([&address])?;
            if let Some(row) = rows.next()? {
                return Ok(Lookup::Known {
                    tenant_id: row.get(0)?,
                    recipient: recipient_from(row)?,
                });
            }
            let covered: bool = conn
                .prepare_cached("SELECT EXISTS (SELECT 1 FROM recipients WHERE domain = ?1)")?
                .query_row([domain], |row| row.get(0))?;
            Ok(if covered {
                Lookup::Unknown
            } else {
                Lookup::NoData
            })
        })
    }

    pub fn list(&self, scope: &Scope, limit: usize) -> Result<Vec<Recipient>> {
        let mut args: Vec<Sql> = Vec::new();
        let sql = format!(
            "SELECT tenant_id, address, mailbox, name, vip, location FROM recipients
             WHERE {} ORDER BY address LIMIT {limit}",
            scope.sql("tenant_id", &mut args)
        );
        self.db.with(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(args), recipient_from)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Addresses stored per source, with the time of the last update.
    pub fn sources(&self, scope: &Scope) -> Result<Vec<(String, u64, i64)>> {
        let mut args: Vec<Sql> = Vec::new();
        let sql = format!(
            "SELECT source, COUNT(*), MAX(updated_at) FROM recipients WHERE {} GROUP BY source",
            scope.sql("tenant_id", &mut args)
        );
        self.db.with(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(args), |row| {
                Ok((row.get(0)?, row.get::<_, i64>(1)? as u64, row.get(2)?))
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }
}

fn recipient_from(row: &rusqlite::Row) -> rusqlite::Result<Recipient> {
    let location: String = row.get(5)?;
    Ok(Recipient {
        address: row.get(1)?,
        mailbox: row.get(2)?,
        name: row.get(3)?,
        vip: row.get(4)?,
        location: RecipientLocation::parse(&location),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn person(address: &str, location: RecipientLocation) -> Recipient {
        Recipient {
            location,
            ..Recipient::new(address)
        }
    }

    #[test]
    fn lookup_tells_unknown_addresses_from_unknown_domains() {
        let dir = RecipientDirectory::new(StateDb::in_memory().unwrap()).unwrap();
        let entries = [
            Recipient::new("Sam@Example.com.au"),
            Recipient::new("sam@example.com.au"),
            Recipient {
                mailbox: "sam@example.com.au".into(),
                ..Recipient::new("s.smith@example.com.au")
            },
            Recipient::new("not an address"),
            Recipient::new("@example.com.au"),
        ];
        assert_eq!(dir.replace("a", "csv", &entries).unwrap(), 2);
        let Lookup::Known {
            tenant_id,
            recipient,
        } = dir.lookup("<S.Smith@EXAMPLE.com.au>").unwrap()
        else {
            panic!("alias not found");
        };
        assert_eq!(tenant_id, "a");
        assert_eq!(recipient.mailbox, "sam@example.com.au");
        assert_eq!(
            dir.lookup("nobody@example.com.au").unwrap(),
            Lookup::Unknown
        );
        assert_eq!(dir.lookup("x@other.example").unwrap(), Lookup::NoData);
        assert_eq!(dir.lookup("postmaster").unwrap(), Lookup::NoData);
    }

    #[test]
    fn a_sync_replaces_its_own_entries_only() {
        let dir = RecipientDirectory::new(StateDb::in_memory().unwrap()).unwrap();
        dir.replace(
            "a",
            "csv",
            &[person("sam@a.example", RecipientLocation::Auto)],
        )
        .unwrap();
        dir.replace(
            "a",
            "m365",
            &[
                person("sam@a.example", RecipientLocation::Cloud),
                person("kim@a.example", RecipientLocation::Cloud),
            ],
        )
        .unwrap();
        let Lookup::Known { recipient, .. } = dir.lookup("sam@a.example").unwrap() else {
            panic!("missing");
        };
        assert_eq!(recipient.location, RecipientLocation::Cloud);
        // Both sources name a place: the later update wins, even within a second.
        let on_prem = [person("sam@a.example", RecipientLocation::OnPrem)];
        dir.replace("a", "csv", &on_prem).unwrap();
        let Lookup::Known { recipient, .. } = dir.lookup("sam@a.example").unwrap() else {
            panic!("missing");
        };
        assert_eq!(recipient.location, RecipientLocation::OnPrem);
        dir.replace("a", "m365", &[]).unwrap();
        assert!(matches!(
            dir.lookup("sam@a.example").unwrap(),
            Lookup::Known { .. }
        ));
        assert_eq!(dir.lookup("kim@a.example").unwrap(), Lookup::Unknown);
        assert!(dir.list(&Scope::tenant("b"), 10).unwrap().is_empty());
        assert_eq!(dir.list(&Scope::tenant("a"), 10).unwrap().len(), 1);
    }
}
