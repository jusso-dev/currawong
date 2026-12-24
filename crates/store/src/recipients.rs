//! Known mailboxes per tenant: from directory sync (Microsoft Graph, Google),
//! a CSV export, or entries an administrator added. Used to refuse mail to
//! addresses that do not exist and to pick the mailbox platform in a hybrid
//! organisation.
use crate::{Migrations, Result, Scope, StateDb};
use rusqlite::{params, types::Value as Sql};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

const MIGRATIONS: Migrations = &[
    (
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
    ),
    (
        "recipients/2",
        "CREATE INDEX recipients_revision ON recipients (tenant_id, source, revision);",
    ),
];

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

/// Rows written or deleted at a time, and the pause that lets others in.
const BATCH: usize = 1000;
const PAUSE: std::time::Duration = std::time::Duration::from_millis(1);

#[derive(Clone)]
pub struct RecipientDirectory {
    db: StateDb,
    /// One replacement at a time.
    replacing: Arc<Mutex<()>>,
}

impl RecipientDirectory {
    pub fn new(db: StateDb) -> Result<Self> {
        db.migrate(MIGRATIONS)?;
        Ok(Self {
            db,
            replacing: Arc::default(),
        })
    }

    /// Replace everything `source` said about the tenant: people it no longer
    /// lists are gone, other sources are not touched. Returns how many
    /// addresses are stored. Entries that are not addresses are skipped.
    ///
    /// Written a batch at a time, so that a large directory does not keep
    /// mail waiting for the database. New people come first and the old ones
    /// go last: until it is done, and if it fails, both are known.
    pub fn replace(&self, tenant: &str, source: &str, entries: &[Recipient]) -> Result<usize> {
        let _alone = self.replacing.lock().unwrap_or_else(|err| err.into_inner());
        let now = crate::now();
        let revision: i64 = self.db.with(|conn| {
            let next = "SELECT COALESCE(MAX(revision), 0) + 1 FROM recipients";
            Ok(conn.query_row(next, [], |row| row.get(0))?)
        })?;
        for batch in entries.chunks(BATCH) {
            self.db.with(|conn| {
                let tx = conn.transaction()?;
                {
                    let mut insert = tx.prepare_cached(
                        "INSERT OR REPLACE INTO recipients
                            (tenant_id, source, address, domain, mailbox, name, vip, location,
                             updated_at, revision)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    )?;
                    for entry in batch {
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
                Ok(tx.commit()?)
            })?;
            std::thread::sleep(PAUSE);
        }
        loop {
            let gone = self.db.with(|conn| {
                Ok(conn.execute(
                    "DELETE FROM recipients WHERE tenant_id = ?1 AND source = ?2 AND address IN
                        (SELECT address FROM recipients
                         WHERE tenant_id = ?1 AND source = ?2 AND revision < ?3 LIMIT ?4)",
                    params![tenant, source, revision, BATCH as i64],
                )?)
            })?;
            if gone == 0 {
                break;
            }
            std::thread::sleep(PAUSE);
        }
        self.db.with(|conn| {
            let count = "SELECT COUNT(*) FROM recipients WHERE tenant_id = ?1 AND source = ?2";
            let stored: i64 = conn.query_row(count, [tenant, source], |row| row.get(0))?;
            Ok(stored as usize)
        })
    }

    /// Everything any source said about a tenant that is no more.
    pub fn forget(&self, tenant: &str) -> Result<()> {
        for (source, ..) in self.sources(&Scope::tenant(tenant))? {
            self.replace(tenant, &source, &[])?;
        }
        Ok(())
    }

    /// When several sources know the address, one that knows where the
    /// mailbox is wins, then the most recently updated.
    pub fn lookup(&self, address: &str) -> Result<Lookup> {
        let address = normalise(address);
        let domain = address.rsplit_once('@').map(|(_, d)| d.to_string());
        self.db.look(|conn| {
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
        self.db.search(|conn| {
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
        self.db.search(|conn| {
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

    #[test]
    fn a_large_import_does_not_hold_up_lookups() {
        let dir = tempfile::tempdir().unwrap();
        let db = StateDb::open(&dir.path().join("state.sqlite")).unwrap();
        let directory = RecipientDirectory::new(db).unwrap();
        directory
            .replace("b", "csv", &[Recipient::new("lee@b.example")])
            .unwrap();
        let entries = |from: usize| -> Vec<Recipient> {
            (from..from + 30_000)
                .map(|n| Recipient::new(&format!("p{n}@a.example")))
                .collect()
        };
        directory.replace("a", "csv", &entries(0)).unwrap();
        let importer = {
            let (directory, entries) = (directory.clone(), entries(15_000));
            std::thread::spawn(move || directory.replace("a", "csv", &entries).unwrap())
        };
        let mut longest = std::time::Duration::ZERO;
        while !importer.is_finished() {
            let started = std::time::Instant::now();
            let found = directory.lookup("lee@b.example").unwrap();
            assert!(matches!(found, Lookup::Known { .. }));
            longest = longest.max(started.elapsed());
        }
        assert_eq!(importer.join().unwrap(), 30_000);
        assert!(longest.as_millis() < 500, "{longest:?}");
        let gone = directory.lookup("p1@a.example").unwrap();
        assert!(matches!(gone, Lookup::Unknown), "the old list is gone");
        directory.forget("a").unwrap();
        let none = directory.lookup("p20000@a.example").unwrap();
        assert!(matches!(none, Lookup::NoData));
    }
}
