//! Reads each tenant's directory from Microsoft 365 or Google Workspace on a
//! schedule, for `recipients.validate` and for the BEC staff directory.
//!
//! A sync either replaces everything it said before or changes nothing. With
//! `recipients.validate` on, an address that goes missing has its mail
//! refused, so a list that may be incomplete is never stored.
use crate::mailbox::{MailboxProvider, Router};
use currawong_core::directory::{Person, StaffDirectory};
use currawong_store::{recipients::normalise, Recipient, Scope, State, StoreError};
use rusqlite::{params, types::Value as Sql};
use serde::Serialize;
use std::{collections::HashSet, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

const MIGRATIONS: currawong_store::Migrations = &[(
    "directory_syncs/1",
    "CREATE TABLE directory_syncs (
        tenant_id TEXT NOT NULL,
        source TEXT NOT NULL,
        attempted_at INTEGER NOT NULL,
        succeeded_at INTEGER,
        addresses INTEGER NOT NULL DEFAULT 0,
        error TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (tenant_id, source)
    ) WITHOUT ROWID;",
)];

/// A failed sync is tried again this soon.
const RETRY: Duration = Duration::from_secs(900);

/// The last sync of one tenant's directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SyncStatus {
    pub tenant_id: String,
    /// `m365` or `google_workspace`.
    pub source: String,
    pub attempted_at: i64,
    pub succeeded_at: Option<i64>,
    /// Addresses stored by the last sync that worked.
    pub addresses: u64,
    /// Why the last attempt failed. Empty when it worked.
    pub error: String,
}

pub struct DirectorySync {
    state: State,
    router: Arc<Router>,
    /// The BEC staff directory, when the classifier is on.
    staff: Option<Arc<StaffDirectory>>,
}

impl DirectorySync {
    pub fn new(
        state: State,
        router: Arc<Router>,
        staff: Option<Arc<StaffDirectory>>,
    ) -> Result<Arc<Self>, StoreError> {
        state.db.migrate(MIGRATIONS)?;
        let sync = Self {
            state,
            router,
            staff,
        };
        // People from before the restart, until the first sync is done.
        sync.load_staff()?;
        Ok(Arc::new(sync))
    }

    /// Sync one tenant now. Returns how many addresses were stored.
    pub async fn sync_now(&self, tenant: &str) -> Result<usize, String> {
        let (_, provider) = self
            .router
            .directories()
            .into_iter()
            .find(|(id, _)| id == tenant)
            .ok_or_else(|| format!("tenant {tenant} has no directory to sync"))?;
        self.sync(tenant, provider.as_ref()).await
    }

    async fn sync(&self, tenant: &str, provider: &dyn MailboxProvider) -> Result<usize, String> {
        let source = provider.name();
        let read = match provider.sync_directory().await {
            Ok(all) => self.own(tenant, all),
            Err(err) => Err(err.to_string()),
        };
        let (state, owner) = (self.state.clone(), tenant.to_string());
        let stored = tokio::task::spawn_blocking(move || {
            let result = read.and_then(|entries| {
                state
                    .recipients
                    .replace(&owner, source, &entries)
                    .map_err(|err| err.to_string())
            });
            note(&state, &owner, source, &result).map_err(|err| err.to_string())?;
            result
        })
        .await
        .map_err(|err| err.to_string())??;
        self.load_staff().map_err(|err| err.to_string())?;
        Ok(stored)
    }

    /// The addresses in the tenant's own domains. Guests and outside contacts
    /// are left out: one address would make the directory answer for its
    /// whole domain, and that domain may belong to another tenant here.
    fn own(&self, tenant: &str, all: Vec<Recipient>) -> Result<Vec<Recipient>, String> {
        let read = all.len();
        let entries: Vec<Recipient> = all
            .into_iter()
            .filter(|entry| self.router.owns(tenant, &entry.address))
            .collect();
        if entries.is_empty() {
            return Err(format!(
                "none of the {read} addresses in the directory is in the tenant's domains"
            ));
        }
        Ok(entries)
    }

    fn load_staff(&self) -> Result<(), StoreError> {
        let Some(staff) = &self.staff else {
            return Ok(());
        };
        let mut seen = HashSet::new();
        let people = self
            .state
            .recipients
            .list(&Scope::All, i64::MAX as usize)?
            .into_iter()
            // One entry per person: not their aliases, and not a group.
            .filter(|entry| !entry.name.is_empty() && entry.address == normalise(&entry.mailbox))
            .filter(|entry| seen.insert(entry.address.clone()))
            .map(|entry| Person {
                email: entry.address,
                name: entry.name,
                vip: entry.vip,
            })
            .collect();
        staff.set_synced(people);
        Ok(())
    }

    /// One task per tenant, so a slow directory holds up nobody else.
    pub fn spawn(self: &Arc<Self>, every: Duration, shutdown: &CancellationToken) {
        for (tenant, provider) in self.router.directories() {
            let (this, shutdown) = (Arc::clone(self), shutdown.clone());
            tokio::spawn(async move {
                loop {
                    let wait = match this.sync(&tenant, provider.as_ref()).await {
                        Ok(addresses) => {
                            tracing::info!(%tenant, addresses, "directory synced");
                            every
                        }
                        Err(err) => {
                            tracing::error!(
                                %tenant, %err,
                                "directory sync failed, keeping the previous addresses"
                            );
                            RETRY.min(every)
                        }
                    };
                    tokio::select! {
                        _ = shutdown.cancelled() => return,
                        _ = tokio::time::sleep(wait) => {}
                    }
                }
            });
        }
    }

    pub fn status(&self, scope: &Scope) -> Result<Vec<SyncStatus>, StoreError> {
        let mut args: Vec<Sql> = Vec::new();
        let sql = format!(
            "SELECT tenant_id, source, attempted_at, succeeded_at, addresses, error
             FROM directory_syncs WHERE {} ORDER BY tenant_id, source",
            scope.sql("tenant_id", &mut args)
        );
        self.state.db.with(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(args), |row| {
                Ok(SyncStatus {
                    tenant_id: row.get(0)?,
                    source: row.get(1)?,
                    attempted_at: row.get(2)?,
                    succeeded_at: row.get(3)?,
                    addresses: row.get::<_, i64>(4)? as u64,
                    error: row.get(5)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }
}

fn note(
    state: &State,
    tenant: &str,
    source: &str,
    result: &Result<usize, String>,
) -> Result<(), StoreError> {
    let (stored, error) = match result {
        Ok(stored) => (Some(*stored as i64), ""),
        Err(err) => (None, err.as_str()),
    };
    state.db.with(|conn| {
        conn.execute(
            "INSERT INTO directory_syncs
                (tenant_id, source, attempted_at, succeeded_at, addresses, error)
             VALUES (?1, ?2, unixepoch(), IIF(?3 IS NULL, NULL, unixepoch()), IFNULL(?3, 0), ?4)
             ON CONFLICT (tenant_id, source) DO UPDATE SET
                attempted_at = excluded.attempted_at,
                succeeded_at = IFNULL(excluded.succeeded_at, succeeded_at),
                addresses = IFNULL(?3, addresses),
                error = excluded.error",
            params![tenant, source, stored, error],
        )?;
        Ok(())
    })
}
