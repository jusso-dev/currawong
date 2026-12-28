//! SQLite policy store. The admin API edits policies through these calls;
//! the pack can be imported from and exported to TOML.
//!
//! Every edit names an owner namespace: `None` for the platform, `Some(tenant)`
//! for a tenant. A tenant can only read and write its own policies and groups,
//! cannot write global scope and cannot override the floor.
//!
//! Calls are synchronous. Async callers run them on a blocking thread.
use crate::model::{valid_tenant, Policy, PolicyError, PolicySet, Scope};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::{collections::BTreeSet, path::Path};

/// Applied in order, each in one transaction with its `PRAGMA user_version`,
/// which records how many have run. A crash part-way changes nothing.
const MIGRATIONS: &[&str] = &[include_str!("../migrations/0001_policies.sql")];

/// Columns of `policies` in the current layout, to refuse databases written by
/// an earlier development build of migration 0001.
const POLICY_COLUMNS: &[&str] = &[
    "tenant_id TEXT",
    "id TEXT",
    "scope_kind TEXT",
    "scope_value TEXT",
    "priority INTEGER",
    "enabled INTEGER",
    "dry_run INTEGER",
    "mandatory INTEGER",
    "override_floor TEXT",
    "conditions TEXT",
    "actions TEXT",
];

/// What to do with a default policy that is not in the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decided {
    Add,
    /// Add it as a dry run: it explains what it would do and does nothing.
    Try,
    LeaveOut,
}

pub struct PolicyStore {
    conn: Connection,
}

fn db(err: impl std::fmt::Display) -> PolicyError {
    PolicyError::Store(err.to_string())
}

fn ns(owner: Option<&str>) -> &str {
    owner.unwrap_or("")
}

type Row = (
    String,
    String,
    String,
    Option<String>,
    i64,
    bool,
    bool,
    bool,
    String,
    String,
    String,
);

impl PolicyStore {
    pub fn open(path: &Path) -> Result<Self, PolicyError> {
        currawong_core::secret::private_database(path).map_err(db)?;
        Self::migrate(Connection::open(path).map_err(db)?)
    }

    pub fn open_in_memory() -> Result<Self, PolicyError> {
        Self::migrate(Connection::open_in_memory().map_err(db)?)
    }

    fn migrate(mut conn: Connection) -> Result<Self, PolicyError> {
        let done: u32 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(db)?;
        for (index, sql) in MIGRATIONS.iter().enumerate().skip(done as usize) {
            let tx = conn.transaction().map_err(db)?;
            tx.execute_batch(sql).map_err(db)?;
            tx.pragma_update(None, "user_version", index as u32 + 1)
                .map_err(db)?;
            tx.commit().map_err(db)?;
        }
        let mut stmt = conn
            .prepare("SELECT name || ' ' || type FROM pragma_table_info('policies') ORDER BY cid")
            .map_err(db)?;
        let columns = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db)?;
        let meta: bool = conn
            .query_row(
                "SELECT COUNT(*) > 0 FROM sqlite_master WHERE name = 'policy_meta'",
                [],
                |row| row.get(0),
            )
            .map_err(db)?;
        if columns != POLICY_COLUMNS || !meta {
            return Err(PolicyError::Store(
                "policy database has an old layout from a development build; \
                 move it aside and restart to seed a new one"
                    .into(),
            ));
        }
        drop(stmt);
        Ok(Self { conn })
    }

    /// Goes up on every write. Cheap to poll.
    pub fn revision(&self) -> Result<i64, PolicyError> {
        let value: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM policy_meta WHERE key = 'revision'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(db)?;
        Ok(value.and_then(|v| v.parse().ok()).unwrap_or(0))
    }

    pub fn seeded(&self) -> Result<bool, PolicyError> {
        self.conn
            .query_row(
                "SELECT COUNT(*) > 0 FROM policy_meta WHERE key = 'seeded'",
                [],
                |row| row.get(0),
            )
            .map_err(db)
    }

    /// Every namespace, for the engine, read in one transaction.
    pub fn load(&self) -> Result<PolicySet, PolicyError> {
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        let set = snapshot(&tx)?;
        tx.finish().map_err(db)?;
        set.validate()?;
        Ok(set)
    }

    pub fn list(&self, owner: Option<&str>) -> Result<Vec<Policy>, PolicyError> {
        policies(&self.conn, Some(owner))
    }

    pub fn get(&self, owner: Option<&str>, id: &str) -> Result<Option<Policy>, PolicyError> {
        Ok(self.list(owner)?.into_iter().find(|p| p.id == id))
    }

    /// Insert or replace one policy in the owner's namespace.
    pub fn upsert(&mut self, owner: Option<&str>, policy: &Policy) -> Result<(), PolicyError> {
        let policy = owned(owner, policy)?;
        let name = namespace(owner)?;
        self.write(|tx| {
            upsert(tx, &policy)?;
            check_limits(tx, name)
        })
    }

    /// The platform policies of `pack` that nobody here has seen: a newer
    /// version has them, and a database is seeded only once. In the order they
    /// run. Those that were here and were deleted are not among them.
    pub fn unseen(&self, pack: &PolicySet) -> Result<Vec<Policy>, PolicyError> {
        unseen(&self.conn, pack)
    }

    /// Decide about a policy of [`Self::unseen`]. `false` when it is not one of
    /// them any more, and then nothing changes.
    pub fn settle(
        &mut self,
        pack: &PolicySet,
        id: &str,
        decision: Decided,
    ) -> Result<bool, PolicyError> {
        self.write(|tx| {
            let Some(mut policy) = unseen(tx, pack)?.into_iter().find(|p| p.id == id) else {
                return Ok(false);
            };
            if decision != Decided::LeaveOut {
                policy.dry_run |= decision == Decided::Try;
                upsert(tx, &owned(None, &policy)?)?;
            }
            mark_seen(tx, [policy.id])?;
            Ok(true)
        })
    }

    pub fn delete(&mut self, owner: Option<&str>, id: &str) -> Result<bool, PolicyError> {
        let owner = namespace(owner)?;
        self.write(|tx| {
            if owner.is_empty() {
                mark_seen(tx, [id.to_string()])?;
            }
            let changed = tx
                .execute(
                    "DELETE FROM policies WHERE tenant_id = ?1 AND id = ?2",
                    [owner, id],
                )
                .map_err(db)?;
            Ok(changed > 0)
        })
    }

    /// Replace one of the owner's groups. An empty list removes it.
    pub fn set_group(
        &mut self,
        owner: Option<&str>,
        name: &str,
        members: &[String],
    ) -> Result<(), PolicyError> {
        let owner = namespace(owner)?;
        self.write(|tx| {
            set_group(tx, owner, name, members)?;
            check_limits(tx, owner)
        })
    }

    /// Replace the owner's policies with the pack's, and set the groups the
    /// pack names. Other namespaces and unnamed groups are left alone.
    pub fn import(&mut self, owner: Option<&str>, set: &PolicySet) -> Result<(), PolicyError> {
        if !set.tenant_groups.is_empty() {
            return Err(PolicyError::Invalid(
                "tenant_groups can only be seeded, import into each tenant instead".into(),
            ));
        }
        let policies = set
            .policies
            .iter()
            .map(|p| owned(owner, p))
            .collect::<Result<Vec<_>, _>>()?;
        let owner = namespace(owner)?;
        self.write(|tx| {
            if owner.is_empty() {
                let before = self::policies(tx, Some(None))?;
                mark_seen(tx, before.into_iter().map(|policy| policy.id))?;
            }
            tx.execute("DELETE FROM policies WHERE tenant_id = ?1", [owner])
                .map_err(db)?;
            for policy in &policies {
                upsert(tx, policy)?;
            }
            for (name, members) in &set.groups {
                set_group(tx, owner, name, members)?;
            }
            check_limits(tx, owner)
        })
    }

    /// Everything a tenant that is no more had here.
    pub fn forget(&mut self, tenant: &str) -> Result<(), PolicyError> {
        let owner = namespace(Some(tenant))?;
        self.write(|tx| {
            for table in ["policies", "policy_groups"] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE tenant_id = ?1"),
                    [owner],
                )
                .map_err(db)?;
            }
            Ok(())
        })
    }

    pub fn import_toml(&mut self, owner: Option<&str>, text: &str) -> Result<(), PolicyError> {
        self.import(owner, &PolicySet::from_toml(text)?)
    }

    /// The owner's namespace as a pack, from one consistent read.
    pub fn export_toml(&self, owner: Option<&str>) -> Result<String, PolicyError> {
        let mut all = self.load()?;
        let groups = match owner {
            None => std::mem::take(&mut all.groups),
            Some(tenant) => all.tenant_groups.remove(tenant).unwrap_or_default(),
        };
        PolicySet {
            groups,
            policies: all
                .policies
                .into_iter()
                .filter(|p| p.tenant_id.as_deref() == owner)
                .collect(),
            ..PolicySet::default()
        }
        .to_toml()
    }

    /// Import a full operator pack, every namespace, once. Later calls do nothing.
    pub fn seed(&mut self, set: &PolicySet) -> Result<bool, PolicyError> {
        set.validate()?;
        if self.seeded()? {
            return Ok(false);
        }
        self.write(|tx| {
            for policy in &set.policies {
                upsert(tx, policy)?;
            }
            for (name, members) in &set.groups {
                set_group(tx, "", name, members)?;
            }
            for (tenant, groups) in &set.tenant_groups {
                for (name, members) in groups {
                    set_group(tx, tenant, name, members)?;
                }
            }
            let platform = set.policies.iter().filter(|p| p.tenant_id.is_none());
            mark_seen(tx, platform.map(|policy| policy.id.clone()))?;
            tx.execute(
                "INSERT OR REPLACE INTO policy_meta (key, value) VALUES ('seeded', '1')",
                [],
            )
            .map_err(db)?;
            Ok(true)
        })
    }

    /// Run a write in one transaction and bump the revision with it.
    fn write<T>(
        &mut self,
        f: impl FnOnce(&Connection) -> Result<T, PolicyError>,
    ) -> Result<T, PolicyError> {
        // What `f` reads first must still hold when it writes, and a second
        // writer has to wait, not fail.
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db)?;
        let out = f(&tx)?;
        tx.execute(
            "INSERT INTO policy_meta (key, value) VALUES ('revision', '1') \
             ON CONFLICT (key) DO UPDATE SET value = CAST(value AS INTEGER) + 1",
            [],
        )
        .map_err(db)?;
        tx.commit().map_err(db)?;
        Ok(out)
    }
}

fn unseen(conn: &Connection, pack: &PolicySet) -> Result<Vec<Policy>, PolicyError> {
    let mut seen = seen(conn)?;
    seen.extend(policies(conn, Some(None))?.into_iter().map(|p| p.id));
    let new = |policy: &&Policy| policy.tenant_id.is_none() && !seen.contains(&policy.id);
    let mut found: Vec<Policy> = pack.policies.iter().filter(new).cloned().collect();
    found.sort_by(|a, b| (a.priority, &a.id).cmp(&(b.priority, &b.id)));
    Ok(found)
}

/// Ids of platform policies that were here once, or were turned down.
fn seen(conn: &Connection) -> Result<BTreeSet<String>, PolicyError> {
    let stored: Option<String> = conn
        .query_row(
            "SELECT value FROM policy_meta WHERE key = 'seen'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(db)?;
    match stored {
        Some(text) => serde_json::from_str(&text).map_err(db),
        // Seeded by a version that did not write them down.
        None => Ok(BTreeSet::new()),
    }
}

fn mark_seen(conn: &Connection, ids: impl IntoIterator<Item = String>) -> Result<(), PolicyError> {
    let mut all = seen(conn)?;
    all.extend(ids);
    conn.execute(
        "INSERT OR REPLACE INTO policy_meta (key, value) VALUES ('seen', ?1)",
        [serde_json::to_string(&all).map_err(db)?],
    )
    .map_err(db)?;
    Ok(())
}

fn snapshot(conn: &Connection) -> Result<PolicySet, PolicyError> {
    let mut set = PolicySet {
        policies: policies(conn, None)?,
        ..PolicySet::default()
    };
    let mut stmt = conn
        .prepare("SELECT tenant_id, name, address FROM policy_groups ORDER BY 1, 2, 3")
        .map_err(db)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .map_err(db)?;
    for row in rows {
        let (tenant, name, address) = row.map_err(db)?;
        let groups = if tenant.is_empty() {
            &mut set.groups
        } else {
            set.tenant_groups.entry(tenant).or_default()
        };
        groups.entry(name).or_default().push(address);
    }
    Ok(set)
}

/// Policies in one namespace, or all of them when `only` is `None`.
fn policies(conn: &Connection, only: Option<Option<&str>>) -> Result<Vec<Policy>, PolicyError> {
    let mut stmt = conn
        .prepare(
            "SELECT tenant_id, id, scope_kind, scope_value, priority, enabled, dry_run, \
             mandatory, override_floor, conditions, actions FROM policies \
             WHERE ?1 IS NULL OR tenant_id = ?1 ORDER BY tenant_id, id",
        )
        .map_err(db)?;
    let rows = stmt
        .query_map([only.map(ns)], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
                row.get(7)?,
                row.get(8)?,
                row.get(9)?,
                row.get(10)?,
            ))
        })
        .map_err(db)?;
    let mut out = Vec::new();
    for row in rows {
        let (tenant, id, kind, value, priority, enabled, dry_run, mandatory, floor, c, a): Row =
            row.map_err(db)?;
        out.push(Policy {
            id,
            tenant_id: (!tenant.is_empty()).then_some(tenant),
            scope: Scope::from_parts(&kind, value)?,
            priority,
            enabled,
            dry_run,
            mandatory,
            override_floor: serde_json::from_str(&floor).map_err(db)?,
            conditions: serde_json::from_str(&c).map_err(db)?,
            actions: serde_json::from_str(&a).map_err(db)?,
        });
    }
    Ok(out)
}

/// The namespace key. An empty or padded tenant id would alias the platform.
fn namespace(owner: Option<&str>) -> Result<&str, PolicyError> {
    match owner {
        Some(tenant) if !valid_tenant(tenant) => Err(PolicyError::Invalid(format!(
            "tenant id {tenant:?} is not allowed"
        ))),
        _ => Ok(ns(owner)),
    }
}

/// The policy as it will be stored under `owner`. A tenant cannot write into
/// another namespace; validation then refuses global scope and floor overrides.
fn owned(owner: Option<&str>, policy: &Policy) -> Result<Policy, PolicyError> {
    namespace(owner)?;
    if policy.tenant_id.is_some() && policy.tenant_id.as_deref() != owner {
        return Err(PolicyError::Invalid(format!(
            "{}: belongs to another namespace",
            policy.id
        )));
    }
    let mut policy = policy.clone();
    policy.tenant_id = owner.map(str::to_string);
    policy.validate()?;
    Ok(policy)
}

fn upsert(conn: &Connection, policy: &Policy) -> Result<(), PolicyError> {
    conn.execute(
        "INSERT OR REPLACE INTO policies (tenant_id, id, scope_kind, scope_value, priority, \
         enabled, dry_run, mandatory, override_floor, conditions, actions) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            ns(policy.tenant_id.as_deref()),
            policy.id,
            policy.scope.kind(),
            policy.scope.value(),
            policy.priority,
            policy.enabled,
            policy.dry_run,
            policy.mandatory,
            serde_json::to_string(&policy.override_floor).map_err(db)?,
            serde_json::to_string(&policy.conditions).map_err(db)?,
            serde_json::to_string(&policy.actions).map_err(db)?,
        ],
    )
    .map_err(db)?;
    Ok(())
}

/// Every message for a tenant is held against all of its policies, on a path
/// that all tenants share, so what one tenant can add to it is limited. The
/// platform's own policies are not.
const MAX_POLICIES: i64 = 500;
const MAX_CONDITIONS: i64 = 2_000;
const MAX_POLICY_BYTES: i64 = 256 * 1024;
const MAX_MEMBERS: i64 = 50_000;
const MAX_MEMBER_BYTES: i64 = 4 * 1024 * 1024;

fn check_limits(conn: &Connection, tenant: &str) -> Result<(), PolicyError> {
    if tenant.is_empty() {
        return Ok(());
    }
    let two = |sql: &str| -> Result<(i64, i64), PolicyError> {
        conn.query_row(sql, [tenant], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(db)
    };
    let (policies, conditions) = two(
        "SELECT COUNT(*), COALESCE(SUM(json_array_length(conditions)), 0)
         FROM policies WHERE tenant_id = ?1",
    )?;
    let (bytes, _) = two("SELECT COALESCE(SUM(LENGTH(conditions) + LENGTH(actions)
                + LENGTH(COALESCE(scope_value, ''))), 0), 0
         FROM policies WHERE tenant_id = ?1")?;
    let (members, size) = two("SELECT COUNT(*), COALESCE(SUM(LENGTH(address)), 0)
         FROM policy_groups WHERE tenant_id = ?1")?;
    let what = if policies > MAX_POLICIES {
        format!("{MAX_POLICIES} policies")
    } else if conditions > MAX_CONDITIONS {
        format!("{MAX_CONDITIONS} conditions in all its policies")
    } else if bytes > MAX_POLICY_BYTES {
        format!("{} KB of policies", MAX_POLICY_BYTES / 1024)
    } else if members > MAX_MEMBERS || size > MAX_MEMBER_BYTES {
        format!("{MAX_MEMBERS} group members")
    } else {
        return Ok(());
    };
    Err(PolicyError::Invalid(format!(
        "a tenant can have at most {what}"
    )))
}

fn set_group(
    conn: &Connection,
    tenant: &str,
    name: &str,
    members: &[String],
) -> Result<(), PolicyError> {
    conn.execute(
        "DELETE FROM policy_groups WHERE tenant_id = ?1 AND name = ?2",
        [tenant, name],
    )
    .map_err(db)?;
    for address in members {
        conn.execute(
            "INSERT OR IGNORE INTO policy_groups (tenant_id, name, address) VALUES (?1, ?2, ?3)",
            [tenant, name, address],
        )
        .map_err(db)?;
    }
    Ok(())
}
