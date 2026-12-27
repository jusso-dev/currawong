//! Quarantine: a per-tenant index in SQLite, message bytes in a blob store,
//! release and delete behind role checks with an audit trail, retention
//! purge, and user digests with signed links.
//!
//! Index calls are synchronous and short; blob and spool calls are async.
mod audit;
pub mod brand;
pub mod digest;
pub mod http;
pub mod links;
pub mod store;

pub use audit::{AuditEvent, AuditSink, SqliteAudit};
pub use links::{Link, LinkAction, LinkError, LinkSigner};
pub use store::{open_blob_store, BlobStore, FsBlobStore, S3BlobStore};

use currawong_core::{
    config::{admin_release_queue, canonical_queue, QuarantineConfig},
    Direction, MessageId, TlsRequirement,
};
use currawong_integrations::export;
use currawong_spool::{Envelope, Spool, SpoolError, SpoolState};
pub use currawong_store::Scope;
use rusqlite::{params, types::Value, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::Cursor,
    path::Path,
    sync::{Arc, Mutex},
};
use time::OffsetDateTime;
use utoipa::ToSchema;

/// Applied in order, each in one transaction with its `PRAGMA user_version`,
/// which records how many have run. A crash part-way changes nothing.
const MIGRATIONS: &[&str] = &[
    include_str!("../migrations/0001_quarantine.sql"),
    include_str!("../migrations/0002_release_requirements.sql"),
];

/// Spool `pipeline` of a released message: the scheduler delivers it without
/// running policy again, so it cannot be quarantined a second time. It keeps
/// the TLS and encryption the held message's policy decision required.
pub const RELEASE_PIPELINE: &str = "release";

/// As [`RELEASE_PIPELINE`], for a release from the spam queue: the scheduler
/// also trains the Bayes classifier on it as ham. Releases from malware,
/// phishing, DLP or PSPF holds say nothing about whether the mail is spam.
pub const RELEASE_HAM_PIPELINE: &str = "release-ham";

/// Search and paging for [`QuarantineStore::list`]. `subject` matches a
/// substring; `since` and `until` are Unix seconds on `created_at`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ListQuery {
    pub queue: Option<String>,
    pub sender: Option<String>,
    pub recipient: Option<String>,
    pub subject: Option<String>,
    pub since: Option<i64>,
    pub until: Option<i64>,
    /// `next` from the previous page.
    pub cursor: Option<String>,
    /// Default 100, at most 500.
    pub limit: Option<usize>,
    /// Include released, deleted and expired items. Off by default: a list
    /// shows what can still be acted on.
    #[serde(default)]
    pub all: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, ToSchema)]
#[schema(as = HeldPage)]
pub struct Page {
    pub items: Vec<Item>,
    /// Pass back as `cursor` for the next page; `None` on the last one.
    pub next: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum QuarantineError {
    #[error("quarantine item not found")]
    NotFound,
    #[error("not allowed")]
    Forbidden,
    #[error("{0}")]
    BadRequest(String),
    #[error("item was already released or deleted")]
    Conflict,
    #[error(transparent)]
    Link(#[from] LinkError),
    #[error("link was already used")]
    LinkUsed,
    #[error("quarantine store: {0}")]
    Store(String),
}

fn db(err: impl std::fmt::Display) -> QuarantineError {
    QuarantineError::Store(err.to_string())
}

/// RBAC roles from docs/ARCHITECTURE.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    PlatformAdmin,
    MspAdmin,
    TenantAdmin,
    Auditor,
    EndUser,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PlatformAdmin => "platform_admin",
            Self::MspAdmin => "msp_admin",
            Self::TenantAdmin => "tenant_admin",
            Self::Auditor => "auditor",
            Self::EndUser => "end_user",
        }
    }
}

/// Who is acting. The admin API builds one from its session; a digest link
/// acts as the `EndUser` it was sent to. `actor` is the user's address for
/// end users.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub actor: String,
    pub role: Role,
    /// The tenant the person belongs to. End users are held to it.
    pub tenant_id: Option<String>,
    /// The tenants administrators and auditors act for: an MSP's customers,
    /// for example, or one of them when the caller narrowed a list.
    pub scope: Scope,
}

impl Principal {
    /// The gateway's operator, who sees every tenant.
    pub fn platform(actor: &str) -> Self {
        Self {
            actor: actor.into(),
            role: Role::PlatformAdmin,
            tenant_id: None,
            scope: Scope::All,
        }
    }

    /// Somebody bound to one tenant, or to none.
    pub fn in_tenant(actor: &str, role: Role, tenant: Option<&str>) -> Self {
        Self {
            actor: actor.into(),
            role,
            tenant_id: tenant.map(str::to_string),
            scope: Scope::Tenants(tenant.map(str::to_string).into_iter().collect()),
        }
    }
}

/// A message to hold, with one index row per recipient.
#[derive(Debug, Clone)]
pub struct Hold {
    pub message_id: MessageId,
    pub tenant_id: Option<String>,
    pub queue: String,
    pub reason: String,
    /// Policy explanation.
    pub reasons: Vec<String>,
    /// Envelope sender, used again on release.
    pub sender: String,
    pub recipients: Vec<String>,
    pub score: Option<f64>,
    pub direction: Direction,
    /// Our headers (Authentication-Results), prepended again on release.
    pub headers: Vec<String>,
    /// Transport security the policy decision required, kept on release.
    pub tls: TlsRequirement,
    /// Encryption the policy decision required, applied on release.
    pub encrypt: Option<EncryptMode>,
}

/// The `encrypt`, `encrypt_smime` and `encrypt_portal` policy actions, as
/// the daemon's encrypt step applies them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptMode {
    /// S/MIME when every recipient has a certificate, else the portal.
    Auto,
    Smime,
    Portal,
}

impl EncryptMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Smime => "smime",
            Self::Portal => "portal",
        }
    }

    /// An unknown stored value still means encrypt: it is read as `auto`.
    fn parse(text: &str) -> Self {
        match text {
            "smime" => Self::Smime,
            "portal" => Self::Portal,
            _ => Self::Auto,
        }
    }
}

fn tls_str(tls: TlsRequirement) -> &'static str {
    match tls {
        TlsRequirement::None => "none",
        TlsRequirement::Opportunistic => "opportunistic",
        TlsRequirement::Required => "required",
        TlsRequirement::Dane => "dane",
    }
}

/// An unknown stored value is read as the strictest requirement.
fn parse_tls(text: &str) -> TlsRequirement {
    match text {
        "none" => TlsRequirement::None,
        "opportunistic" => TlsRequirement::Opportunistic,
        "required" => TlsRequirement::Required,
        _ => TlsRequirement::Dane,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
#[schema(as = HeldMessage)]
pub struct Item {
    pub id: String,
    pub tenant_id: Option<String>,
    pub message_id: String,
    pub queue: String,
    pub recipient: String,
    pub sender: String,
    pub subject: String,
    pub score: Option<f64>,
    pub reason: String,
    pub reasons: Vec<String>,
    /// `Inbound` or `Outbound`.
    #[schema(value_type = String)]
    pub direction: Direction,
    #[serde(skip)]
    pub headers: Vec<String>,
    /// Transport security kept when it is released.
    #[schema(value_type = String)]
    pub tls: TlsRequirement,
    /// Encryption applied when it is released.
    #[schema(value_type = Option<String>)]
    pub encrypt: Option<EncryptMode>,
    pub created_at: i64,
    pub expires_at: i64,
    pub released_at: Option<i64>,
    pub released_by: Option<String>,
    pub deleted_at: Option<i64>,
    pub deleted_by: Option<String>,
}

impl Item {
    /// Neither released nor deleted.
    pub fn held(&self) -> bool {
        self.released_at.is_none() && self.deleted_at.is_none()
    }
}

const ITEM_COLUMNS: &str = "id, tenant_id, message_id, queue, recipient, sender, subject, score, \
     reason, reasons_json, direction, headers_json, created_at, expires_at, released_at, \
     released_by, deleted_at, deleted_by, tls, encrypt";

fn item_from_row(row: &rusqlite::Row) -> rusqlite::Result<Item> {
    let json = |index: usize| -> rusqlite::Result<Vec<String>> {
        let text: String = row.get(index)?;
        serde_json::from_str(&text).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(
                index,
                rusqlite::types::Type::Text,
                err.into(),
            )
        })
    };
    let direction: String = row.get(10)?;
    Ok(Item {
        id: row.get(0)?,
        tenant_id: row.get(1)?,
        message_id: row.get(2)?,
        queue: row.get(3)?,
        recipient: row.get(4)?,
        sender: row.get(5)?,
        subject: row.get(6)?,
        score: row.get(7)?,
        reason: row.get(8)?,
        reasons: json(9)?,
        // Anything but "inbound" is treated as outbound, which end users
        // can never act on.
        direction: if direction == "inbound" {
            Direction::Inbound
        } else {
            Direction::Outbound
        },
        headers: json(11)?,
        created_at: row.get(12)?,
        expires_at: row.get(13)?,
        released_at: row.get(14)?,
        released_by: row.get(15)?,
        deleted_at: row.get(16)?,
        deleted_by: row.get(17)?,
        tls: parse_tls(&row.get::<_, String>(18)?),
        encrypt: row
            .get::<_, Option<String>>(19)?
            .map(|mode| EncryptMode::parse(&mode)),
    })
}

#[derive(Clone)]
pub struct QuarantineStore {
    conn: Arc<Mutex<Connection>>,
    blobs: Arc<dyn BlobStore>,
    audit: Arc<dyn AuditSink>,
    cfg: Arc<QuarantineConfig>,
    /// One release or delete at a time, so a double click cannot inject twice.
    actions: Arc<tokio::sync::Mutex<()>>,
    brands: brand::Brands,
}

impl std::fmt::Debug for QuarantineStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuarantineStore").finish_non_exhaustive()
    }
}

impl QuarantineStore {
    /// `dir/quarantine.sqlite` and file blobs under `dir/blobs`, with the
    /// default retention and queues.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, QuarantineError> {
        let dir = dir.as_ref();
        std::fs::create_dir_all(dir).map_err(db)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(db)?;
        }
        warn_old_layout(dir);
        let mut conn = Connection::open(dir.join("quarantine.sqlite")).map_err(db)?;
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
        let conn = Arc::new(Mutex::new(conn));
        Ok(Self {
            audit: Arc::new(SqliteAudit::new(Arc::clone(&conn))),
            conn,
            blobs: Arc::new(FsBlobStore::open(dir.join("blobs")).map_err(db)?),
            cfg: Arc::new(QuarantineConfig::default()),
            actions: Arc::new(tokio::sync::Mutex::new(())),
            brands: brand::Brands::default(),
        })
    }

    pub fn with_config(mut self, cfg: &QuarantineConfig) -> Self {
        self.cfg = Arc::new(cfg.clone());
        self
    }

    pub fn with_blobs(mut self, blobs: Arc<dyn BlobStore>) -> Self {
        self.blobs = blobs;
        self
    }

    /// How each tenant's digests and link pages look.
    pub fn with_brands(mut self, brands: brand::Brands) -> Self {
        self.brands = brands;
        self
    }

    /// Replace the built-in audit table, for the admin crate's audit log.
    pub fn with_audit(mut self, audit: Arc<dyn AuditSink>) -> Self {
        self.audit = audit;
        self
    }

    /// The built-in append-only audit table.
    pub fn audit_table(&self) -> SqliteAudit {
        SqliteAudit::new(Arc::clone(&self.conn))
    }

    pub fn config(&self) -> &QuarantineConfig {
        &self.cfg
    }

    fn conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, QuarantineError> {
        self.conn.lock().map_err(db)
    }

    fn retention_days(&self, queue: &str) -> u64 {
        self.cfg
            .queue_retention_days
            .iter()
            .find(|(name, _)| canonical_queue(name) == queue)
            .map(|(_, days)| *days)
            .unwrap_or(self.cfg.retention_days)
    }

    /// The id of the item that holds `message` for `recipient`, if one does.
    pub fn item_id(message: &str, recipient: &str) -> String {
        derived_id(message, recipient)
    }

    /// Queues an end user may act on, by canonical name.
    fn user_queues(&self) -> Vec<String> {
        self.cfg
            .user_release_queues
            .iter()
            .map(|q| canonical_queue(q))
            .filter(|q| !admin_release_queue(q))
            .collect()
    }

    pub fn user_queue(&self, queue: &str) -> bool {
        self.user_queues().contains(&canonical_queue(queue))
    }

    /// Store the bytes, then one row per recipient. Row ids derive from the
    /// message and recipient, so holding again after a crash adds nothing.
    pub async fn hold(
        &self,
        hold: &Hold,
        raw: &[u8],
        now: OffsetDateTime,
    ) -> Result<Vec<String>, QuarantineError> {
        let message_id = hold.message_id.as_str();
        self.blobs.put(message_id, raw).await.map_err(db)?;
        let now = now.unix_timestamp();
        let queue = canonical_queue(&hold.queue);
        let days = i64::try_from(self.retention_days(&queue)).unwrap_or(i64::MAX / 86_400);
        let expires = now.saturating_add(days.saturating_mul(86_400));
        let subject = subject(raw);
        let reasons = serde_json::to_string(&hold.reasons).map_err(db)?;
        let headers = serde_json::to_string(&hold.headers).map_err(db)?;
        let direction = match hold.direction {
            Direction::Inbound => "inbound",
            Direction::Outbound => "outbound",
        };
        let mut conn = self.conn()?;
        let tx = conn.transaction().map_err(db)?;
        let mut ids = Vec::new();
        for recipient in &hold.recipients {
            let id = derived_id(message_id, recipient);
            tx.execute(
                "INSERT OR IGNORE INTO quarantine (id, tenant_id, message_id, queue, recipient,
                 sender, subject, score, reason, reasons_json, direction, headers_json,
                 created_at, expires_at, tls, encrypt)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                params![
                    id,
                    hold.tenant_id,
                    message_id,
                    queue,
                    recipient,
                    hold.sender,
                    subject,
                    hold.score,
                    hold.reason,
                    reasons,
                    direction,
                    headers,
                    now,
                    expires,
                    tls_str(hold.tls),
                    hold.encrypt.map(EncryptMode::as_str)
                ],
            )
            .map_err(db)?;
            ids.push(id);
        }
        tx.commit().map_err(db)?;
        Ok(ids)
    }

    /// The hold reason of a message.
    pub fn reason(&self, message_id: &str) -> Result<String, QuarantineError> {
        self.conn()?
            .query_row(
                "SELECT reason FROM quarantine WHERE message_id = ?1 LIMIT 1",
                [message_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(db)?
            .ok_or(QuarantineError::NotFound)
    }

    /// The item a released spool message came from, whatever its state now.
    /// Release ids derive from the item id, and the release envelope keeps
    /// the item's tenant and its one recipient.
    pub fn released_item(&self, env: &Envelope) -> Result<Option<Item>, QuarantineError> {
        let [recipient] = env.rcpt_to.as_slice() else {
            return Ok(None);
        };
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {ITEM_COLUMNS} FROM quarantine WHERE tenant_id IS ?1 AND recipient = ?2"
            ))
            .map_err(db)?;
        let mut rows = stmt
            .query_map(params![env.tenant_id, recipient], item_from_row)
            .map_err(db)?;
        // A row that cannot be read stops the search with its error.
        rows.find(|row| match row {
            Ok(item) => derived_id(&item.id, "release") == env.id.as_str(),
            Err(_) => true,
        })
        .transpose()
        .map_err(db)
    }

    /// A released message that could not be encrypted was held again as
    /// `held` rather than sent: recorded on the item it was released from.
    pub fn release_failed(
        &self,
        item: &Item,
        reason: &str,
        held: &MessageId,
        now: OffsetDateTime,
    ) -> Result<(), QuarantineError> {
        let system = Principal::platform("system");
        let now = now.unix_timestamp();
        self.audit(
            &system,
            item,
            "release_failed",
            Some(reason),
            Some(held.to_string()),
            now,
        )
    }

    /// BIMI logo and VMC status for the quarantine UI, as JSON.
    pub fn set_bimi(&self, message_id: &str, json: &str) -> Result<(), QuarantineError> {
        store::check_key(message_id).map_err(|err| QuarantineError::BadRequest(err.to_string()))?;
        let changed = self
            .conn()?
            .execute(
                "UPDATE quarantine SET bimi_json = ?2 WHERE message_id = ?1",
                params![message_id, json],
            )
            .map_err(db)?;
        if changed == 0 {
            return Err(QuarantineError::NotFound);
        }
        Ok(())
    }

    pub fn bimi(&self, message_id: &str) -> Result<Option<String>, QuarantineError> {
        store::check_key(message_id).map_err(|err| QuarantineError::BadRequest(err.to_string()))?;
        Ok(self
            .conn()?
            .query_row(
                "SELECT bimi_json FROM quarantine WHERE message_id = ?1 LIMIT 1",
                [message_id],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()
            .map_err(db)?
            .flatten())
    }

    pub fn get(&self, id: &str) -> Result<Option<Item>, QuarantineError> {
        self.conn()?
            .query_row(
                &format!("SELECT {ITEM_COLUMNS} FROM quarantine WHERE id = ?1"),
                [id],
                item_from_row,
            )
            .optional()
            .map_err(db)
    }

    /// Items the principal may see, newest first. Role and tenant scoping
    /// are part of the query, so other tenants' mail never fills a page.
    pub fn list(&self, principal: &Principal, query: &ListQuery) -> Result<Page, QuarantineError> {
        let mut args: Vec<Value> = Vec::new();
        let mut clauses: Vec<String> = Vec::new();
        match principal.role {
            Role::PlatformAdmin | Role::MspAdmin | Role::TenantAdmin | Role::Auditor => {
                clauses.push(principal.scope.sql("tenant_id", &mut args));
            }
            Role::EndUser => {
                let tenant = principal.tenant_id.clone().map_or(Value::Null, Value::Text);
                let mark = bind(&mut args, tenant);
                clauses.push(format!("tenant_id IS {mark}"));
                let mark = bind(&mut args, Value::Text(principal.actor.clone()));
                clauses.push(format!("recipient = {mark} COLLATE NOCASE"));
                clauses.push("direction = 'inbound'".into());
                let queues = self.user_queues();
                if queues.is_empty() {
                    return Ok(Page::default());
                }
                let marks: Vec<String> = queues
                    .into_iter()
                    .map(|queue| bind(&mut args, Value::Text(queue)))
                    .collect();
                clauses.push(format!("queue IN ({})", marks.join(", ")));
            }
        }
        if let Some(queue) = &query.queue {
            let mark = bind(&mut args, Value::Text(canonical_queue(queue)));
            clauses.push(format!("queue = {mark}"));
        }
        if let Some(sender) = &query.sender {
            let mark = bind(&mut args, Value::Text(sender.clone()));
            clauses.push(format!("sender = {mark} COLLATE NOCASE"));
        }
        if let Some(recipient) = &query.recipient {
            let mark = bind(&mut args, Value::Text(recipient.clone()));
            clauses.push(format!("recipient = {mark} COLLATE NOCASE"));
        }
        if let Some(subject) = &query.subject {
            let escaped = subject
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            let mark = bind(&mut args, Value::Text(format!("%{escaped}%")));
            clauses.push(format!("subject LIKE {mark} ESCAPE '\\'"));
        }
        if let Some(since) = query.since {
            let mark = bind(&mut args, Value::Integer(since));
            clauses.push(format!("created_at >= {mark}"));
        }
        if let Some(until) = query.until {
            let mark = bind(&mut args, Value::Integer(until));
            clauses.push(format!("created_at < {mark}"));
        }
        if let Some(cursor) = &query.cursor {
            let (at, id) = cursor
                .split_once(':')
                .and_then(|(at, id)| Some((at.parse::<i64>().ok()?, id.to_string())))
                .ok_or_else(|| QuarantineError::BadRequest("cursor is not valid".into()))?;
            let at = bind(&mut args, Value::Integer(at));
            let id = bind(&mut args, Value::Text(id));
            clauses.push(format!(
                "(created_at < {at} OR (created_at = {at} AND id < {id}))"
            ));
        }
        if !query.all {
            let mark = bind(
                &mut args,
                Value::Integer(OffsetDateTime::now_utc().unix_timestamp()),
            );
            clauses.push(format!(
                "released_at IS NULL AND deleted_at IS NULL AND expires_at > {mark}"
            ));
        }
        let limit = query.limit.unwrap_or(100).clamp(1, 500);
        let filter = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {ITEM_COLUMNS} FROM quarantine {filter}
                 ORDER BY created_at DESC, id DESC LIMIT {}",
                limit + 1
            ))
            .map_err(db)?;
        let mut items = stmt
            .query_map(rusqlite::params_from_iter(args), item_from_row)
            .map_err(db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db)?;
        let next = (items.len() > limit).then(|| {
            items.truncate(limit);
            let last = &items[limit - 1];
            format!("{}:{}", last.created_at, last.id)
        });
        // The query already scoped the rows; this is a second check.
        items.retain(|item| self.can_see(principal, item));
        Ok(Page { items, next })
    }

    pub fn can_see(&self, principal: &Principal, item: &Item) -> bool {
        match principal.role {
            Role::PlatformAdmin | Role::MspAdmin | Role::TenantAdmin | Role::Auditor => {
                principal.scope.allows(item.tenant_id.as_deref())
            }
            // Outbound holds stay with administrators: the recipient is the
            // outside party the mail was held from.
            Role::EndUser => {
                principal.tenant_id == item.tenant_id
                    && item.direction == Direction::Inbound
                    && principal.actor.eq_ignore_ascii_case(&item.recipient)
                    && self.user_queue(&item.queue)
            }
        }
    }

    /// Role checks for release and delete. Auditors only read. End users act
    /// only on their own items in user queues. Malware, virus and PSPF
    /// releases need an administrator and a reason.
    fn authorise(
        &self,
        principal: &Principal,
        item: &Item,
        action: LinkAction,
        reason: Option<&str>,
    ) -> Result<(), QuarantineError> {
        if principal.role == Role::Auditor || !self.can_see(principal, item) {
            return Err(QuarantineError::Forbidden);
        }
        let restricted = admin_release_queue(&item.queue);
        if action == LinkAction::Release && restricted && reason.is_none_or(|r| r.trim().is_empty())
        {
            return Err(QuarantineError::BadRequest(format!(
                "releasing a {} item needs a reason",
                item.queue
            )));
        }
        Ok(())
    }

    fn audit(
        &self,
        principal: &Principal,
        item: &Item,
        action: &str,
        reason: Option<&str>,
        detail: Option<String>,
        now: i64,
    ) -> Result<(), QuarantineError> {
        self.audit
            .record(&AuditEvent {
                at: now,
                actor: principal.actor.clone(),
                role: principal.role.as_str().into(),
                tenant_id: item.tenant_id.clone(),
                item_id: item.id.clone(),
                action: action.into(),
                reason: reason.map(str::to_string),
                detail,
            })
            .map_err(QuarantineError::Store)
    }

    /// The action has happened, so a failure here is logged, not returned:
    /// the `_started` row already names it.
    fn audit_done(
        &self,
        principal: &Principal,
        item: &Item,
        action: &str,
        reason: Option<&str>,
        detail: Option<String>,
        now: i64,
    ) {
        if let Err(err) = self.audit(principal, item, action, reason, detail, now) {
            tracing::error!(item = %item.id, %action, %err, "quarantine audit row not written");
        }
    }

    /// Release or delete as `principal`. A release returns the spool id of
    /// the re-injected message.
    pub async fn act(
        &self,
        spool: &Spool,
        principal: &Principal,
        item_id: &str,
        action: LinkAction,
        reason: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<Option<MessageId>, QuarantineError> {
        self.perform(spool, principal, item_id, action, reason, None, now)
            .await
    }

    /// `link` is a verified digest link, spent once the action succeeds.
    #[allow(clippy::too_many_arguments)]
    async fn perform(
        &self,
        spool: &Spool,
        principal: &Principal,
        item_id: &str,
        action: LinkAction,
        reason: Option<&str>,
        link: Option<&links::Verified>,
        now: OffsetDateTime,
    ) -> Result<Option<MessageId>, QuarantineError> {
        let _one = self.actions.lock().await;
        let now = now.unix_timestamp();
        let item = self
            .get(item_id)?
            // Expired items are as good as purged.
            .filter(|item| item.expires_at > now)
            .ok_or(QuarantineError::NotFound)?;
        if let Err(err) = self.authorise(principal, &item, action, reason) {
            if matches!(err, QuarantineError::Forbidden) {
                let denied = format!("denied:{}", action.as_str());
                self.audit(principal, &item, &denied, reason, None, now)?;
            }
            return Err(err);
        }
        if let Some(link) = link {
            if self.spent(link)? {
                return Err(QuarantineError::LinkUsed);
            }
        }
        if !item.held() {
            return Err(QuarantineError::Conflict);
        }
        let done = match action {
            LinkAction::Release => self.release(spool, principal, &item, reason, now).await?,
            LinkAction::Delete => self.delete(principal, &item, reason, now).await?,
        };
        if let Some(link) = link {
            self.spend(link, now)?;
        }
        Ok(done)
    }

    /// A digest link acts as the end user it was addressed to, on the action
    /// it names.
    pub async fn act_on_link(
        &self,
        spool: &Spool,
        signer: &LinkSigner,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<(Item, LinkAction), QuarantineError> {
        let verified = signer.verify(token, now.unix_timestamp())?;
        let link = &verified.link;
        let item = self.get(&link.item_id)?.ok_or(QuarantineError::NotFound)?;
        let principal =
            Principal::in_tenant(&link.recipient, Role::EndUser, item.tenant_id.as_deref());
        self.perform(
            spool,
            &principal,
            &item.id,
            link.action,
            None,
            Some(&verified),
            now,
        )
        .await?;
        Ok((item, link.action))
    }

    fn spent(&self, link: &links::Verified) -> Result<bool, QuarantineError> {
        self.conn()?
            .query_row(
                "SELECT COUNT(*) > 0 FROM quarantine_links WHERE mac = ?1",
                [&link.mac],
                |row| row.get(0),
            )
            .map_err(db)
    }

    /// Spent after the action succeeds; the action lock makes check and
    /// spend one step.
    fn spend(&self, link: &links::Verified, now: i64) -> Result<(), QuarantineError> {
        self.conn()?
            .execute(
                "INSERT OR IGNORE INTO quarantine_links (mac, expires_at, used_at) VALUES (?1, ?2, ?3)",
                params![link.mac, link.link.expires_at, now],
            )
            .map(|_| ())
            .map_err(db)
    }

    /// Re-inject the original bytes for this one recipient, marked so the
    /// scheduler delivers without policy. `release_started` is audited
    /// before anything changes and `release` once it is done. The spool id
    /// derives from the item, so if a step fails the item stays held, the
    /// trail shows a start without a finish, and a retry finishes the same
    /// release.
    async fn release(
        &self,
        spool: &Spool,
        principal: &Principal,
        item: &Item,
        reason: Option<&str>,
        now: i64,
    ) -> Result<Option<MessageId>, QuarantineError> {
        let raw = self.blobs.get(&item.message_id).await.map_err(db)?;
        let env = release_envelope(item, now);
        let detail = Some(env.id.to_string());
        self.audit(
            principal,
            item,
            "release_started",
            reason,
            detail.clone(),
            now,
        )?;
        match spool.load(&env.id).await {
            Ok(_) => {}
            Err(SpoolError::NotFound(_)) => {
                spool
                    .accept(env.clone(), Cursor::new(raw))
                    .await
                    .map_err(db)?;
            }
            Err(err) => return Err(db(err)),
        }
        self.conn()?
            .execute(
                "UPDATE quarantine SET released_at = ?2, released_by = ?3 WHERE id = ?1",
                params![item.id, now, principal.actor],
            )
            .map_err(db)?;
        self.audit_done(principal, item, "release", reason, detail, now);
        tracing::info!(item = %item.id, released = %env.id, actor = %principal.actor, "quarantine item released");
        export::emit(export::Event::new(
            item.tenant_id.as_deref(),
            export::EventKind::QuarantineRelease {
                message_id: item.message_id.clone(),
                released_by: principal.actor.clone(),
                rcpt_to: vec![item.recipient.clone()],
            },
        ));
        self.drop_blob_if_done(&item.message_id).await;
        Ok(Some(env.id))
    }

    /// `delete_started`, mark deleted, `delete`. The bytes go once no
    /// recipient still has the message held; a failed blob delete is left to
    /// the purge.
    async fn delete(
        &self,
        principal: &Principal,
        item: &Item,
        reason: Option<&str>,
        now: i64,
    ) -> Result<Option<MessageId>, QuarantineError> {
        self.audit(principal, item, "delete_started", reason, None, now)?;
        self.conn()?
            .execute(
                "UPDATE quarantine SET deleted_at = ?2, deleted_by = ?3 WHERE id = ?1",
                params![item.id, now, principal.actor],
            )
            .map_err(db)?;
        self.audit_done(principal, item, "delete", reason, None, now);
        self.drop_blob_if_done(&item.message_id).await;
        Ok(None)
    }

    /// Delete a message's bytes once none of its rows is still held. Best
    /// effort: otherwise the purge removes them with the last row.
    async fn drop_blob_if_done(&self, message_id: &str) {
        let still_held = self.conn().and_then(|conn| {
            conn.query_row(
                "SELECT COUNT(*) > 0 FROM quarantine WHERE message_id = ?1
                 AND released_at IS NULL AND deleted_at IS NULL",
                [message_id],
                |row| row.get::<_, bool>(0),
            )
            .map_err(db)
        });
        let result = match still_held {
            Ok(true) => return,
            Ok(false) => self.blobs.delete(message_id).await.map_err(db),
            Err(err) => Err(err),
        };
        if let Err(err) = result {
            tracing::warn!(%message_id, %err, "quarantine blob not deleted, the purge will retry");
        }
    }

    /// Remove expired items from the index and their bytes from the blob
    /// store, and spent links that have expired. Per item: audit, then the
    /// blob (unless an unexpired row still holds it), then the row. A failing
    /// item is logged and retried next pass; the rest still go. Each item
    /// takes the action lock, so a release never loses its bytes mid-way.
    pub async fn purge(&self, now: OffsetDateTime) -> Result<usize, QuarantineError> {
        let now = now.unix_timestamp();
        let expired: Vec<Item> = {
            let conn = self.conn()?;
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT {ITEM_COLUMNS} FROM quarantine WHERE expires_at <= ?1"
                ))
                .map_err(db)?;
            let rows = stmt
                .query_map([now], item_from_row)
                .map_err(db)?
                .collect::<Result<_, _>>()
                .map_err(db)?;
            rows
        };
        let mut purged = 0;
        for item in &expired {
            let _one = self.actions.lock().await;
            match self.purge_one(item, now).await {
                Ok(()) => purged += 1,
                Err(err) => tracing::error!(item = %item.id, %err, "quarantine item not purged"),
            }
        }
        self.conn()?
            .execute("DELETE FROM quarantine_links WHERE expires_at <= ?1", [now])
            .map_err(db)?;
        Ok(purged)
    }

    async fn purge_one(&self, item: &Item, now: i64) -> Result<(), QuarantineError> {
        let system = Principal::platform("system");
        self.audit(&system, item, "purge", None, None, now)?;
        let others: bool = self
            .conn()?
            .query_row(
                "SELECT COUNT(*) > 0 FROM quarantine WHERE message_id = ?1 AND expires_at > ?2
                 AND released_at IS NULL AND deleted_at IS NULL",
                params![item.message_id, now],
                |row| row.get(0),
            )
            .map_err(db)?;
        if !others {
            self.blobs.delete(&item.message_id).await.map_err(db)?;
        }
        self.conn()?
            .execute("DELETE FROM quarantine WHERE id = ?1", [&item.id])
            .map_err(db)?;
        Ok(())
    }

    /// Held items not yet in a digest or a sender notice.
    pub(crate) fn undigested(&self, now: i64) -> Result<Vec<Item>, QuarantineError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {ITEM_COLUMNS} FROM quarantine WHERE digested_at IS NULL
                 AND released_at IS NULL AND deleted_at IS NULL AND expires_at > ?1
                 ORDER BY tenant_id, recipient, created_at, id"
            ))
            .map_err(db)?;
        let items: Vec<Item> = stmt
            .query_map([now], item_from_row)
            .map_err(db)?
            .collect::<Result<_, _>>()
            .map_err(db)?;
        Ok(items)
    }

    /// When this internal sender was last told of held mail, in Unix seconds.
    pub(crate) fn last_notice(&self, sender: &str) -> Result<Option<i64>, QuarantineError> {
        self.conn()?
            .query_row(
                "SELECT MAX(digested_at) FROM quarantine
                 WHERE sender = ?1 AND direction <> 'inbound'",
                [sender],
                |row| row.get(0),
            )
            .map_err(db)
    }

    pub(crate) fn mark_digested(&self, ids: &[String], now: i64) -> Result<(), QuarantineError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction().map_err(db)?;
        for id in ids {
            tx.execute(
                "UPDATE quarantine SET digested_at = ?2 WHERE id = ?1",
                params![id, now],
            )
            .map_err(db)?;
        }
        tx.commit().map_err(db)
    }

    pub(crate) fn meta(&self, key: &str) -> Result<Option<String>, QuarantineError> {
        self.conn()?
            .query_row(
                "SELECT value FROM quarantine_meta WHERE key = ?1",
                [key],
                |row| row.get(0),
            )
            .optional()
            .map_err(db)
    }

    pub(crate) fn set_meta(&self, key: &str, value: &str) -> Result<(), QuarantineError> {
        self.conn()?
            .execute(
                "INSERT INTO quarantine_meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map(|_| ())
            .map_err(db)
    }
}

/// Earlier builds kept `<id>/message.eml` and `reason.txt` here. They are
/// not imported into the index, so say so rather than leave them silently.
fn warn_old_layout(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let old = entries
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(currawong_spool::is_safe_id)
                && entry.path().join("message.eml").exists()
        })
        .count();
    if old > 0 {
        tracing::warn!(
            count = old,
            dir = %dir.display(),
            "messages quarantined by an earlier build are not in the quarantine index; review and remove them by hand"
        );
    }
}

/// Add a bound value; returns its `?N` placeholder.
fn bind(args: &mut Vec<Value>, value: Value) -> String {
    args.push(value);
    format!("?{}", args.len())
}

fn release_envelope(item: &Item, now: i64) -> Envelope {
    Envelope {
        id: MessageId(derived_id(&item.id, "release")),
        tenant_id: item.tenant_id.clone(),
        authenticated_as: None,
        mail_from: item.sender.clone(),
        rcpt_to: vec![item.recipient.clone()],
        received_at: OffsetDateTime::from_unix_timestamp(now)
            .unwrap_or_else(|_| OffsetDateTime::now_utc()),
        remote_ip: std::net::Ipv4Addr::LOCALHOST.into(),
        helo: "localhost".into(),
        attempts: 0,
        next_attempt_at: None,
        state: SpoolState::Incoming,
        direction: item.direction,
        tls_version: None,
        tls_cipher: None,
        rcpt_status: Vec::new(),
        prepend_headers: item.headers.clone(),
        dsn_sent: false,
        // Delivery defers rather than send without it.
        tls: item.tls,
        pipeline: if item.queue == "spam" {
            RELEASE_HAM_PIPELINE
        } else {
            RELEASE_PIPELINE
        }
        .into(),
    }
}

/// A spool-safe id (26 upper-case hex characters) derived from another id.
pub(crate) fn derived_id(id: &str, salt: &str) -> String {
    let digest = Sha256::digest(format!("{id}\n{salt}"));
    hex::encode_upper(digest)[..26].to_string()
}

fn subject(raw: &[u8]) -> String {
    let subject = mail_parser::MessageParser::default()
        .parse_headers(raw)
        .and_then(|message| message.subject().map(str::to_string))
        .unwrap_or_default();
    subject
        .chars()
        .filter(|c| !c.is_control())
        .take(500)
        .collect()
}
