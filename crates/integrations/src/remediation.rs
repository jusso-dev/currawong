//! Removing mail that was already delivered.
//!
//! A verdict that changes after delivery ([`VerdictSink`]), or an
//! administrator's search, queues one job per delivered recipient in the
//! state database. Jobs survive a restart and a platform outage: they are
//! retried with growing waits until `mailboxes.give_up_hours` has passed.
//! Every outcome is an audit row and a `message_remediated` event.
//!
//! Only delivered copies are touched. Mail still in the spool or in
//! quarantine has not reached a mailbox.
use crate::{
    export::{emit, Event, EventKind},
    mailbox::{Found, MailboxProvider, ProviderError, Router},
};
use async_trait::async_trait;
use currawong_core::{
    config::{MailboxesConfig, RemovalMode},
    VerdictChange, VerdictSink,
};
use currawong_store::{
    messages::cursor, recipients::normalise, AuditEntry, MessageQuery, MessageRow, Scope, State,
    StoreError,
};
use rusqlite::{params, types::Value as Sql, OptionalExtension};
use serde::Serialize;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::Notify, task::JoinSet};
use tokio_util::sync::CancellationToken;

const MIGRATIONS: currawong_store::Migrations = &[(
    "remediation/1",
    "CREATE TABLE remediation_jobs (
        id INTEGER PRIMARY KEY,
        request TEXT NOT NULL,
        message_id TEXT NOT NULL,
        recipient TEXT NOT NULL,
        tenant_id TEXT,
        mail_from TEXT NOT NULL,
        internet_message_id TEXT NOT NULL,
        received_at INTEGER NOT NULL,
        delivered_at INTEGER NOT NULL,
        requested_by TEXT NOT NULL,
        reason TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        deadline INTEGER NOT NULL,
        next_at INTEGER NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        state TEXT NOT NULL DEFAULT 'pending',
        provider TEXT NOT NULL DEFAULT '',
        detail TEXT NOT NULL DEFAULT '',
        finished_at INTEGER
    );
    CREATE UNIQUE INDEX remediation_jobs_pending
        ON remediation_jobs (message_id, recipient) WHERE state = 'pending';
    CREATE INDEX remediation_jobs_due ON remediation_jobs (next_at) WHERE state = 'pending';
    CREATE INDEX remediation_jobs_message ON remediation_jobs (message_id, recipient);
    CREATE INDEX remediation_jobs_tenant ON remediation_jobs (tenant_id, id);",
)];

/// Jobs taken per tenant in one pass, and how many of them run at once.
/// Graph allows four requests at a time per mailbox.
const TENANT_BATCH: usize = 50;
const TENANT_CONCURRENCY: usize = 4;
/// Another message can carry the same Message-ID, by accident or to have us
/// remove real mail. A copy that reached the mailbox this long before the
/// gateway took the message in is not ours.
const CLOCK_SLACK: i64 = 3600;
/// The most recipients one search may remove from.
const MAX_SEARCH: usize = 10_000;

#[derive(Debug, Clone)]
pub struct Options {
    pub removal: RemovalMode,
    pub give_up: Duration,
    /// Wait before the second attempt. Doubles up to `retry_max`.
    pub retry_initial: Duration,
    pub retry_max: Duration,
    /// How long after delivery a platform may still be filing the message:
    /// until then, a copy that is not there yet is looked for again.
    pub settle: Duration,
    /// Finished jobs are kept this long.
    pub history: Duration,
}

impl Options {
    pub fn from_config(cfg: &MailboxesConfig, history_days: u64) -> Self {
        Self {
            removal: cfg.removal,
            give_up: Duration::from_secs(cfg.give_up_hours.saturating_mul(3600)),
            retry_initial: Duration::from_secs(60),
            retry_max: Duration::from_secs(3600),
            settle: Duration::from_secs(900),
            history: Duration::from_secs(history_days.saturating_mul(86_400)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Job {
    pub id: i64,
    #[serde(skip)]
    request: String,
    pub message_id: String,
    pub recipient: String,
    pub tenant_id: Option<String>,
    pub mail_from: String,
    #[serde(skip)]
    internet_message_id: String,
    #[serde(skip)]
    received_at: i64,
    #[serde(skip)]
    delivered_at: i64,
    pub requested_by: String,
    pub reason: String,
    pub created_at: i64,
    /// When a job that has not worked is given up.
    pub deadline: i64,
    pub next_at: i64,
    pub attempts: u32,
    /// `pending`, `removed`, `not_found`, `failed`, or `expanded` for a group
    /// whose members have jobs of their own.
    pub state: String,
    pub provider: String,
    /// The last error, or what was done.
    pub detail: String,
    pub finished_at: Option<i64>,
}

/// What a request did with each matching recipient.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Queued {
    pub queued: usize,
    /// Still waiting for delivery: held in quarantine at the next attempt.
    pub held_back: usize,
    /// Removed earlier.
    pub already_removed: usize,
    /// In quarantine, or never delivered.
    pub not_delivered: usize,
    /// Mail to an outside address, which no tenant's platform holds.
    pub outside: usize,
    /// The tenant is in monitor mode, so an automatic change removes nothing.
    pub monitored: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum SearchError {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("the search matches more than {MAX_SEARCH} recipients; narrow it")]
    TooMany,
    #[error(transparent)]
    Store(#[from] StoreError),
}

pub struct Remediator {
    state: State,
    router: Arc<Router>,
    options: Options,
    wake: Notify,
    /// One pass at a time, so no job runs twice.
    pass: tokio::sync::Mutex<()>,
    /// Platforms that are down, by tenant, and when to try them again. Saves
    /// a timeout per mailbox; the jobs themselves are what is durable.
    down: Mutex<HashMap<(String, &'static str), i64>>,
}

/// By message and the verdict its rows had: every copy whose verdict changes,
/// and the ones to take out of a mailbox.
type Matches = BTreeMap<(String, String), (Vec<MessageRow>, Vec<MessageRow>)>;

/// How one attempt ended.
enum Outcome {
    Finished {
        state: &'static str,
        provider: &'static str,
        detail: String,
    },
    /// Try again at this time. `counted` is false when nothing was attempted.
    Later {
        at: i64,
        provider: &'static str,
        detail: String,
        counted: bool,
    },
}

impl Remediator {
    pub fn new(
        state: State,
        router: Arc<Router>,
        options: Options,
    ) -> Result<Arc<Self>, StoreError> {
        state.db.migrate(MIGRATIONS)?;
        Ok(Arc::new(Self {
            state,
            router,
            options,
            wake: Notify::new(),
            pass: tokio::sync::Mutex::new(()),
            down: Mutex::default(),
        }))
    }

    /// Remove every delivered copy that `query` matches in the tenants of
    /// `scope`, whatever mode the tenant is in, and stop the ones that still
    /// wait for delivery. `actor` is the administrator's address and
    /// `reason` is theirs; both are audited.
    pub async fn search_and_remove(
        self: &Arc<Self>,
        scope: Scope,
        query: MessageQuery,
        actor: &str,
        reason: &str,
    ) -> Result<Queued, SearchError> {
        let this = Arc::clone(self);
        let (actor, reason) = (actor.trim().to_string(), reason.trim().to_string());
        blocking(move || this.search(&scope, query, &actor, &reason)).await
    }

    /// What [`Self::search_and_remove`] would do, and the copies it would do
    /// it to. Changes nothing.
    pub async fn preview(
        self: &Arc<Self>,
        scope: Scope,
        query: MessageQuery,
    ) -> Result<(Queued, Vec<MessageRow>), SearchError> {
        let this = Arc::clone(self);
        blocking(move || {
            let (mut counts, messages) = this.matching(&scope, query)?;
            let mut rows = Vec::new();
            for (changed, delivered) in messages.into_values() {
                counts.queued += delivered.len();
                rows.extend(changed);
            }
            rows.sort_by_key(|row| std::cmp::Reverse(row.received_at));
            Ok((counts, rows))
        })
        .await
    }

    /// The copies `query` finds that can still be removed or stopped, and
    /// counts of all but the removals.
    fn matching(
        &self,
        scope: &Scope,
        mut query: MessageQuery,
    ) -> Result<(Queued, Matches), SearchError> {
        let named = [
            &query.id,
            &query.sender,
            &query.recipient,
            &query.subject,
            &query.internet_message_id,
        ];
        if !named
            .iter()
            .any(|field| field.as_ref().is_some_and(|text| !text.trim().is_empty()))
        {
            return Err(SearchError::Invalid(
                "search by message, sender, recipient, subject or Message-ID: \
                 this would remove every message",
            ));
        }
        query.cursor = None;
        let rows = self.rows(scope, query, MAX_SEARCH)?;
        let mut counts = Queued::default();
        let mut messages = Matches::new();
        for row in rows {
            let waiting = waiting(&row);
            if waiting {
                counts.held_back += 1;
            } else if !self.sort(&row, true, &mut counts) {
                continue;
            }
            let key = (row.id.clone(), row.verdict.clone());
            let (changed, delivered) = messages.entry(key).or_default();
            if !waiting {
                delivered.push(row.clone());
            }
            changed.push(row);
        }
        Ok((counts, messages))
    }

    fn search(
        &self,
        scope: &Scope,
        query: MessageQuery,
        actor: &str,
        reason: &str,
    ) -> Result<Queued, SearchError> {
        if actor.is_empty() || reason.is_empty() {
            return Err(SearchError::Invalid("a removal needs a reason"));
        }
        let described = json!({
            "id": query.id, "sender": query.sender, "recipient": query.recipient,
            "subject": query.subject, "internet_message_id": query.internet_message_id,
            "verdict": query.verdict, "direction": query.direction,
            "since": query.since, "until": query.until,
        });
        let (mut counts, messages) = self.matching(scope, query)?;
        // Each tenant's log says what was done to its own mail.
        let mut touched: BTreeMap<Option<String>, (usize, usize)> = BTreeMap::new();
        for ((id, from), (rows, delivered)) in messages {
            for row in &rows {
                touched.entry(row.tenant_id.clone()).or_default().0 += 1;
            }
            for row in &delivered {
                touched.entry(row.tenant_id.clone()).or_default().1 += 1;
            }
            let change = VerdictChange {
                message_id: id,
                from,
                to: "quarantine".into(),
                reason: reason.into(),
                changed_by: actor.into(),
                recipients: rows.iter().map(|row| row.recipient.clone()).collect(),
            };
            counts.queued += self.record(&change, &rows, &delivered)?;
        }
        if touched.is_empty() {
            let only = match scope {
                Scope::Tenants(ids) if ids.len() == 1 => ids.first().cloned(),
                _ => None,
            };
            touched.insert(only, (0, 0));
        }
        for (tenant, (copies, removed)) in touched {
            let details = json!({
                "query": described, "reason": reason,
                "copies": copies, "removals_queued": removed,
            });
            let entry = AuditEntry::new(actor, tenant.as_deref(), "remediation.search", "messages");
            self.state.audit.append(&entry.details(details))?;
        }
        self.wake.notify_one();
        Ok(counts)
    }

    fn change(&self, change: &VerdictChange) -> Result<Queued, SearchError> {
        let query = MessageQuery {
            id: Some(change.message_id.clone()),
            ..MessageQuery::default()
        };
        let mut rows = self.rows(&Scope::All, query, usize::MAX)?;
        if !change.recipients.is_empty() {
            let only: BTreeSet<String> = change.recipients.iter().map(|r| normalise(r)).collect();
            rows.retain(|row| only.contains(&row.recipient));
        }
        if rows.is_empty() {
            tracing::warn!(id = %change.message_id, "verdict changed for a message that is not in the log");
        }
        let mut counts = Queued::default();
        let remove: Vec<MessageRow> = if calls_for_removal(&change.to) {
            rows.iter()
                .filter(|row| self.sort(row, false, &mut counts))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        counts.queued = self.record(change, &rows, &remove)?;
        self.wake.notify_one();
        Ok(counts)
    }

    /// Queue the removals, then store and announce the verdict.
    fn record(
        &self,
        change: &VerdictChange,
        rows: &[MessageRow],
        remove: &[MessageRow],
    ) -> Result<usize, StoreError> {
        // Jobs first: a crash in between leaves an old verdict on a message
        // that is removed, not a malicious one that stays.
        let queued = self.queue(remove, change)?;
        let messages = &self.state.messages;
        if change.recipients.is_empty() {
            messages.set_verdict(&change.message_id, &change.to, &change.reason)?;
        } else {
            messages.set_verdict_for(
                &change.message_id,
                &change.recipients,
                &change.to,
                &change.reason,
            )?;
        }
        // An administrator can remove again what is already condemned.
        if change.from == change.to {
            return Ok(queued);
        }
        // One per tenant: each has its own audit log view and SIEM feed.
        let mut tenants: BTreeSet<Option<&str>> =
            rows.iter().map(|row| row.tenant_id.as_deref()).collect();
        if tenants.is_empty() {
            tenants.insert(None);
        }
        for tenant in tenants {
            self.state.audit.append(
                &AuditEntry::new(
                    &change.changed_by,
                    tenant,
                    "verdict.change",
                    &change.message_id,
                )
                .details(json!({
                    "from": change.from,
                    "to": change.to,
                    "reason": change.reason,
                    "removals_queued": remove
                        .iter()
                        .filter(|row| row.tenant_id.as_deref() == tenant)
                        .count(),
                })),
            )?;
            emit(Event::new(
                tenant,
                EventKind::VerdictChanged {
                    message_id: change.message_id.clone(),
                    from: change.from.clone(),
                    to: change.to.clone(),
                    changed_by: change.changed_by.clone(),
                },
            ));
        }
        Ok(queued)
    }

    /// Whether this copy can be removed, counting it when it cannot.
    fn sort(&self, row: &MessageRow, by_admin: bool, counts: &mut Queued) -> bool {
        let owned = row
            .tenant_id
            .as_deref()
            .is_some_and(|tenant| self.router.owns(tenant, &row.recipient));
        let skipped = if row.remediated_at.is_some() {
            &mut counts.already_removed
        } else if row.delivery.as_deref() != Some("delivered") {
            &mut counts.not_delivered
        } else if row.direction == "outbound" && !owned {
            &mut counts.outside
        } else if row.monitor && !by_admin {
            &mut counts.monitored
        } else {
            return true;
        };
        *skipped += 1;
        false
    }

    fn rows(
        &self,
        scope: &Scope,
        mut query: MessageQuery,
        most: usize,
    ) -> Result<Vec<MessageRow>, SearchError> {
        query.limit = Some(500);
        let mut out: Vec<MessageRow> = Vec::new();
        loop {
            let page = self.state.messages.list(scope, &query)?;
            let Some(last) = page.last() else {
                return Ok(out);
            };
            query.cursor = Some(cursor(last));
            out.extend(page);
            if out.len() > most {
                return Err(SearchError::TooMany);
            }
        }
    }

    /// A recipient with a job waiting keeps it.
    fn queue(&self, rows: &[MessageRow], change: &VerdictChange) -> Result<usize, StoreError> {
        let now = now();
        let deadline = now + secs(self.options.give_up);
        let request = ulid::Ulid::new().to_string();
        self.state.db.with(|conn| {
            let tx = conn.transaction()?;
            let mut queued = 0;
            for row in rows {
                queued += tx.execute(
                    "INSERT OR IGNORE INTO remediation_jobs
                        (request, message_id, recipient, tenant_id, mail_from,
                         internet_message_id, received_at, delivered_at, requested_by, reason,
                         created_at, deadline, next_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?11)",
                    params![
                        request,
                        row.id,
                        row.recipient,
                        row.tenant_id,
                        row.mail_from,
                        row.internet_message_id,
                        row.received_at,
                        row.delivered_at.unwrap_or(row.received_at),
                        change.changed_by,
                        change.reason,
                        now,
                        deadline
                    ],
                )?;
            }
            tx.commit()?;
            Ok(queued)
        })
    }

    /// Jobs, newest first. `before` is the last id of the previous page.
    pub fn jobs(
        &self,
        scope: &Scope,
        state: Option<&str>,
        before: Option<i64>,
        limit: usize,
    ) -> Result<Vec<Job>, StoreError> {
        let mut args: Vec<Sql> = Vec::new();
        let mut sql = format!(
            "SELECT {COLUMNS} FROM remediation_jobs WHERE {}",
            scope.sql("tenant_id", &mut args)
        );
        for (clause, value) in [
            ("state =", state.map(|s| Sql::from(s.to_string()))),
            ("id <", before.map(Sql::from)),
        ] {
            if let Some(value) = value {
                args.push(value);
                sql.push_str(&format!(" AND {clause} ?{}", args.len()));
            }
        }
        sql.push_str(&format!(" ORDER BY id DESC LIMIT {}", limit.clamp(1, 500)));
        self.state.db.with(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(args), job_from)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Work through the queue until shutdown.
    pub async fn run(self: Arc<Self>, shutdown: CancellationToken) {
        let mut purged = 0;
        loop {
            let ran = match self.run_due().await {
                Ok(ran) => ran,
                Err(err) => {
                    tracing::error!(%err, "removal queue not read");
                    0
                }
            };
            if now() - purged > 3600 {
                purged = now();
                let this = Arc::clone(&self);
                if let Err(err) = blocking(move || this.purge()).await {
                    tracing::error!(%err, "old removal jobs not purged");
                }
            }
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = self.wake.notified() => {}
                // There may be more than one pass takes.
                _ = tokio::time::sleep(Duration::from_secs(if ran > 0 { 0 } else { 15 })) => {}
            }
        }
    }

    fn purge(&self) -> Result<usize, StoreError> {
        let before = now() - secs(self.options.history);
        self.state.db.with(|conn| {
            Ok(conn.execute(
                "DELETE FROM remediation_jobs WHERE state <> 'pending' AND finished_at < ?1",
                [before],
            )?)
        })
    }

    /// One pass over the jobs that are due, each tenant on its own so a slow
    /// platform holds up nobody else for long. Returns how many jobs it took.
    pub async fn run_due(self: &Arc<Self>) -> Result<usize, StoreError> {
        let _pass = self.pass.lock().await;
        let this = Arc::clone(self);
        let due = blocking(move || this.due()).await?;
        let taken = due.len();
        let mut tenants: BTreeMap<Option<String>, Vec<Job>> = BTreeMap::new();
        for job in due {
            tenants.entry(job.tenant_id.clone()).or_default().push(job);
        }
        let mut running = JoinSet::new();
        for (_, jobs) in tenants {
            let this = Arc::clone(self);
            running.spawn(async move {
                let mut jobs = jobs.into_iter();
                let mut active = JoinSet::new();
                loop {
                    while active.len() < TENANT_CONCURRENCY {
                        let Some(job) = jobs.next() else { break };
                        let this = Arc::clone(&this);
                        active.spawn(async move { this.work(job).await });
                    }
                    match active.join_next().await {
                        None => return,
                        Some(Ok(())) => {}
                        Some(Err(err)) => tracing::error!(%err, "removal job stopped"),
                    }
                }
            });
        }
        while let Some(done) = running.join_next().await {
            if let Err(err) = done {
                tracing::error!(%err, "removal pass stopped");
            }
        }
        Ok(taken)
    }

    fn due(&self) -> Result<Vec<Job>, StoreError> {
        self.state.db.with(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {COLUMNS} FROM (
                    SELECT *, ROW_NUMBER() OVER (PARTITION BY tenant_id ORDER BY next_at, id)
                        AS turn
                    FROM remediation_jobs WHERE state = 'pending' AND next_at <= ?1
                 ) WHERE turn <= ?2 ORDER BY id"
            ))?;
            let rows = stmt.query_map(params![now(), TENANT_BATCH as i64], job_from)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    async fn work(self: Arc<Self>, job: Job) {
        let mut outcome = self.attempt(&job).await;
        if let Outcome::Later {
            provider, detail, ..
        } = &outcome
        {
            if now() >= job.deadline {
                outcome = Outcome::Finished {
                    state: "failed",
                    provider,
                    detail: format!(
                        "given up after {} attempts: {detail}",
                        job.attempts.saturating_add(1)
                    ),
                };
            }
        }
        let this = Arc::clone(&self);
        let id = job.id;
        // The job stays pending if this fails, and doing it again is harmless.
        if let Err(err) = blocking(move || this.settle(&job, outcome)).await {
            tracing::error!(job = id, %err, "removal result not stored");
        }
    }

    async fn attempt(&self, job: &Job) -> Outcome {
        let failed = |provider, detail: String| Outcome::Finished {
            state: "failed",
            provider,
            detail,
        };
        let id = job.internet_message_id.trim();
        // The message log leaves out one that is longer than a header line.
        if id.is_empty() {
            return failed(
                "none",
                "the message had no usable Message-ID to search for".into(),
            );
        }
        let Some(tenant) = job.tenant_id.as_deref() else {
            return failed("none", "no tenant owns this address".into());
        };
        let router = Arc::clone(&self.router);
        let (owner, address) = (tenant.to_string(), job.recipient.clone());
        let route = tokio::task::spawn_blocking(move || router.route(&owner, &address)).await;
        let route = match route {
            Ok(Ok(route)) => route,
            Ok(Err(err)) => return self.after_error(job, "none", err),
            Err(err) => {
                return self.after_error(job, "none", ProviderError::Retry(err.to_string()))
            }
        };
        for provider in &route.providers {
            if let Some(wait) = self.wait_for(job, tenant, provider.name()) {
                return wait;
            }
            match provider.find(&route.mailbox, id).await {
                Err(ProviderError::NoMailbox) => {}
                Err(err) => return self.after_error(job, provider.name(), err),
                Ok(found) => return self.remove(job, provider.as_ref(), found).await,
            }
        }
        for provider in &route.providers {
            match provider.members(&job.recipient).await {
                Ok(None) | Err(ProviderError::NoMailbox) => {}
                Err(err) => return self.after_error(job, provider.name(), err),
                Ok(Some(group)) => {
                    return match self.expand(job, &group.addresses) {
                        Err(err) => {
                            self.after_error(job, "none", ProviderError::Retry(err.to_string()))
                        }
                        Ok(detail) if group.keeps_copy => failed(
                            provider.name(),
                            format!(
                                "the group's own mailbox keeps a copy that has to be removed by \
                                 hand; {detail}"
                            ),
                        ),
                        Ok(detail) => Outcome::Finished {
                            state: "expanded",
                            provider: provider.name(),
                            detail,
                        },
                    }
                }
            }
        }
        let last = route.providers.last().map_or("none", |p| p.name());
        failed(last, "no mailbox or group has this address".into())
    }

    async fn remove(&self, job: &Job, provider: &dyn MailboxProvider, found: Found) -> Outcome {
        let ours = |at: Option<i64>| at.is_none_or(|at| at >= job.received_at - CLOCK_SLACK);
        let (items, other): (Vec<_>, Vec<_>) = found
            .items
            .into_iter()
            .partition(|item| ours(item.received_at));
        for item in &items {
            if let Err(err) = provider.remove(item, self.options.removal).await {
                return self.after_error(job, provider.name(), err);
            }
        }
        let mut detail = match (items.len(), found.already_removed) {
            (0, 0) if now() - job.delivered_at < secs(self.options.settle) => {
                return self.after_error(
                    job,
                    provider.name(),
                    ProviderError::Retry("not in the mailbox yet".into()),
                )
            }
            (0, 0) if job.attempts > 0 => {
                "no copy found; an earlier attempt may have removed it".to_string()
            }
            (0, 0) => "no copy found".to_string(),
            (0, _) => "already removed".to_string(),
            (count, _) => format!("removed {count}"),
        };
        if !other.is_empty() {
            detail.push_str(&format!(
                "; left {} older with the same Message-ID",
                other.len()
            ));
        }
        Outcome::Finished {
            state: if items.is_empty() && found.already_removed == 0 {
                "not_found"
            } else {
                "removed"
            },
            provider: provider.name(),
            detail,
        }
    }

    /// Give each member a job of its own, once per request, so groups inside
    /// each other end.
    fn expand(&self, job: &Job, members: &[String]) -> Result<String, StoreError> {
        let tenant = job.tenant_id.as_deref().unwrap_or_default();
        let members: BTreeSet<String> = members.iter().map(|m| normalise(m)).collect();
        let (own, outside): (Vec<_>, Vec<_>) = members
            .into_iter()
            .partition(|member| self.router.owns(tenant, member));
        let queued = self.state.db.with(|conn| {
            let tx = conn.transaction()?;
            let mut queued = 0;
            for member in &own {
                queued += tx.execute(
                    "INSERT OR IGNORE INTO remediation_jobs
                        (request, message_id, recipient, tenant_id, mail_from,
                         internet_message_id, received_at, delivered_at, requested_by, reason,
                         created_at, deadline, next_at)
                     SELECT request, message_id, ?2, tenant_id, mail_from, internet_message_id,
                         received_at, delivered_at, requested_by, reason, ?3, deadline, ?3
                     FROM remediation_jobs AS parent WHERE id = ?1 AND NOT EXISTS (
                        SELECT 1 FROM remediation_jobs AS other
                        WHERE other.message_id = parent.message_id AND other.recipient = ?2
                          AND (other.request = parent.request OR other.state = 'removed'))",
                    params![job.id, member, now()],
                )?;
            }
            tx.commit()?;
            Ok(queued)
        })?;
        self.wake.notify_one();
        let mut detail = format!("a group: {queued} of {} members queued", own.len());
        if !outside.is_empty() {
            detail.push_str(&format!("; {} members are outside", outside.len()));
        }
        Ok(detail)
    }

    fn after_error(&self, job: &Job, provider: &'static str, err: ProviderError) -> Outcome {
        let detail = err.to_string();
        if err.is_final() {
            return Outcome::Finished {
                state: "failed",
                provider,
                detail,
            };
        }
        let mut wait = self
            .options
            .retry_initial
            .saturating_mul(1 << job.attempts.min(20))
            .min(self.options.retry_max);
        if let ProviderError::Busy(asked) = err {
            wait = wait.max(asked);
        }
        let at = now() + secs(wait).max(1);
        if err.is_outage() {
            if let Some(tenant) = &job.tenant_id {
                let key = (tenant.clone(), provider);
                self.lock_down().insert(key, at);
            }
        }
        Outcome::Later {
            at: last_chance(job, at),
            provider,
            detail,
            counted: true,
        }
    }

    fn lock_down(&self) -> std::sync::MutexGuard<'_, HashMap<(String, &'static str), i64>> {
        self.down.lock().unwrap_or_else(|err| err.into_inner())
    }

    /// Hold the job while its platform is down.
    fn wait_for(&self, job: &Job, tenant: &str, provider: &'static str) -> Option<Outcome> {
        let mut down = self.lock_down();
        let key = (tenant.to_string(), provider);
        let until = *down.get(&key)?;
        if until <= now() {
            down.remove(&key);
            return None;
        }
        if now() >= job.deadline {
            return None;
        }
        Some(Outcome::Later {
            at: last_chance(job, until),
            provider,
            detail: "waiting for the platform".into(),
            counted: false,
        })
    }

    /// Store how the attempt ended, then announce it.
    fn settle(&self, job: &Job, outcome: Outcome) -> Result<(), StoreError> {
        let (state, provider, detail) = match outcome {
            Outcome::Later {
                at,
                provider,
                detail,
                counted,
            } => {
                if counted {
                    tracing::warn!(
                        id = %job.message_id, recipient = %job.recipient, %provider,
                        attempt = job.attempts + 1, "message not removed yet: {detail}"
                    );
                }
                return self.state.db.with(|conn| {
                    conn.execute(
                        "UPDATE remediation_jobs SET next_at = ?2, attempts = attempts + ?3,
                            provider = ?4,
                            detail = CASE WHEN ?3 = 1 OR detail = '' THEN ?5 ELSE detail END
                         WHERE id = ?1",
                        params![job.id, at, counted, provider, detail],
                    )?;
                    Ok(())
                });
            }
            Outcome::Finished {
                state,
                provider,
                detail,
            } => (state, provider, detail),
        };
        if state == "removed" {
            self.state
                .messages
                .remediated(&job.message_id, &job.recipient)?;
        }
        let action = if state == "expanded" {
            "remediation.expand"
        } else {
            "remediation.remove"
        };
        self.state.audit.append(
            &AuditEntry::new(
                &job.requested_by,
                job.tenant_id.as_deref(),
                action,
                &format!("{} {}", job.message_id, job.recipient),
            )
            .details(json!({
                "outcome": state,
                "provider": provider,
                "detail": detail,
                "attempts": job.attempts + 1,
                "reason": job.reason,
            })),
        )?;
        self.state.db.with(|conn| {
            conn.execute(
                "UPDATE remediation_jobs SET state = ?2, provider = ?3, detail = ?4,
                    attempts = attempts + 1, finished_at = ?5
                 WHERE id = ?1",
                params![job.id, state, provider, detail, now()],
            )?;
            Ok(())
        })?;
        if state == "expanded" {
            return Ok(());
        }
        let reason = if state == "removed" {
            job.reason.clone()
        } else {
            format!("{detail} ({})", job.reason)
        };
        emit(Event::new(
            job.tenant_id.as_deref(),
            EventKind::MessageRemediated {
                message_id: job.message_id.clone(),
                mail_from: job.mail_from.clone(),
                recipient: job.recipient.clone(),
                provider: provider.into(),
                outcome: state.into(),
                requested_by: job.requested_by.clone(),
                reason: Some(reason),
            },
        ));
        Ok(())
    }

    /// The job for one recipient of a message, newest first.
    pub fn job(&self, message_id: &str, recipient: &str) -> Result<Option<Job>, StoreError> {
        self.state.db.with(|conn| {
            Ok(conn
                .query_row(
                    &format!(
                        "SELECT {COLUMNS} FROM remediation_jobs
                         WHERE message_id = ?1 AND recipient = ?2 ORDER BY id DESC LIMIT 1"
                    ),
                    [message_id, &normalise(recipient)],
                    job_from,
                )
                .optional()?)
        })
    }
}

/// Passed for delivery and not there yet. The deliverer looks at the logged
/// verdict before each attempt, so changing it is enough. In monitor mode it
/// delivers whatever the verdict.
fn waiting(row: &MessageRow) -> bool {
    !row.monitor
        && row.verdict == "deliver"
        && matches!(row.delivery.as_deref(), None | Some("temp"))
}

#[async_trait]
impl VerdictSink for Remediator {
    async fn verdict_changed(&self, change: VerdictChange) {
        // SQLite calls are short; `block_in_place` needs the threaded runtime.
        let threaded = tokio::runtime::Handle::current().runtime_flavor()
            == tokio::runtime::RuntimeFlavor::MultiThread;
        let changed = if threaded {
            tokio::task::block_in_place(|| self.change(&change))
        } else {
            self.change(&change)
        };
        match changed {
            Ok(counts) => tracing::info!(
                id = %change.message_id, from = %change.from, to = %change.to,
                by = %change.changed_by, ?counts, "verdict changed after delivery"
            ),
            Err(err) => {
                tracing::error!(id = %change.message_id, %err, "verdict change not recorded")
            }
        }
    }
}

/// The last attempt is made at the deadline, however long the wait would be.
fn last_chance(job: &Job, at: i64) -> i64 {
    at.min(job.deadline).max(now() + 1)
}

/// `deliver` and `defer` leave the message where it is.
fn calls_for_removal(verdict: &str) -> bool {
    matches!(verdict, "quarantine" | "reject" | "discard")
}

const COLUMNS: &str = "id, request, message_id, recipient, tenant_id, mail_from, \
     internet_message_id, received_at, delivered_at, requested_by, reason, created_at, deadline, \
     next_at, attempts, state, provider, detail, finished_at";

fn job_from(row: &rusqlite::Row) -> rusqlite::Result<Job> {
    Ok(Job {
        id: row.get(0)?,
        request: row.get(1)?,
        message_id: row.get(2)?,
        recipient: row.get(3)?,
        tenant_id: row.get(4)?,
        mail_from: row.get(5)?,
        internet_message_id: row.get(6)?,
        received_at: row.get(7)?,
        delivered_at: row.get(8)?,
        requested_by: row.get(9)?,
        reason: row.get(10)?,
        created_at: row.get(11)?,
        deadline: row.get(12)?,
        next_at: row.get(13)?,
        attempts: row.get(14)?,
        state: row.get(15)?,
        provider: row.get(16)?,
        detail: row.get(17)?,
        finished_at: row.get(18)?,
    })
}

async fn blocking<T, E>(work: impl FnOnce() -> Result<T, E> + Send + 'static) -> Result<T, E>
where
    T: Send + 'static,
    E: From<StoreError> + Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|err| E::from(StoreError::Other(err.to_string())))?
}

fn secs(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX / 4)
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
