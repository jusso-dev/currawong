//! Decides what the sandbox means for a message, and does the waiting.
use super::{
    cache::{Job, SandboxStatus},
    select::{select, Candidate},
    Sample, Sandbox, SandboxCache, SandboxError, TaskId, SANDBOX_ERRORS_TOTAL,
    SANDBOX_NO_RESULT_TOTAL, SANDBOX_PENDING_FILES, SANDBOX_RESULTS_TOTAL, SANDBOX_UP,
};
use crate::engines::EngineResult;
use currawong_core::{
    config::{SandboxConfig, SandboxMode, SandboxNoResult},
    PartInfo, VerdictChange, VerdictSink, SANDBOX_PENDING,
};
use currawong_store::{MessageLog, MessageQuery, Scope, State, StoreError};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

/// Policy flag: the message was decided although the sandbox gave no result.
const NO_RESULT: &str = "sandbox.no_result";
/// Policy flag: an attachment was over `sandbox.max_file_bytes`.
const SKIPPED: &str = "sandbox.skipped";
/// A file with no result after this long never gets one. Longer than any
/// `max_wait_secs`: a late malicious result still recalls delivered mail.
const GIVE_UP_SECS: i64 = 86_400;

/// What the sandbox has to say about one message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Detonation {
    /// `None` when there is nothing to report yet, or nothing was submitted.
    pub result: Option<EngineResult>,
    /// The state database failed in `hold` mode: try the message again.
    pub required: bool,
    pub flags: Vec<String>,
    pub notes: Vec<String>,
}

pub struct Detonator {
    cfg: SandboxConfig,
    /// Files waiting to be submitted, named by hash.
    dir: PathBuf,
    sandbox: Arc<dyn Sandbox>,
    cache: SandboxCache,
    messages: MessageLog,
    sink: Arc<dyn VerdictSink>,
    down: AtomicBool,
}

impl Detonator {
    /// `dir` is created if missing and only this user can read it.
    pub fn new(
        cfg: SandboxConfig,
        dir: PathBuf,
        sandbox: Arc<dyn Sandbox>,
        state: &State,
        sink: Arc<dyn VerdictSink>,
    ) -> Result<Self, String> {
        let shown = dir.display().to_string();
        private_dir(&dir).map_err(|err| format!("sandbox queue {shown}: {err}"))?;
        metrics::describe_gauge!(
            SANDBOX_UP,
            "1 while the sandbox answers, 0 while it does not"
        );
        metrics::describe_counter!(SANDBOX_ERRORS_TOTAL, "Failed calls to the sandbox");
        metrics::describe_gauge!(
            SANDBOX_PENDING_FILES,
            "Files waiting to be submitted to the sandbox or analysed by it"
        );
        metrics::describe_counter!(SANDBOX_RESULTS_TOTAL, "Finished sandbox analyses");
        metrics::describe_counter!(
            SANDBOX_NO_RESULT_TOTAL,
            "Messages decided without a sandbox result"
        );
        metrics::counter!(SANDBOX_ERRORS_TOTAL).increment(0);
        metrics::gauge!(SANDBOX_UP).set(1.0);
        Ok(Self {
            cfg,
            dir,
            sandbox,
            cache: SandboxCache::new(state.db.clone()).map_err(|err| err.to_string())?,
            messages: state.messages.clone(),
            sink,
            down: AtomicBool::new(false),
        })
    }

    pub fn poll_interval(&self) -> Duration {
        Duration::from_secs(self.cfg.poll_secs)
    }

    /// Look the message's files up and queue the unknown ones. Call while the
    /// extracted parts are still on disk.
    pub async fn check(self: &Arc<Self>, message: &str, parts: &[PartInfo]) -> Detonation {
        self.check_at(message, parts, now()).await
    }

    async fn check_at(self: &Arc<Self>, message: &str, parts: &[PartInfo], now: i64) -> Detonation {
        let (this, id, parts) = (Arc::clone(self), message.to_string(), parts.to_vec());
        let checked = tokio::task::spawn_blocking(move || this.look_up(&id, &parts, now)).await;
        let err = match checked {
            Ok(Ok(detonation)) => return detonation,
            Ok(Err(err)) => err.to_string(),
            Err(err) => err.to_string(),
        };
        tracing::error!(%message, %err, "sandbox state unavailable");
        // Held mail must not pass because our own records failed.
        Detonation {
            result: Some(EngineResult::Failed {
                reason: err,
                unreachable: true,
            }),
            required: self.cfg.mode == SandboxMode::Hold,
            ..Detonation::default()
        }
    }

    fn look_up(
        &self,
        message: &str,
        parts: &[PartInfo],
        now: i64,
    ) -> Result<Detonation, StoreError> {
        let picked = select(&self.cfg, parts);
        let mut out = Detonation::default();
        if picked.too_large > 0 {
            out.flags.push(SKIPPED.into());
            out.notes.push(format!(
                "sandbox: {} attachments over the size limit not submitted",
                picked.too_large
            ));
        }
        let mut malicious = Vec::new();
        let mut unresolved = Vec::new();
        let mut waiting = 0;
        if picked.over_limit > 0 {
            unresolved.push(format!(
                "{} attachments over the limit of {} per message",
                picked.over_limit, self.cfg.max_files_per_message
            ));
        }
        for file in &picked.files {
            match self.cache.entry(&file.sha256)? {
                Some(entry) if entry.status.finished() => {
                    self.cache.unlink(message, &file.sha256)?;
                    match entry.status {
                        SandboxStatus::Malicious => malicious.push(entry.detail),
                        SandboxStatus::Failed => unresolved.push(entry.detail),
                        _ => {}
                    }
                    continue;
                }
                Some(_) => {}
                // A held message is scanned again, so it gets another try.
                None if !self.enqueue(file, now)? && self.cfg.mode == SandboxMode::Async => {
                    unresolved.push("an attachment could not be queued".into());
                    continue;
                }
                None => {}
            }
            self.cache.link(message, &file.sha256, now)?;
            waiting += 1;
        }
        if let Some(signature) = malicious.into_iter().next() {
            out.result = Some(EngineResult::Malware { signature });
            return Ok(out);
        }
        if self.cfg.mode == SandboxMode::Async {
            if waiting > 0 {
                out.notes
                    .push(format!("sandbox: {waiting} results still to come"));
            }
            for reason in unresolved {
                out.notes.push(format!("sandbox: no result: {reason}"));
                flag(&mut out, NO_RESULT);
            }
            if waiting == 0 && out.flags.is_empty() && !picked.files.is_empty() {
                out.result = Some(EngineResult::Clean);
            }
            return Ok(out);
        }
        if waiting > 0 {
            let since = self.cache.wait(message)?.map_or(now, |wait| wait.since);
            if !self.expired(since, now) {
                out.flags.push(SANDBOX_PENDING.into());
                out.notes
                    .push(format!("sandbox: waiting for {waiting} results"));
                return Ok(out);
            }
            unresolved.push(format!(
                "{waiting} analyses not finished after {} seconds",
                self.cfg.max_wait_secs
            ));
        }
        if unresolved.is_empty() {
            if !picked.files.is_empty() {
                out.result = Some(EngineResult::Clean);
            }
            return Ok(out);
        }
        let reason = format!("no result: {}", unresolved.join("; "));
        flag(&mut out, NO_RESULT);
        match self.cfg.on_no_result {
            SandboxNoResult::Quarantine => {
                metrics::counter!(SANDBOX_NO_RESULT_TOTAL, "action" => "quarantine").increment(1);
                tracing::warn!(%message, %reason, "message held: the sandbox gave no result");
                out.result = Some(EngineResult::Failed {
                    reason,
                    unreachable: false,
                });
            }
            SandboxNoResult::Deliver => {
                metrics::counter!(SANDBOX_NO_RESULT_TOTAL, "action" => "deliver").increment(1);
                tracing::warn!(%message, %reason, "message let through without a sandbox result");
                out.notes.push(format!("sandbox: {reason}"));
            }
        }
        Ok(out)
    }

    fn expired(&self, since: i64, now: i64) -> bool {
        now.saturating_sub(since) >= i64::try_from(self.cfg.max_wait_secs).unwrap_or(i64::MAX)
    }

    /// Copy the file out of the message's scratch directory. A file that
    /// cannot be queued gets no row: a held message tries again, and gives up
    /// after `max_wait_secs` like any other.
    fn enqueue(&self, file: &Candidate, now: i64) -> Result<bool, StoreError> {
        let queued = self.cache.queued_bytes()?;
        let stored = if queued.saturating_add(file.size) > self.cfg.max_queue_bytes {
            Err(format!("queue is full ({queued} bytes)"))
        } else {
            store_sample(&file.path, &self.sample_path(&file.sha256)).map_err(|err| err.to_string())
        };
        match stored {
            Ok(()) => {
                self.cache.queue(&file.sha256, &file.name, file.size, now)?;
                Ok(true)
            }
            Err(err) => {
                metrics::counter!(SANDBOX_ERRORS_TOTAL).increment(1);
                tracing::error!(sha256 = %file.sha256, %err, "attachment not queued for the sandbox");
                Ok(false)
            }
        }
    }

    fn sample_path(&self, sha256: &str) -> PathBuf {
        self.dir.join(format!("{sha256}.sample"))
    }

    /// `hold` mode: true while scanning a deferred message again could not
    /// change its verdict, because its results are still outstanding.
    pub async fn waiting(self: &Arc<Self>, message: &str) -> bool {
        self.waiting_at(message, now()).await
    }

    async fn waiting_at(self: &Arc<Self>, message: &str, now: i64) -> bool {
        if self.cfg.mode != SandboxMode::Hold {
            return false;
        }
        let id = message.to_string();
        match self.with_cache(move |cache| cache.wait(&id)).await {
            Ok(Some(wait)) => wait.only_waiting && !self.expired(wait.since, now),
            Ok(None) => false,
            // Scan it again; `check` reports the fault.
            Err(_) => false,
        }
    }

    /// `copy` leaves the gateway under its own id with the same attachments
    /// as `message`: a split recipient group, or a release from quarantine.
    /// A late malicious result then reaches it too.
    pub async fn copied(self: &Arc<Self>, message: &str, copy: &str) {
        let (from, to) = (message.to_string(), copy.to_string());
        if let Err(err) = self
            .with_cache(move |cache| cache.copy_links(&from, &to))
            .await
        {
            tracing::error!(%message, %copy, %err, "sandbox results will not reach this copy");
        }
    }

    async fn with_cache<T: Send + 'static>(
        &self,
        f: impl FnOnce(&SandboxCache) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, String> {
        let cache = self.cache.clone();
        tokio::task::spawn_blocking(move || f(&cache))
            .await
            .map_err(|err| err.to_string())?
            .map_err(|err| err.to_string())
    }

    /// Submit what is queued, collect what is finished and report delivered
    /// mail that turned out to be malicious. One caller at a time.
    pub async fn run_pass(&self) -> Result<(), String> {
        self.run_pass_at(now()).await
    }

    async fn run_pass_at(&self, now: i64) -> Result<(), String> {
        self.tidy(now).await?;
        self.submit_queued(now).await?;
        self.collect(now).await?;
        self.report_late(now).await?;
        let pending = self.with_cache(SandboxCache::pending).await?;
        metrics::gauge!(SANDBOX_PENDING_FILES).set(pending as f64);
        Ok(())
    }

    async fn tidy(&self, now: i64) -> Result<(), String> {
        for sha256 in self
            .with_cache(move |cache| cache.overdue(now - GIVE_UP_SECS))
            .await?
        {
            self.finish(&sha256, Err("no result within a day".into()), now)
                .await?;
        }
        let keep = i64::try_from(self.cfg.cache_hours)
            .unwrap_or(i64::MAX)
            .saturating_mul(3600);
        self.with_cache(move |cache| cache.purge(keep, now)).await?;
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || sweep(&dir))
            .await
            .map_err(|err| err.to_string())
    }

    /// Stops at the first sign that the sandbox is down. That can also be one
    /// file it chokes on, so results are collected regardless, and the file
    /// goes to the back of the queue.
    async fn submit_queued(&self, now: i64) -> Result<(), String> {
        for Job { sha256, name, .. } in self
            .with_cache(|cache| cache.jobs(SandboxStatus::Queued))
            .await?
        {
            let path = self.sample_path(&sha256);
            let bytes = tokio::fs::read(&path).await.unwrap_or_default();
            if currawong_parser::filetype::sha256(&bytes) != sha256 {
                tracing::error!(%sha256, "queued sandbox sample is missing or damaged");
                self.with_cache(move |cache| cache.forget(&sha256)).await?;
                let _ = tokio::fs::remove_file(&path).await;
                continue;
            }
            let sha = sha256.clone();
            self.with_cache(move |cache| cache.tried(&sha, now)).await?;
            let sample = Sample {
                name,
                sha256: sha256.clone(),
                bytes,
            };
            match self.sandbox.submit(sample).await {
                Ok(TaskId(task)) => {
                    self.answered();
                    tracing::info!(%sha256, %task, "attachment submitted to the sandbox");
                    self.with_cache(move |cache| cache.submitted(&sha256, &task))
                        .await?;
                    let _ = tokio::fs::remove_file(&path).await;
                }
                // The limit is on submissions; results can still be fetched.
                Err(SandboxError::Busy) => {
                    self.answered();
                    break;
                }
                Err(SandboxError::Unavailable(reason)) => {
                    self.unavailable(&reason);
                    break;
                }
                Err(SandboxError::Failed(reason)) => {
                    self.answered();
                    self.finish(&sha256, Err(reason), now).await?;
                }
            }
        }
        Ok(())
    }

    async fn collect(&self, now: i64) -> Result<(), String> {
        for job in self
            .with_cache(|cache| cache.jobs(SandboxStatus::Submitted))
            .await?
        {
            let sha256 = job.sha256;
            let sha = sha256.clone();
            self.with_cache(move |cache| cache.tried(&sha, now)).await?;
            let task = TaskId(job.task_id.unwrap_or_default());
            match self.sandbox.result(&task).await {
                Ok(None) => self.answered(),
                Ok(Some(verdict)) => {
                    self.answered();
                    self.finish(&sha256, Ok(verdict), now).await?;
                }
                Err(SandboxError::Busy) => {
                    self.answered();
                    break;
                }
                Err(SandboxError::Unavailable(reason)) => {
                    self.unavailable(&reason);
                    break;
                }
                Err(SandboxError::Failed(reason)) => {
                    self.answered();
                    self.finish(&sha256, Err(reason), now).await?;
                }
            }
        }
        Ok(())
    }

    async fn finish(
        &self,
        sha256: &str,
        result: Result<super::SandboxVerdict, String>,
        now: i64,
    ) -> Result<(), String> {
        let (status, score, detail) = match result {
            Ok(verdict) if verdict.malicious => (
                SandboxStatus::Malicious,
                Some(verdict.score),
                verdict.detail,
            ),
            Ok(verdict) => (SandboxStatus::Clean, Some(verdict.score), verdict.detail),
            Err(reason) => (SandboxStatus::Failed, None, reason),
        };
        metrics::counter!(SANDBOX_RESULTS_TOTAL, "result" => status.as_str()).increment(1);
        if status == SandboxStatus::Failed {
            tracing::warn!(%sha256, reason = %detail, "sandbox gave no result for an attachment");
        } else {
            tracing::info!(%sha256, result = status.as_str(), ?score, %detail, "sandbox result");
        }
        let sha = sha256.to_string();
        self.with_cache(move |cache| cache.finish(&sha, status, score, &detail, now))
            .await?;
        let _ = tokio::fs::remove_file(self.sample_path(sha256)).await;
        Ok(())
    }

    /// Report mail that was let through before a malicious result came in.
    ///
    /// A message that is not in the log yet is still being decided and comes
    /// up in a later pass; one that was held stays listed in case it is
    /// released. Delivery does not stop for a report (the next hop may be
    /// down, and the message queued), so a copy delivered after it is
    /// reported again, for its recipient.
    async fn report_late(&self, now: i64) -> Result<(), String> {
        for late in self.with_cache(SandboxCache::late).await? {
            let (log, id) = (self.messages.clone(), late.message.clone());
            let rows = tokio::task::spawn_blocking(move || {
                log.list(
                    &Scope::All,
                    &MessageQuery {
                        id: Some(id),
                        limit: Some(500),
                        ..MessageQuery::default()
                    },
                )
            })
            .await
            .map_err(|err| err.to_string())?
            .map_err(|err| err.to_string())?;
            let recipients: Vec<String> = match late.reported_at {
                None if rows.iter().any(|row| row.verdict == "deliver") => Vec::new(),
                None => continue,
                Some(last) => rows
                    .iter()
                    .filter(|row| row.delivered_at.is_some_and(|at| at >= last && at < now))
                    .map(|row| row.recipient.clone())
                    .collect(),
            };
            let (message, sha256) = (late.message, late.sha256);
            if late.reported_at.is_none() || !recipients.is_empty() {
                self.sink
                    .verdict_changed(VerdictChange {
                        message_id: message.clone(),
                        from: "deliver".into(),
                        to: "quarantine".into(),
                        reason: format!("malware: sandbox: {}", late.detail),
                        changed_by: "sandbox".into(),
                        recipients,
                    })
                    .await;
            }
            // Finished once no recipient's delivery is outstanding.
            let settled = rows.iter().all(|row| {
                row.delivered_at.is_some_and(|at| at < now)
                    || matches!(row.delivery.as_deref(), Some("perm" | "bounced"))
            });
            self.with_cache(move |cache| {
                if settled {
                    cache.unlink(&message, &sha256)
                } else {
                    cache.reported(&message, &sha256, now)
                }
            })
            .await?;
        }
        Ok(())
    }

    fn answered(&self) {
        metrics::gauge!(SANDBOX_UP).set(1.0);
        if self.down.swap(false, Ordering::Relaxed) {
            tracing::info!("sandbox is answering again");
        }
    }

    fn unavailable(&self, reason: &str) {
        metrics::gauge!(SANDBOX_UP).set(0.0);
        metrics::counter!(SANDBOX_ERRORS_TOTAL).increment(1);
        // Every pass counts it; the log says it once per outage.
        if !self.down.swap(true, Ordering::Relaxed) {
            tracing::error!(%reason, mode = ?self.cfg.mode, "sandbox is down");
        }
    }
}

fn flag(out: &mut Detonation, name: &str) {
    if !out.flags.iter().any(|flag| flag == name) {
        out.flags.push(name.into());
    }
}

/// Remove files older than any live queue entry: a crash between storing a
/// sample and recording it would otherwise keep customer content for ever.
fn sweep(dir: &Path) {
    let limit = Duration::from_secs(GIVE_UP_SECS.unsigned_abs() + 3600);
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let stale = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .is_ok_and(|at| at.elapsed().is_ok_and(|age| age > limit));
        if stale {
            tracing::warn!(file = %entry.path().display(), "stale sandbox sample removed");
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Write beside the final name, sync, then rename, so a crash never leaves a
/// partial sample under its hash.
fn store_sample(from: &Path, to: &Path) -> std::io::Result<()> {
    let dir = to.parent().unwrap_or(Path::new("."));
    // Created 0600.
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    std::io::copy(&mut std::fs::File::open(from)?, &mut tmp)?;
    tmp.as_file().sync_all()?;
    tmp.persist(to).map_err(|err| err.error)?;
    Ok(())
}

fn private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

#[cfg(test)]
mod tests;
