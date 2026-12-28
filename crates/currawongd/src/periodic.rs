//! Background tasks beside the delivery loop: the signed residency report and
//! the spool depth gauge.
//!
//! A report is written once per UTC calendar month, and again at startup when
//! the residency-relevant configuration changed since the last one. The last
//! report's month and configuration digest are kept in `last-report.json` so
//! a restart does not reset the cadence. Reports older than
//! `residency.report_retention_days` are deleted. A failed write shows on
//! `/readyz` and in `currawong_residency_report_failures_total`.
use async_trait::async_trait;
use currawong_core::vitals::{self, Clamd, Queue, Smime};
use currawong_core::{
    config::Config,
    residency::{
        content_endpoints, load_or_create_signing_key, sign_report, ResidencyGuard, SigningKey,
    },
    telemetry::{
        ReadinessCheck, CLAMD_SIGNATURES, RESIDENCY_REPORT_FAILURES_TOTAL, SPOOL_BAD_FILES,
        SPOOL_DEPTH, SPOOL_FREE_BYTES, SPOOL_OLDEST_AGE,
    },
};
use currawong_scan::ClamdClient;
use currawong_spool::{Spool, SpoolState};
use currawong_store::{
    certificates::EXPIRES_SOON, CertificateRow, CertificateStore, Scope, StoreError,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};
use time::{
    format_description::well_known::Rfc3339, macros::format_description, OffsetDateTime,
    PrimitiveDateTime,
};
use tokio_util::sync::CancellationToken;

/// How often the report task checks whether a report is due.
pub const REPORT_CHECK: Duration = Duration::from_secs(3600);

const LAST_REPORT: &str = "last-report.json";

/// What the last report covered. Stored next to the reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastReport {
    /// `YYYY-MM`, UTC.
    pub month: String,
    pub config_sha256: String,
}

fn month_of(now: OffsetDateTime) -> String {
    let now = now.to_offset(time::UtcOffset::UTC);
    format!("{:04}-{:02}", now.year(), u8::from(now.month()))
}

/// Digest of everything the report describes: the residency section, the
/// clamd destination and every other content destination.
pub fn config_digest(cfg: &Config) -> String {
    let material = serde_json::to_vec(&(
        &cfg.residency,
        &cfg.scanner.clamd.address,
        content_endpoints(cfg),
    ))
    .expect("residency config serialises");
    hex::encode(Sha256::digest(material))
}

/// Due when nothing was reported yet, the UTC month changed, or the
/// configuration the report describes changed.
pub fn report_due(last: Option<&LastReport>, now: OffsetDateTime, digest: &str) -> bool {
    match last {
        None => true,
        Some(last) => last.month != month_of(now) || last.config_sha256 != digest,
    }
}

/// Load the report key. Without `residency.signing_key_path` there is no
/// signed report, and that is logged rather than silent.
pub fn report_signing_key(cfg: &Config) -> Result<Option<SigningKey>, String> {
    match &cfg.residency.signing_key_path {
        Some(path) => load_or_create_signing_key(path)
            .map(Some)
            .map_err(|err| format!("residency signing key {}: {err}", path.display())),
        None => {
            tracing::warn!(
                "residency.signing_key_path is not set, so no signed residency report will be written"
            );
            Ok(None)
        }
    }
}

/// Write `residency-report-<UTC time>.json` and `residency-signing.pub` (the
/// hex public key auditors pin). Files are mode 0600 and replaced atomically.
pub fn write_report(
    dir: &Path,
    guard: &ResidencyGuard,
    cfg: &Config,
    key: &SigningKey,
    now: OffsetDateTime,
) -> std::io::Result<PathBuf> {
    let now = now.to_offset(time::UtcOffset::UTC);
    let generated_at = now.format(&Rfc3339).map_err(std::io::Error::other)?;
    let stamp = now
        .format(format_description!(
            "[year]-[month]-[day]T[hour][minute][second]Z"
        ))
        .map_err(std::io::Error::other)?;
    let signed = sign_report(guard.report(&generated_at, cfg), key);
    fs::create_dir_all(dir)?;
    let path = dir.join(format!("residency-report-{stamp}.json"));
    write_private(&path, &serde_json::to_vec_pretty(&signed)?)?;
    write_private(
        &dir.join("residency-signing.pub"),
        format!("{}\n", signed.public_key_hex).as_bytes(),
    )?;
    Ok(path)
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn read_last(dir: &Path) -> Option<LastReport> {
    serde_json::from_slice(&fs::read(dir.join(LAST_REPORT)).ok()?).ok()
}

/// Delete reports whose file-name timestamp is older than `retention_days`.
/// Returns how many were removed.
pub fn prune_reports(
    dir: &Path,
    now: OffsetDateTime,
    retention_days: u64,
) -> std::io::Result<usize> {
    let cutoff = now - time::Duration::days(retention_days.min(i64::MAX as u64) as i64);
    let mut removed = 0;
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(stamp) = name
            .strip_prefix("residency-report-")
            .and_then(|rest| rest.strip_suffix(".json"))
        else {
            continue;
        };
        let Ok(at) = PrimitiveDateTime::parse(
            stamp,
            format_description!("[year]-[month]-[day]T[hour][minute][second]Z"),
        ) else {
            continue;
        };
        if at.assume_utc() < cutoff {
            fs::remove_file(entry.path())?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Last report error, read by `/readyz`.
#[derive(Clone, Default)]
pub struct ReportHealth(Arc<Mutex<Option<String>>>);

impl ReportHealth {
    fn set(&self, error: Option<String>) {
        *self.0.lock().expect("report health lock") = error;
    }
}

#[async_trait]
impl ReadinessCheck for ReportHealth {
    fn name(&self) -> &'static str {
        "residency-report"
    }

    async fn check(&self) -> Result<(), String> {
        match self.0.lock().expect("report health lock").clone() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

/// One pass of the report task: write a report if one is due, then prune.
/// Returns the report written, if any.
pub fn report_tick(
    cfg: &Config,
    guard: &ResidencyGuard,
    key: &SigningKey,
    health: &ReportHealth,
    now: OffsetDateTime,
) -> Option<PathBuf> {
    let dir = &cfg.residency.report_dir;
    let digest = config_digest(cfg);
    let mut written = None;
    if report_due(read_last(dir).as_ref(), now, &digest) {
        let last = LastReport {
            month: month_of(now),
            config_sha256: digest,
        };
        let result = write_report(dir, guard, cfg, key, now).and_then(|path| {
            write_private(&dir.join(LAST_REPORT), &serde_json::to_vec(&last)?)?;
            Ok(path)
        });
        match result {
            Ok(path) => {
                tracing::info!(path = %path.display(), "wrote signed residency report");
                health.set(None);
                written = Some(path);
            }
            Err(err) => {
                tracing::error!(%err, "residency report failed");
                metrics::counter!(RESIDENCY_REPORT_FAILURES_TOTAL).increment(1);
                health.set(Some(format!("residency report: {err}")));
                return None;
            }
        }
    }
    if let Err(err) = prune_reports(dir, now, cfg.residency.report_retention_days) {
        tracing::warn!(%err, "old residency reports not pruned");
    }
    written
}

/// Run [`report_tick`] every `every`, reading time from `clock`.
pub async fn residency_reports(
    cfg: Arc<Config>,
    guard: Arc<ResidencyGuard>,
    key: SigningKey,
    health: ReportHealth,
    shutdown: CancellationToken,
    clock: impl Fn() -> OffsetDateTime,
    every: Duration,
) {
    loop {
        report_tick(&cfg, &guard, &key, &health, clock());
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = tokio::time::sleep(every) => {}
        }
    }
}

/// Publish how many messages are not yet done, how long the oldest of them has
/// waited, and how many files recovery set aside. Reads directory entries of
/// the live states only; nothing is parsed. Returns the number of messages.
pub async fn record_spool_depth(spool: &Spool) -> Result<usize, String> {
    let dir = |state: SpoolState| spool.root().join(state.dir_name());
    let mut waiting = Files::default();
    waiting.add(&dir(SpoolState::Incoming), ".eml").await?;
    let new = waiting.oldest.and_then(|at| at.elapsed().ok());
    for state in [SpoolState::Active, SpoolState::Deferred] {
        waiting
            .add(&spool.root().join(state.dir_name()), ".eml")
            .await?;
    }
    let mut bad = Files::default();
    bad.add(&spool.root().join(currawong_spool::BAD_DIR), "")
        .await?;
    // A clock set back would make an age negative.
    let age = waiting
        .oldest
        .and_then(|at| at.elapsed().ok())
        .unwrap_or_default();
    metrics::gauge!(SPOOL_DEPTH).set(waiting.count as f64);
    metrics::gauge!(SPOOL_OLDEST_AGE).set(age.as_secs_f64().floor());
    metrics::gauge!(SPOOL_BAD_FILES).set(bad.count as f64);
    let queue = Queue {
        counted_at: OffsetDateTime::now_utc().unix_timestamp(),
        waiting: waiting.count as u64,
        oldest_secs: age.as_secs(),
        oldest_new_secs: new.unwrap_or_default().as_secs(),
        bad_files: bad.count as u64,
    };
    let free = currawong_core::disk::free_bytes(spool.root());
    if let Some(free) = free {
        metrics::gauge!(SPOOL_FREE_BYTES).set(free as f64);
    }
    vitals::update(|now| (now.queue, now.spool_free) = (Some(queue), free));
    Ok(waiting.count)
}

#[derive(Default)]
struct Files {
    count: usize,
    /// The earliest time a file's content was written. Moving a message
    /// between states keeps it.
    oldest: Option<SystemTime>,
}

impl Files {
    async fn add(&mut self, dir: &Path, suffix: &str) -> Result<(), String> {
        let mut entries = match tokio::fs::read_dir(dir).await {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(format!("{}: {err}", dir.display())),
        };
        while let Some(entry) = entries.next_entry().await.map_err(|err| err.to_string())? {
            if !entry.file_name().to_string_lossy().ends_with(suffix) {
                continue;
            }
            self.count += 1;
            // Gone again when it was delivered meanwhile.
            if let Ok(at) = entry.metadata().await.and_then(|meta| meta.modified()) {
                self.oldest = Some(self.oldest.map_or(at, |oldest| oldest.min(at)));
            }
        }
        Ok(())
    }
}

/// ClamAV publishes signatures every day.
const STALE_SIGNATURES: Duration = Duration::from_secs(7 * 86_400);
/// How often clamd is asked.
const CLAMD_EVERY: Duration = Duration::from_secs(60);

/// Publish whether clamd answers and when its signatures were built, and warn
/// once a day while they are old. clamd goes on answering "clean" from them when freshclam has
/// stopped, and nothing else would say so. Being unreachable is for `/readyz`.
///
/// Each time clamd is there again it is also tried with `largest` bytes. The
/// default of Debian's clamd is half of what the gateway takes, and mail that
/// it refuses to read goes to quarantine.
pub async fn clamd_signatures(clamd: ClamdClient, largest: u64, shutdown: CancellationToken) {
    vitals::update(|now| now.clamd = Some(Clamd::default()));
    let note = |answers: bool, built: Option<i64>| {
        vitals::update(|now| {
            let clamd = now.clamd.get_or_insert_default();
            clamd.answers = Some(answers);
            clamd.signatures_built_at = built.or(clamd.signatures_built_at);
        });
    };
    let mut warned: Option<tokio::time::Instant> = None;
    let mut tried = false;
    loop {
        let version = clamd.signatures_built().await;
        if version.is_err() {
            tried = false;
        } else if !tried {
            if let Ok(takes) = clamd.takes(largest).await {
                tried = true;
                vitals::update(|now| now.clamd.get_or_insert_default().takes_largest = Some(takes));
                if !takes {
                    tracing::warn!(
                        largest,
                        "clamd does not read messages as large as limits.max_message_bytes, so they go to quarantine: raise StreamMaxLength, MaxFileSize and MaxScanSize in clamd.conf"
                    );
                }
            }
        }
        match version {
            Ok(None) => {
                note(true, None);
                tracing::debug!("clamd did not name its signatures");
            }
            Ok(Some(built)) => {
                note(true, Some(built));
                metrics::gauge!(CLAMD_SIGNATURES).set(built as f64);
                let age = OffsetDateTime::now_utc().unix_timestamp() - built;
                let days = age / 86_400;
                let quiet = warned.is_some_and(|at| at.elapsed() < Duration::from_secs(86_400));
                if age > STALE_SIGNATURES.as_secs() as i64 && !quiet {
                    warned = Some(tokio::time::Instant::now());
                    tracing::warn!(
                        days,
                        "clamd's signatures are old, so new malware is missed: check freshclam"
                    );
                }
            }
            Err(err) => {
                note(false, None);
                tracing::debug!(%err, "clamd did not answer");
            }
        }
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(CLAMD_EVERY) => {}
        }
    }
}

/// Remove finished mail from the spool once it has been there for long enough.
/// Its content is with the recipient or in quarantine by then.
pub async fn purge_finished(spool: Arc<Spool>, keep: Duration, shutdown: CancellationToken) {
    loop {
        match spool.purge_done(keep, crate::journal::is_copy).await {
            Ok(0) => {}
            Ok(messages) => tracing::info!(messages, "finished mail removed from the spool"),
            Err(err) => tracing::error!(%err, "finished mail not removed, will retry"),
        }
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_secs(600)) => {}
        }
    }
}

pub async fn spool_depth(spool: Arc<Spool>, every: Duration, shutdown: CancellationToken) {
    loop {
        if let Err(err) = record_spool_depth(&spool).await {
            tracing::warn!(%err, "spool depth not updated");
        }
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = tokio::time::sleep(every) => {}
        }
    }
}
/// Hourly: look at the S/MIME certificates of recipients, for the admin UI:
/// those that tenants added there, and those in the gateway's directory.
pub async fn smime_certificates(
    dir: Option<PathBuf>,
    stored: CertificateStore,
    shutdown: CancellationToken,
) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tick.tick() => {}
        }
        let (dir, stored) = (dir.clone(), stored.clone());
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let looked = tokio::task::spawn_blocking(move || {
            let stored = stored.list(&Scope::All)?;
            Ok::<_, StoreError>(smime_state(dir.as_deref(), &stored, now))
        });
        match looked.await {
            Ok(Ok(state)) => {
                for address in state.iter().flat_map(|state| &state.unusable) {
                    tracing::warn!(%address, "S/MIME certificate expired or not usable");
                }
                vitals::update(|seen| seen.smime = state);
            }
            Ok(Err(err)) => tracing::error!(%err, "S/MIME certificates not read"),
            Err(err) => tracing::error!(%err, "S/MIME certificates not read"),
        }
    }
}

/// `None` where nobody has set up S/MIME.
fn smime_state(dir: Option<&Path>, stored: &[CertificateRow], now: i64) -> Option<Smime> {
    if dir.is_none() && stored.is_empty() {
        return None;
    }
    let mut state = Smime::default();
    let mut found: Vec<(String, Option<i64>)> = stored
        .iter()
        .map(|one| {
            let whose = format!("{} (added by {})", one.address, one.tenant_id);
            (whose, Some(one.expires_at))
        })
        .collect();
    match dir.map(|dir| currawong_dlp::encrypt::smime::survey(dir, now.max(0) as u64)) {
        None => {}
        Some(Ok(files)) => found.extend(files.into_iter().map(|(address, until)| {
            let until = until.ok();
            (
                address,
                until.map(|at| i64::try_from(at).unwrap_or(i64::MAX)),
            )
        })),
        Some(Err(err)) => {
            tracing::error!(?dir, %err, "S/MIME certificates not read");
            state.unreadable = true;
        }
    }
    for (address, until) in found {
        match until {
            Some(until) if until - now > EXPIRES_SOON => state.good += 1,
            Some(until) if until >= now => state.soon.push((address, until)),
            _ => state.unusable.push(address),
        }
    }
    state.soon.sort_by_key(|(_, until)| *until);
    Some(state)
}
