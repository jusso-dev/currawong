//! Threat intelligence in the daemon: one download task per `[[feeds]]`
//! entry, and what a match does to connections, messages and clicks.
//!
//! The reply to a refused sender and the page shown for a blocked click do
//! not name the feed or the indicator. CTIS and others share under terms that
//! forbid telling the attacker what is known; the log and the scan report
//! have the details.
use crate::{local_blocklist, supervise};
use currawong_core::{config::Config, Direction, ScanReport, ThreatIntelMatch};
use currawong_integrations::feeds::{self, FeedError, Imported, Importer, Indicators};
use currawong_scan::urls::{LocalBlocklist, Reputation, UrlReputation};
use currawong_smtp::checks::{CheckResult, ConnCtx, ConnectionCheck, RcptCtx};
use currawong_spool::Envelope;
use currawong_store::State;
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

#[async_trait::async_trait]
impl currawong_admin::state::FeedImport for ThreatIntel {
    async fn import(&self, name: &str) -> Result<usize, String> {
        match ThreatIntel::import(self, name).await {
            Some(Ok(done)) => Ok(done.indicators),
            Some(Err(err)) => Err(err.to_string()),
            None => Err("it is not configured".into()),
        }
    }
}

/// Matches kept on one report. More add nothing to the decision.
const MAX_MATCHES: usize = 50;

pub struct ThreatIntel {
    indicators: Arc<Indicators>,
    importers: Vec<Arc<Importer>>,
    /// Its `allow` lines win over every feed.
    local: LocalBlocklist,
    /// `reject_confidence` by feed.
    reject_at: HashMap<String, u8>,
}

impl ThreatIntel {
    /// Loads the indicators earlier imports stored, so they are in use before
    /// the first connection. `None` when no feed is configured.
    pub async fn open(cfg: &Config, state: &State) -> Result<Option<Arc<Self>>, String> {
        if cfg.feeds.is_empty() {
            return Ok(None);
        }
        let (indicators, importers) = feeds::open(cfg, state.db.clone(), now())
            .await
            .map_err(|err| format!("feeds: {err}"))?;
        Ok(Some(Arc::new(Self {
            indicators,
            importers: importers.into_iter().map(Arc::new).collect(),
            local: local_blocklist(cfg),
            reject_at: cfg
                .feeds
                .iter()
                .map(|feed| (feed.name.clone(), feed.reject_confidence))
                .collect(),
        })))
    }

    /// Start one supervised download task per feed. Call after the metrics
    /// recorder is installed.
    pub async fn spawn(&self, shutdown: &CancellationToken) {
        for importer in &self.importers {
            importer.publish(now()).await;
            let (importer, shutdown) = (Arc::clone(importer), shutdown.clone());
            tokio::spawn(async move {
                let task = format!("threat feed {}", importer.name());
                let run = || {
                    let importer = Arc::clone(&importer);
                    async move {
                        loop {
                            tokio::time::sleep(importer.next_due(now()).await).await;
                            // Logged, counted and stored by the importer.
                            let _ = importer.import(now()).await;
                        }
                    }
                };
                supervise(&task, shutdown, Duration::from_secs(5), run).await;
            });
        }
    }

    /// Download one feed now. `None` when there is no feed of that name.
    pub async fn import(&self, feed: &str) -> Option<Result<Imported, FeedError>> {
        let importer = self.importers.iter().find(|i| i.name() == feed)?;
        Some(importer.import(now()).await)
    }

    /// Links, attachments, archive members and, for inbound mail, the address
    /// it came from. Policy decides what a match means.
    pub async fn check_message(&self, env: &Envelope, report: &mut ScanReport) {
        let now = now();
        let mut found: Vec<ThreatIntelMatch> = Vec::new();
        for url in &report.urls {
            let hits = self.indicators.match_url(url, now);
            if !hits.is_empty() && !self.local.allows(url).await {
                found.extend(hits);
            }
        }
        for part in &report.parts {
            found.extend(self.indicators.match_sha256(&part.sha256, now));
        }
        if env.direction == Direction::Inbound && env.tenant_id.is_none() {
            found.extend(self.indicators.match_address(env.remote_ip, now));
        }
        for hit in found {
            if report.threat_intel.len() >= MAX_MATCHES {
                break;
            }
            if !report.threat_intel.contains(&hit) {
                tracing::info!(id = %env.id, feed = %hit.source, kind = hit.kind.as_str(), indicator = %hit.indicator, "threat intelligence match");
                report.threat_intel.push(hit);
            }
        }
    }
}

#[async_trait::async_trait]
impl ConnectionCheck for ThreatIntel {
    async fn on_connect(&self, ctx: &ConnCtx) -> CheckResult {
        let hits = self.indicators.match_address(ctx.ip, now());
        let strong = hits.iter().find(|hit| {
            self.reject_at
                .get(&hit.source)
                .is_some_and(|at| hit.confidence >= *at)
        });
        match strong {
            Some(hit) => {
                tracing::info!(ip = %ctx.ip, feed = %hit.source, confidence = hit.confidence, "connection refused by threat intelligence");
                CheckResult::Reject(format!(
                    "554 5.7.1 {} is blocked by local policy, contact the postmaster",
                    ctx.ip.to_canonical()
                ))
            }
            None => CheckResult::Pass,
        }
    }

    async fn on_rcpt(&self, _ctx: &RcptCtx) -> CheckResult {
        CheckResult::Pass
    }
}

/// The local list, then the feeds. A local `block` or `allow` line is the
/// operator's decision and settles it.
#[async_trait::async_trait]
impl UrlReputation for ThreatIntel {
    async fn check(&self, url: &str) -> Reputation {
        let local = self.local.check(url).await;
        if matches!(local, Reputation::Blocked { .. }) || self.local.allows(url).await {
            return local;
        }
        match self.indicators.match_url(url, now()).first() {
            Some(hit) => {
                tracing::info!(feed = %hit.source, kind = hit.kind.as_str(), indicator = %hit.indicator, "click blocked by threat intelligence");
                Reputation::Blocked {
                    reason: "it is on a threat intelligence list".into(),
                }
            }
            None => local,
        }
    }
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
