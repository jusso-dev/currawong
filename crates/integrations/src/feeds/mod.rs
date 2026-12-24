//! Threat intelligence feeds: TAXII 2.1 collections (ACSC CTIS) and plain or
//! CSV lists (URLhaus). See `docs/integrations/threat-feeds.md`.
//!
//! [`open`] loads what earlier imports stored and returns the lookup side,
//! [`Indicators`], and one [`Importer`] per feed for the daemon to run.
//! A feed can block mail, so what it says is limited: see
//! [`indicator::Guard`].
mod http;
pub mod indicator;
mod list;
pub mod pattern;
mod snapshot;
mod store;
mod taxii;

pub use indicator::{Guard, Indicator};
pub use snapshot::Indicators;
pub use store::{FeedStatus, FeedStore};

use currawong_core::config::{Config, FeedConfig, FeedKind};
use currawong_store::{StateDb, StoreError};
use ipnet::IpNet;
use rand::Rng;
use snapshot::Entry;
use std::{sync::Arc, time::Duration};

/// Indicators in use, by feed.
pub const INDICATORS: &str = "currawong_feed_indicators";
/// Unix time of the last import that worked, by feed.
pub const LAST_SUCCESS: &str = "currawong_feed_last_success_timestamp_seconds";
pub const FAILURES_TOTAL: &str = "currawong_feed_failures_total";
/// Entries the latest import left out, by feed and reason.
pub const SKIPPED: &str = "currawong_feed_skipped";

/// A server that never stops sending pages is broken or hostile.
const MAX_PAGES: usize = 10_000;
/// A failed import is tried again this soon, or after the feed's interval
/// when that is shorter.
const RETRY_SECS: i64 = 15 * 60;
/// Own domains in a feed that are named in the log, per import.
const MAX_NAMED: usize = 5;

#[derive(Debug, thiserror::Error)]
pub enum FeedError {
    #[error("{0}")]
    Config(String),
    #[error("download failed: {0}")]
    Transport(String),
    #[error("unexpected response: {0}")]
    Response(String),
    #[error("nothing usable in the list ({0})")]
    Empty(Skipped),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Entries an import left out, by reason.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Skipped {
    /// A STIX pattern that needs more than one value to match.
    pub unsupported: usize,
    pub malformed: usize,
    /// It would have matched the gateway's own domains.
    pub own_domain: usize,
    /// Private addresses, public suffixes and very common hosts.
    pub refused: usize,
    pub expired: usize,
    pub low_confidence: usize,
    pub over_limit: usize,
}

impl Skipped {
    fn refuse(&mut self, indicator: &Indicator, reason: indicator::Refused) {
        if reason != indicator::Refused::OwnDomain {
            self.refused += 1;
            return;
        }
        self.own_domain += 1;
        if self.own_domain <= MAX_NAMED {
            tracing::warn!(indicator = %indicator.value, "a threat feed lists one of our own domains, not used");
        }
    }

    fn reasons(&self) -> [(&'static str, usize); 7] {
        [
            ("unsupported", self.unsupported),
            ("malformed", self.malformed),
            ("own_domain", self.own_domain),
            ("refused", self.refused),
            ("expired", self.expired),
            ("low_confidence", self.low_confidence),
            ("over_limit", self.over_limit),
        ]
    }
}

impl std::fmt::Display for Skipped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut any = false;
        for (reason, count) in self.reasons().into_iter().filter(|(_, count)| *count > 0) {
            let comma = if any { ", " } else { "" };
            write!(f, "{comma}{count} {reason}")?;
            any = true;
        }
        if !any {
            f.write_str("none skipped")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imported {
    /// The feed's indicators in use after the import.
    pub indicators: usize,
    pub skipped: Skipped,
}

/// Checks the files every feed names, for `--check-config`.
pub fn check_files(feeds: &[FeedConfig]) -> Result<(), String> {
    for feed in feeds {
        http::check(feed).map_err(|err| format!("feed {}: {err}", feed.name))?;
    }
    Ok(())
}

/// Loads the stored indicators of every configured feed and forgets feeds
/// that are not configured any more.
pub async fn open(
    cfg: &Config,
    db: StateDb,
    now: i64,
) -> Result<(Arc<Indicators>, Vec<Importer>), FeedError> {
    let store = FeedStore::new(db)?;
    let names = cfg.feeds.iter().map(|feed| feed.name.clone()).collect();
    store.keep_only(names).await?;
    let on_premises = cfg
        .residency
        .allowed_cidrs
        .iter()
        .map(|cidr| {
            cidr.parse()
                .map_err(|err| FeedError::Config(format!("cidr {cidr}: {err}")))
        })
        .collect::<Result<Vec<IpNet>, _>>()?;
    let indicators = Arc::new(Indicators::default());
    let mut importers = Vec::new();
    for feed in &cfg.feeds {
        let importer = Importer {
            cfg: feed.clone(),
            on_premises: on_premises.clone(),
            gateway: cfg.clone(),
            store: store.clone(),
            indicators: Arc::clone(&indicators),
            running: tokio::sync::Mutex::new(()),
        };
        importer.reload(now).await?;
        importers.push(importer);
    }
    Ok((indicators, importers))
}

/// Downloads one feed.
pub struct Importer {
    cfg: FeedConfig,
    on_premises: Vec<IpNet>,
    gateway: Config,
    store: FeedStore,
    indicators: Arc<Indicators>,
    /// Two imports of one feed would undo each other's work.
    running: tokio::sync::Mutex<()>,
}

impl Importer {
    pub fn name(&self) -> &str {
        &self.cfg.name
    }

    /// Made for each use: the admin UI can add domains while running.
    fn guard(&self) -> Guard {
        Guard::from_config(&self.gateway)
    }

    /// Download the feed and start using what it lists. A failure is logged,
    /// counted and stored, and the indicators already there stay in use until
    /// they expire. `now` is Unix time.
    pub async fn import(&self, now: i64) -> Result<Imported, FeedError> {
        let _running = self.running.lock().await;
        let mut skipped = Skipped::default();
        let fetched = match self.cfg.kind {
            FeedKind::Taxii => self.import_collection(now, &mut skipped).await,
            FeedKind::Plain => self.import_list(None, now, &mut skipped).await,
            FeedKind::Csv => {
                let column = Some(self.cfg.column);
                self.import_list(column, now, &mut skipped).await
            }
        };
        // Also after a failure: pages that arrived before it count.
        let result = match (fetched, self.reload(now).await) {
            (Err(err), _) | (Ok(()), Err(err)) => Err(err),
            (Ok(()), Ok(())) => Ok(Imported {
                indicators: self.indicators.count(self.name(), now),
                skipped: skipped.clone(),
            }),
        };
        let error = result.as_ref().err().map(FeedError::to_string);
        if let Err(err) = self.store.finished(self.name(), now, error).await {
            tracing::error!(feed = self.name(), %err, "feed status not stored");
        }
        let label = self.cfg.name.clone();
        match &result {
            Ok(done) => {
                tracing::info!(feed = %label, indicators = done.indicators, %skipped, "threat feed imported");
                metrics::gauge!(LAST_SUCCESS, "feed" => label.clone()).set(now as f64);
                for (reason, count) in skipped.reasons() {
                    metrics::gauge!(SKIPPED, "feed" => label.clone(), "reason" => reason)
                        .set(count as f64);
                }
            }
            Err(err) => {
                tracing::error!(feed = %label, %err, "threat feed not imported, keeping its earlier indicators until they expire");
                metrics::counter!(FAILURES_TOTAL, "feed" => label.clone()).increment(1);
            }
        }
        self.publish_count(now);
        result
    }

    /// How long to wait before the next import. Counted from the last attempt
    /// even across restarts, so a crash loop does not hammer the publisher,
    /// and spread out so that gateways do not all ask at once.
    pub async fn next_due(&self, now: i64) -> Duration {
        let interval = (self.cfg.interval_minutes * 60) as i64;
        let last = match self.store.last_run(self.name()).await {
            Ok(last) => last.unwrap_or_default(),
            Err(err) => {
                tracing::error!(feed = self.name(), %err, "feed status not read");
                return Duration::from_secs(RETRY_SECS as u64);
            }
        };
        let every = if last.failed {
            interval.min(RETRY_SECS)
        } else {
            interval
        };
        let wait = last
            .attempt
            .map_or(0, |at| (at + every - now).clamp(0, every));
        let spread = if wait == 0 { 10 } else { interval / 10 };
        let wait = wait + rand::thread_rng().gen_range(0..=spread);
        Duration::from_secs(wait.unsigned_abs())
    }

    /// Sets the gauges from stored state, so they are right before the first
    /// import. Call once the metrics recorder is installed.
    pub async fn publish(&self, now: i64) {
        self.publish_count(now);
        let label = self.cfg.name.clone();
        metrics::counter!(FAILURES_TOTAL, "feed" => label.clone()).increment(0);
        let last = self.store.last_run(self.name()).await;
        if let Some(at) = last.ok().flatten().and_then(|last| last.success) {
            metrics::gauge!(LAST_SUCCESS, "feed" => label).set(at as f64);
        }
    }

    fn publish_count(&self, now: i64) {
        let count = self.indicators.count(self.name(), now);
        metrics::gauge!(INDICATORS, "feed" => self.cfg.name.clone()).set(count as f64);
    }

    async fn reload(&self, now: i64) -> Result<(), FeedError> {
        self.store.delete_expired(self.name(), now).await?;
        let source = self.store.load(self.name(), &self.guard(), now).await?;
        self.indicators.set(source);
        Ok(())
    }

    fn lifetime(&self) -> i64 {
        (self.cfg.lifetime_days * 86_400) as i64
    }

    /// A list is complete each time: what it no longer has is dropped.
    async fn import_list(
        &self,
        column: Option<usize>,
        now: i64,
        skipped: &mut Skipped,
    ) -> Result<(), FeedError> {
        let client = http::Client::open(&self.cfg, &self.on_premises).await?;
        let accept = "text/csv, text/plain, */*;q=0.1";
        let response = client.get(client.url.clone(), accept).await?;
        let (guard, max) = (self.guard(), self.cfg.max_entries);
        let found = parse(skipped, move |skipped| {
            list::read(&response.body, column, &guard, max, skipped)
        })
        .await?;
        if found.is_empty() {
            return Err(FeedError::Empty(skipped.clone()));
        }
        let entry = Entry {
            valid_from: 0,
            expires_at: now + self.lifetime(),
            confidence: self.cfg.confidence,
        };
        Ok(self.store.replace(self.name(), found, entry, now).await?)
    }

    /// Every page added since the last complete import. No new objects is
    /// normal here and counts as a success.
    async fn import_collection(&self, now: i64, skipped: &mut Skipped) -> Result<(), FeedError> {
        let client = http::Client::open(&self.cfg, &self.on_premises).await?;
        let settings = self.settings();
        let mut after = self.store.cursor(self.name(), &settings).await?;
        let mut next: Option<String> = None;
        let rules = taxii::Rules {
            guard: Arc::new(self.guard()),
            now,
            lifetime: self.lifetime(),
            confidence: self.cfg.confidence,
            min_confidence: self.cfg.min_confidence,
        };
        let mut last_added = None;
        for _ in 0..MAX_PAGES {
            let mut url = client.url.clone();
            {
                let mut query = url.query_pairs_mut();
                query.append_pair("match[type]", "indicator");
                if let Some(after) = &after {
                    query.append_pair("added_after", after);
                }
                if let Some(next) = &next {
                    query.append_pair("next", next);
                }
            }
            let response = client.get(url, taxii::MEDIA_TYPE).await?;
            let added = response
                .headers
                .get(taxii::ADDED_LAST)
                .and_then(|value| value.to_str().ok())
                // A date in the future would hide everything until then.
                .filter(|text| {
                    taxii::parse_time(text).is_some_and(|at| at.unix_timestamp() <= now + 86_400)
                })
                .map(str::to_string);
            let rules = rules.clone();
            let page = parse(skipped, move |skipped| {
                taxii::read_page(&response.body, &rules, skipped)
            })
            .await?;
            let max = self.cfg.max_entries;
            skipped.over_limit += self
                .store
                .apply(self.name(), page.updates, max, now)
                .await?;
            last_added = added.clone().or(last_added);
            if !page.more {
                if let Some(cursor) = last_added {
                    self.store
                        .set_cursor(self.name(), &settings, cursor)
                        .await?;
                }
                return Ok(());
            }
            match page.next {
                Some(token) if next.as_ref() != Some(&token) => next = Some(token),
                Some(_) => {
                    return Err(FeedError::Response(
                        "the server sent the same page twice".into(),
                    ))
                }
                None if added.is_some() && added != after => {
                    after = added;
                    next = None;
                }
                None => {
                    return Err(FeedError::Response(
                        "more objects are waiting, but the server did not say how to get them"
                            .into(),
                    ))
                }
            }
        }
        Err(FeedError::Response(format!("more than {MAX_PAGES} pages")))
    }

    /// Settings that decide which objects are kept. When they change, the
    /// collection is read from the start again.
    fn settings(&self) -> String {
        let cfg = &self.cfg;
        format!(
            "{} {} {} {} {} {}",
            cfg.url,
            cfg.collection.as_deref().unwrap_or("-"),
            cfg.confidence,
            cfg.min_confidence,
            cfg.lifetime_days,
            cfg.max_entries
        )
    }
}

/// Runs a parser off the async workers, which also serve SMTP: a full
/// download takes a while to read.
async fn parse<T: Send + 'static>(
    skipped: &mut Skipped,
    read: impl FnOnce(&mut Skipped) -> Result<T, FeedError> + Send + 'static,
) -> Result<T, FeedError> {
    let mut counts = skipped.clone();
    let (result, counts) = tokio::task::spawn_blocking(move || {
        let result = read(&mut counts);
        (result, counts)
    })
    .await
    .map_err(|err| FeedError::Response(format!("could not be read: {err}")))?;
    *skipped = counts;
    result
}

/// Fuzz entry points: arbitrary bytes from a feed must never panic.
pub mod fuzz {
    use super::*;

    pub fn stix_pattern(data: &[u8]) {
        let text = String::from_utf8_lossy(data);
        for indicator in pattern::parse(&text).into_iter().flatten() {
            let _ = guard().check(&indicator);
        }
        let rules = taxii::Rules {
            guard: Arc::new(guard()),
            now: 0,
            lifetime: 60,
            confidence: 50,
            min_confidence: 0,
        };
        let _ = taxii::read_page(data, &rules, &mut Skipped::default());
    }

    pub fn feed_list(data: &[u8]) {
        for column in [None, Some(1), Some(3)] {
            let _ = list::read(data, column, &guard(), 1000, &mut Skipped::default());
        }
        let link = String::from_utf8_lossy(data);
        let _ = Indicators::default().match_url(&link, 0);
    }

    fn guard() -> Guard {
        Guard::new(["example.test".into()])
    }
}

#[cfg(test)]
mod tests;
