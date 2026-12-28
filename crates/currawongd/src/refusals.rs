//! Writes down the mail that the SMTP listeners turn away, a few seconds at a
//! time, so that neither a session nor the message log waits for it.
//!
//! What is written is limited, since anyone can cause it: see [`Batch`]. The
//! log file has a line for each refusal whatever happens here.
use currawong_core::config::Config;
use currawong_core::telemetry::REFUSALS_NOT_KEPT_TOTAL;
use currawong_smtp::{checks::Refusal, relay::ip_key};
use currawong_store::{NewRefusal, State};
use std::{
    collections::{hash_map::RandomState, HashMap, HashSet},
    hash::BuildHasher,
    sync::Arc,
    time::Duration,
};
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Refusals on their way here. More at once are not kept.
pub const QUEUE: usize = 4096;
const FLUSH: Duration = Duration::from_secs(5);
/// Different refusals written in an hour: for the mail of our own tenants, of
/// one of them, for everything else, and for one server.
const OURS_PER_HOUR: usize = 20_000;
const TENANT_PER_HOUR: usize = 2_000;
const OTHERS_PER_HOUR: usize = 5_000;
const SERVER_PER_HOUR: usize = 200;

pub async fn record(
    cfg: Arc<Config>,
    state: State,
    mut refused: mpsc::Receiver<Refusal>,
    shutdown: CancellationToken,
) {
    let mut batch = Batch::default();
    let mut tick = tokio::time::interval(FLUSH);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let stop = tokio::select! {
            _ = shutdown.cancelled() => true,
            Some(refusal) = refused.recv() => {
                batch.add(&cfg, refusal, OffsetDateTime::now_utc().unix_timestamp());
                continue;
            }
            _ = tick.tick() => false,
        };
        if stop {
            while let Ok(refusal) = refused.try_recv() {
                batch.add(&cfg, refusal, OffsetDateTime::now_utc().unix_timestamp());
            }
        }
        let rows = batch.take();
        if !rows.is_empty() {
            let log = state.refusals.clone();
            match tokio::task::spawn_blocking(move || log.record(&rows)).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => tracing::error!(%err, "refused mail not recorded"),
                Err(err) => tracing::error!(%err, "refused mail not recorded"),
            }
        }
        if stop {
            return;
        }
    }
}

type Key = (Option<String>, String, String, String, String);

/// Refusals not written yet, and what was let through this hour.
#[derive(Default)]
struct Batch {
    rows: HashMap<Key, NewRefusal>,
    hour: Hour,
}

#[derive(Default)]
struct Hour {
    number: i64,
    /// Hashes of the refusals let through. Another of the same costs nothing.
    known: HashSet<u64>,
    hasher: RandomState,
    others: usize,
    /// By tenant, and by server: an IPv6 /64 is one.
    tenants: HashMap<String, usize>,
    servers: HashMap<String, usize>,
    /// The limits that were reached, each said once.
    told: HashSet<&'static str>,
}

impl Hour {
    /// Whether to keep it. Every map here grows only with what is kept.
    fn admit(&mut self, key: &Key, refusal: &Refusal) -> bool {
        let hash = self.hasher.hash_one(key);
        if self.known.contains(&hash) {
            return true;
        }
        let server = ip_key(refusal.ip);
        let of = |map: &HashMap<String, usize>, name: &str| map.get(name).copied().unwrap_or(0);
        let reached = match &key.0 {
            _ if of(&self.servers, &server) >= SERVER_PER_HOUR => Some("one server"),
            Some(tenant) if of(&self.tenants, tenant) >= TENANT_PER_HOUR => Some("one tenant"),
            Some(_) if self.known.len() - self.others >= OURS_PER_HOUR => Some("all tenants"),
            None if self.others >= OTHERS_PER_HOUR => Some("mail of no tenant"),
            _ => None,
        };
        if let Some(limit) = reached {
            metrics::counter!(REFUSALS_NOT_KEPT_TOTAL).increment(1);
            if self.told.insert(limit) {
                tracing::warn!(
                    limit, ip = %refusal.ip, tenant = ?key.0,
                    "more refused mail this hour than is kept, the rest is in the log only"
                );
            }
            return false;
        }
        self.known.insert(hash);
        *self.servers.entry(server).or_default() += 1;
        match &key.0 {
            Some(tenant) => *self.tenants.entry(tenant.clone()).or_default() += 1,
            None => self.others += 1,
        }
        true
    }
}

impl Batch {
    fn add(&mut self, cfg: &Config, refusal: Refusal, now: i64) {
        if self.hour.number != now / 3600 {
            self.hour = Hour {
                number: now / 3600,
                ..Hour::default()
            };
        }
        let live = cfg.live();
        let nobody = [String::new()];
        let recipients = match refusal.recipients.is_empty() {
            true => &nobody[..],
            false => &refusal.recipients,
        };
        for recipient in recipients {
            let owner = || {
                let (_, domain) = recipient.rsplit_once('@')?;
                live.owner(domain)
            };
            let key = (
                refusal.tenant_id.clone().or_else(owner),
                refusal.ip.to_string(),
                refusal.mail_from.clone(),
                recipient.clone(),
                refusal.reply.clone(),
            );
            if let Some(row) = self.rows.get_mut(&key) {
                row.times += 1;
                row.last_at = now;
            } else if self.hour.admit(&key, &refusal) {
                let row = NewRefusal {
                    tenant_id: key.0.clone(),
                    ip: key.1.clone(),
                    helo: refusal.helo.clone(),
                    mail_from: key.2.clone(),
                    recipient: key.3.clone(),
                    reply: key.4.clone(),
                    times: 1,
                    first_at: now,
                    last_at: now,
                };
                self.rows.insert(key, row);
            }
        }
    }

    fn take(&mut self) -> Vec<NewRefusal> {
        self.rows.drain().map(|(_, row)| row).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use currawong_core::config::TenantConfig;

    fn refusal(ip: &str, from: &str, to: &[&str]) -> Refusal {
        Refusal {
            ip: ip.parse().unwrap(),
            helo: "mail.outside.example".into(),
            mail_from: from.into(),
            recipients: to.iter().map(|to| to.to_string()).collect(),
            reply: "550 5.7.1 no".into(),
            tenant_id: None,
        }
    }

    fn config() -> Config {
        let tenant: TenantConfig = serde_json::from_value(
            serde_json::json!({"id": "acme", "domains": ["acme.example"], "trusted_cidrs": []}),
        )
        .unwrap();
        let mut cfg = Config::default();
        cfg.relay.tenants = vec![tenant];
        cfg
    }

    #[test]
    fn a_refusal_belongs_to_the_tenant_whose_mail_it_was() {
        let (cfg, mut batch) = (config(), Batch::default());
        let to = ["sam@ACME.example", "x@elsewhere.example"];
        batch.add(&cfg, refusal("192.0.2.1", "a@b.example", &to), 10);
        batch.add(&cfg, refusal("192.0.2.1", "a@b.example", &to[..1]), 12);
        batch.add(&cfg, refusal("192.0.2.2", "", &[]), 13);
        let own = Refusal {
            tenant_id: Some("acme".into()),
            ..refusal("192.0.2.3", "a@b.example", &to[1..])
        };
        batch.add(&cfg, own, 14);
        let mut rows = batch.take();
        rows.sort_by(|a, b| (&a.ip, &a.recipient).cmp(&(&b.ip, &b.recipient)));
        let seen: Vec<_> = rows
            .iter()
            .map(|r| (r.tenant_id.as_deref(), r.recipient.as_str(), r.times))
            .collect();
        assert_eq!(
            seen,
            [
                (Some("acme"), "sam@ACME.example", 2),
                (None, "x@elsewhere.example", 1),
                (None, "", 1),
                (Some("acme"), "x@elsewhere.example", 1),
            ]
        );
        assert!(batch.take().is_empty());
    }

    #[test]
    fn a_flood_does_not_crowd_out_our_own_mail() {
        let (cfg, mut batch) = (config(), Batch::default());
        for n in 0..SERVER_PER_HOUR + 50 {
            let from = format!("s{n}@spam.example");
            batch.add(&cfg, refusal("192.0.2.1", &from, &["x@acme.example"]), 10);
        }
        assert_eq!(batch.take().len(), SERVER_PER_HOUR);
        for n in 0..OTHERS_PER_HOUR + 50 {
            let ip = format!("10.0.{}.{}", n / 250, n % 250);
            batch.add(&cfg, refusal(&ip, "", &[]), 20);
        }
        let ours = refusal("192.0.2.9", "a@b.example", &["sam@acme.example"]);
        batch.add(&cfg, ours, 30);
        let rows = batch.take();
        assert_eq!(rows.len(), OTHERS_PER_HOUR + 1);
        assert!(rows.iter().any(|row| row.recipient == "sam@acme.example"));
        // A device that goes on trying is counted, however often it does.
        let device = || refusal("192.0.2.50", "a@b.example", &["sam@acme.example"]);
        for _ in 0..SERVER_PER_HOUR * 2 {
            batch.add(&cfg, device(), 40);
            assert_eq!(batch.take().len(), 1);
        }
        // Addresses of one IPv6 network are one server.
        for n in 0..SERVER_PER_HOUR + 50 {
            let (ip, from) = (format!("2001:db8::{n:x}"), format!("v{n}@b.example"));
            batch.add(&cfg, refusal(&ip, &from, &["sam@acme.example"]), 50);
        }
        assert_eq!(batch.take().len(), SERVER_PER_HOUR);
        // One tenant under attack leaves room for the others.
        for n in 0..TENANT_PER_HOUR + 50 {
            let ip = format!("10.1.{}.{}", n / 250, n % 250);
            batch.add(&cfg, refusal(&ip, "a@b.example", &["sam@acme.example"]), 60);
        }
        assert!(batch.take().len() < TENANT_PER_HOUR);
        let other = Refusal {
            tenant_id: Some("globex".into()),
            ..refusal("192.0.2.77", "a@b.example", &["pat@globex.example"])
        };
        batch.add(&cfg, other, 70);
        assert_eq!(batch.take().len(), 1);
        // The next hour starts afresh.
        batch.add(&cfg, refusal("192.0.2.1", "z@b.example", &[]), 3700);
        assert_eq!(batch.take().len(), 1);
    }

    #[tokio::test]
    async fn what_is_on_its_way_is_written_before_the_gateway_stops() {
        let state = State::in_memory().unwrap();
        let (refused, turned_away) = mpsc::channel(QUEUE);
        let own = refusal("192.0.2.1", "a@b.example", &["sam@acme.example"]);
        refused.send(own).await.unwrap();
        let stop = CancellationToken::new();
        stop.cancel();
        record(Arc::new(config()), state.clone(), turned_away, stop).await;
        let seen = state
            .refusals
            .list(&currawong_store::Scope::tenant("acme"), &Default::default())
            .unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].reply, "550 5.7.1 no");
    }
}
