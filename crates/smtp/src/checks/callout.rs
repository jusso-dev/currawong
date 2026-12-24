//! Recipient callout: ask the domain's own Exchange server whether an address
//! exists, for organisations that give Currawong no recipient list.
//!
//! The next hop is the customer's server and the question comes from the
//! internet, so an attacker guessing addresses must not reach it at full
//! speed. Answers are cached, probes per domain are limited in rate and
//! number, and a server that stops answering is left alone for a minute.
//! Whenever the answer is not a clear "no such recipient" the address is
//! accepted: a callout failure must not refuse mail.
use super::{RecipientVerdict, RecipientVerifier};
use crate::{
    command::domain_of,
    delivery::{client, client::HostFailure, HostRotation},
    exchange_health::is_unknown_recipient,
    exchange_probe::{mail_from_null, rcpt_to, Prober, Trace},
};
use async_trait::async_trait;
use currawong_core::config::{normalise_domain, Config, DomainRoute, MailboxPlatform};
use governor::{DefaultDirectRateLimiter, Quota, RateLimiter};
use std::{
    collections::{HashMap, VecDeque},
    num::NonZeroU32,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::Semaphore, time::Instant};

/// Addresses remembered per domain, of each kind. Known and unknown ones are
/// kept apart so guesses cannot push out real addresses.
const MAX_CACHED: usize = 10_000;
/// How long `RCPT TO` waits for a free probe, and then for the answer.
/// Exchange delays each refusal by 5 seconds unless told otherwise.
const WAIT_FOR_SLOT: Duration = Duration::from_secs(5);
const PROBE_LIMIT: Duration = Duration::from_secs(15);
/// No probes for this long after every server failed.
const PAUSE: Duration = Duration::from_secs(60);
/// How long a server's habit of accepting, or not accepting, every address
/// is remembered.
const HABIT_FOR: Duration = Duration::from_secs(3600);

/// Addresses that expire in the order they were added.
struct Recent {
    ttl: Duration,
    added: HashMap<String, Instant>,
    order: VecDeque<String>,
}

impl Recent {
    fn new(ttl_secs: u64) -> Self {
        Self {
            ttl: Duration::from_secs(ttl_secs),
            added: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn contains(&self, address: &str) -> bool {
        self.added
            .get(address)
            .is_some_and(|at| at.elapsed() < self.ttl)
    }

    fn add(&mut self, address: &str) {
        while let Some(oldest) = self.order.front() {
            if self.contains(oldest) && self.order.len() < MAX_CACHED {
                break;
            }
            if let Some(oldest) = self.order.pop_front() {
                self.added.remove(&oldest);
            }
        }
        if self
            .added
            .insert(address.to_string(), Instant::now())
            .is_none()
        {
            self.order.push_back(address.to_string());
        }
    }
}

struct Memory {
    exists: Recent,
    missing: Recent,
    /// Whether the server accepted a made-up address, and when it was asked.
    accepts_all: Option<(bool, Instant)>,
    paused_at: Option<Instant>,
}

struct Domain {
    route: DomainRoute,
    memory: Mutex<Memory>,
    slots: Semaphore,
    rate: DefaultDirectRateLimiter,
}

/// `exchange.callout`. Plugs into the check stack after the directory.
pub struct CalloutVerifier {
    prober: Arc<Prober>,
    domains: HashMap<String, Domain>,
    hosts: HostRotation,
}

impl CalloutVerifier {
    /// `None` when `exchange.callout.domains` is empty.
    pub fn from_config(cfg: &Config, prober: Arc<Prober>) -> Option<Self> {
        let callout = &cfg.exchange.callout;
        let per_minute = NonZeroU32::new(callout.per_minute).unwrap_or(NonZeroU32::MIN);
        let domains: HashMap<String, Domain> = callout
            .domains
            .iter()
            .filter_map(|domain| {
                let route = cfg.domains.route_for(domain)?.clone();
                let domain = Domain {
                    route,
                    memory: Mutex::new(Memory {
                        exists: Recent::new(callout.cache_secs),
                        missing: Recent::new(callout.negative_cache_secs),
                        accepts_all: None,
                        paused_at: None,
                    }),
                    slots: Semaphore::new(callout.max_concurrent),
                    rate: RateLimiter::direct(Quota::per_minute(per_minute)),
                };
                Some((normalise_domain(&domain.route.domain), domain))
            })
            .collect();
        (!domains.is_empty()).then(|| Self {
            prober,
            domains,
            hosts: HostRotation::default(),
        })
    }

    async fn ask(&self, domain: &Domain, address: &str) -> RecipientVerdict {
        if let Some(verdict) = domain.remembered(address) {
            return verdict;
        }
        let Ok(Ok(_slot)) = tokio::time::timeout(WAIT_FOR_SLOT, domain.slots.acquire()).await
        else {
            tracing::debug!(domain = %domain.route.domain, "callout busy, address accepted unverified");
            return RecipientVerdict::NoOpinion;
        };
        // Another session may have asked the same thing while this one waited.
        if let Some(verdict) = domain.remembered(address) {
            return verdict;
        }
        if domain.rate.check().is_err() {
            tracing::debug!(domain = %domain.route.domain, "callout rate limit, address accepted unverified");
            return RecipientVerdict::NoOpinion;
        }
        let answer = tokio::time::timeout(PROBE_LIMIT, self.probe(domain, address)).await;
        let mut memory = domain.memory();
        match answer {
            Ok(Some(verdict)) => {
                memory.paused_at = None;
                match verdict {
                    RecipientVerdict::Exists => memory.exists.add(address),
                    RecipientVerdict::DoesNotExist => {
                        memory.missing.add(address);
                        // It just told one address from another.
                        memory.accepts_all = Some((false, Instant::now()));
                    }
                    RecipientVerdict::NoOpinion => {}
                }
                verdict
            }
            Ok(None) | Err(_) => {
                tracing::warn!(domain = %domain.route.domain, "no Exchange server answered a recipient callout; accepting unverified addresses for a minute");
                memory.paused_at = Some(Instant::now());
                RecipientVerdict::NoOpinion
            }
        }
    }

    /// Ask each server until one answers. `None` when none did.
    async fn probe(&self, domain: &Domain, address: &str) -> Option<RecipientVerdict> {
        let hosts = domain
            .route
            .platform
            .as_ref()
            .map(MailboxPlatform::delivery_hosts)
            .unwrap_or_default();
        let hosts = self
            .hosts
            .order(&domain.route.domain, hosts.iter().collect(), |host| {
                host.to_string()
            });
        for host in hosts {
            let asked = self.ask_host(domain, host, address).await;
            self.hosts.record(host, asked.is_ok());
            match asked {
                Ok(verdict) => return Some(verdict),
                Err(failure) => {
                    tracing::debug!(%host, detail = %failure.detail, "recipient callout failed")
                }
            }
        }
        None
    }

    async fn ask_host(
        &self,
        domain: &Domain,
        host: &str,
        address: &str,
    ) -> Result<RecipientVerdict, HostFailure> {
        let mut trace = Trace::default();
        let mut conn = self.prober.session(&domain.route, host, &mut trace).await?;
        let mail = mail_from_null(&mut conn).await?;
        client::expect_2xx(&mail, "MAIL FROM")?;
        let reply = rcpt_to(&mut conn, address).await?;
        let verdict = if is_unknown_recipient(&reply.detail()) {
            RecipientVerdict::DoesNotExist
        } else if reply.code >= 300 {
            // Busy, or refusing for a reason that is not about the address.
            RecipientVerdict::NoOpinion
        } else if self.accepts_all(domain, &mut conn).await? {
            RecipientVerdict::NoOpinion
        } else {
            RecipientVerdict::Exists
        };
        client::quit(&mut conn).await;
        Ok(verdict)
    }

    /// Does the server also accept an address nobody could have? A Mailbox
    /// server does by default: it checks recipients only after `DATA`.
    async fn accepts_all(
        &self,
        domain: &Domain,
        conn: &mut crate::exchange_probe::Session,
    ) -> Result<bool, HostFailure> {
        if let Some(known) = domain.memory().habit() {
            return Ok(known);
        }
        let made_up = format!(
            "currawong-check-{:016x}@{}",
            rand::random::<u64>(),
            domain.route.domain
        );
        let reply = rcpt_to(conn, &made_up).await?;
        let accepts = reply.code < 300;
        if accepts {
            tracing::warn!(domain = %domain.route.domain, "Exchange accepts every recipient at RCPT TO, so callout cannot tell who exists; import a recipient list instead");
        }
        // A temporary refusal settles nothing: ask again next time.
        if accepts || is_unknown_recipient(&reply.detail()) {
            domain.memory().accepts_all = Some((accepts, Instant::now()));
        }
        Ok(accepts)
    }
}

impl Domain {
    fn memory(&self) -> std::sync::MutexGuard<'_, Memory> {
        self.memory.lock().unwrap_or_else(|err| err.into_inner())
    }

    fn remembered(&self, address: &str) -> Option<RecipientVerdict> {
        let memory = self.memory();
        if memory.exists.contains(address) {
            return Some(RecipientVerdict::Exists);
        }
        if memory.missing.contains(address) {
            return Some(RecipientVerdict::DoesNotExist);
        }
        let paused = memory.paused_at.is_some_and(|at| at.elapsed() < PAUSE);
        (paused || memory.habit() == Some(true)).then_some(RecipientVerdict::NoOpinion)
    }
}

impl Memory {
    fn habit(&self) -> Option<bool> {
        self.accepts_all
            .filter(|(_, at)| at.elapsed() < HABIT_FOR)
            .map(|(accepts, _)| accepts)
    }
}

#[async_trait]
impl RecipientVerifier for CalloutVerifier {
    async fn verify(&self, address: &str) -> RecipientVerdict {
        let address = address.to_lowercase();
        let Some(domain) = domain_of(&address)
            .and_then(|domain| self.domains.get(normalise_domain(domain).as_str()))
        else {
            return RecipientVerdict::NoOpinion;
        };
        if address.starts_with("postmaster@") {
            // RFC 5321 section 4.5.1: always accepted.
            return RecipientVerdict::Exists;
        }
        if !client::valid_path(&address) {
            return RecipientVerdict::NoOpinion;
        }
        self.ask(domain, &address).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn remembered_addresses_expire_and_never_exceed_the_bound() {
        let mut recent = Recent::new(60);
        recent.add("first@a.example");
        tokio::time::advance(Duration::from_secs(30)).await;
        for n in 0..MAX_CACHED {
            recent.add(&format!("{n}@a.example"));
        }
        assert_eq!(recent.added.len(), MAX_CACHED);
        assert_eq!(recent.order.len(), MAX_CACHED);
        assert!(!recent.contains("first@a.example"), "the oldest goes first");
        assert!(recent.contains("0@a.example"));
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(!recent.contains("0@a.example"));
        recent.add("new@a.example");
        assert_eq!(recent.added.len(), 1, "expired entries are dropped");
    }
}
