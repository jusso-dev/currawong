//! Outbound delivery, retries and DSNs. TLS precedence for MX delivery is
//! DANE, then MTA-STS, then opportunistic STARTTLS.
pub mod client;
pub mod dane;
mod dsn;
mod exchange;
mod hybrid;
pub mod mta_sts;
pub mod outbound_tls;
pub mod pin;
mod rotation;
pub mod route;

use crate::{dns::DnsLookup, tlsrpt::TlsRpt};
pub use dsn::{build_dsn, status_code};
pub use exchange::check_exchange_tls;
pub(crate) use exchange::{record, ExchangeTlsCache, ExchangeTlsFiles};
pub use hybrid::MailboxLocator;
pub use outbound_tls::OutboundTls;
pub(crate) use rotation::HostRotation;
pub use route::{resolve_route, RouteError};

use crate::tlsrpt::{PolicyDetails, PolicyType, ResultType};
use client::{HostFailure, Sent, Starttls, Transaction};
use currawong_core::{
    config::{Config, MailboxPlatform},
    telemetry::DELIVERY_OUTCOMES_TOTAL,
    MessageId, TlsRequirement,
};
use currawong_spool::{next_retry, Envelope, RcptStatus, Spool, SpoolError, SpoolState};
use futures::FutureExt;
use mta_sts::{Discovery, HttpsFetcher, Mode, MtaSts};
use route::{valid_domain, Hop};
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::SocketAddr,
    panic::AssertUnwindSafe,
    sync::{Arc, Mutex},
    time::Duration,
};
use time::OffsetDateTime;
use tokio::{sync::Semaphore, time::Instant};

/// Wall-clock bound on one `deliver` call, across all its domains.
pub const DELIVER_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// DSNs per hour to one sender address, and to one sender domain.
const DSN_PER_SENDER: u32 = 10;
const DSN_PER_DOMAIN: u32 = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryOutcome {
    Delivered,
    TempFail(String),
    PermFail(String),
}

#[derive(Clone)]
pub struct TokioClock {
    start_instant: Instant,
    start_wall: OffsetDateTime,
}

impl TokioClock {
    pub fn new() -> Self {
        Self {
            start_instant: Instant::now(),
            start_wall: OffsetDateTime::now_utc(),
        }
    }

    pub fn now(&self) -> OffsetDateTime {
        let elapsed = self.start_instant.elapsed();
        self.start_wall + time::Duration::try_from(elapsed).unwrap_or(time::Duration::ZERO)
    }
}

impl Default for TokioClock {
    fn default() -> Self {
        Self::new()
    }
}

/// Recipient states kept in `Envelope::rcpt_status`.
const PENDING: &str = "pending";
const TEMP: &str = "temp";
const PERM: &str = "perm";
const BOUNCED: &str = "bounced";
const DELIVERED: &str = "delivered";
/// Held instead of sent, because the verdict changed while it was queued.
const RECALLED: &str = "recalled";

/// Told about each recipient's delivery result, once it is on disk.
pub trait DeliveryObserver: Send + Sync {
    /// `status` is `delivered`, `temp`, `perm`, `bounced` or `recalled`.
    fn delivery(&self, env: &Envelope, recipient: &str, status: &str, detail: &str);
}

/// Asked just before a message is sent, in case its verdict changed while it
/// was queued.
#[async_trait::async_trait]
pub trait RecallCheck: Send + Sync {
    /// Hold the message for whichever of `recipients` must not get it now,
    /// and return them. They are not sent to and nobody is told. An error
    /// leaves the whole message for the next pass.
    async fn recall(
        &self,
        env: &Envelope,
        body: &[u8],
        recipients: &[String],
    ) -> Result<Vec<String>, String>;
}

pub struct Deliverer<D: DnsLookup> {
    pub spool: Arc<Spool>,
    pub cfg: Arc<Config>,
    pub dns: Arc<D>,
    pub clock: TokioClock,
    /// Port for MX-routed hops. Always 25 outside tests.
    pub mx_port: u16,
    /// Trust roots for STARTTLS and HTTPS.
    pub tls: OutboundTls,
    /// `None` when `delivery.mta_sts` is off.
    pub mta_sts: Option<Arc<MtaSts>>,
    /// `None` when `delivery.tls_rpt.enabled` is off.
    pub tlsrpt: Option<Arc<TlsRpt>>,
    /// For TLS-RPT uploads to `https:` report addresses.
    pub http: Option<reqwest::Client>,
    /// One semaphore per recipient domain (`delivery.max_per_destination`).
    destinations: dashmap::DashMap<String, Arc<Semaphore>>,
    /// How much of large messages may be in memory at once, in KiB.
    large: Semaphore,
    /// Messages that no server of a domain took, by domain. The next message
    /// that gets there shows that it is back.
    stranded: dashmap::DashMap<String, Vec<MessageId>>,
    /// Stranded messages whose domain answers again.
    freed: std::sync::Mutex<Vec<MessageId>>,
    /// Being delivered, or waiting for a turn.
    in_flight: dashmap::DashSet<String>,
    /// One semaphore per tenant (`delivery.max_per_tenant`).
    tenants: dashmap::DashMap<String, Arc<Semaphore>>,
    /// `delivery.max_concurrent`.
    slots: Semaphore,
    /// DSNs sent this hour, per sender address and per sender domain.
    dsn_counts: Mutex<HashMap<String, (Instant, u32)>>,
    exchange_tls: exchange::ExchangeTlsCache,
    /// Turns among each Exchange route's servers.
    exchange_hosts: HostRotation,
    observer: Option<Arc<dyn DeliveryObserver>>,
    /// For hybrid routes. Without one, every recipient goes on-premises.
    locator: Option<Arc<dyn MailboxLocator>>,
    recall: Option<Arc<dyn RecallCheck>>,
}

/// The TLS rule for one MX host, chosen in RFC 7672 / RFC 8461 order.
enum Plan {
    /// Usable records, and the TLSA base domain they were found at.
    Dane(Vec<crate::dns::Tlsa>, String),
    Sts(Arc<mta_sts::Policy>),
    Opportunistic,
    /// An Exchange on-premises route: STARTTLS required, the certificate
    /// valid for `name` and trusted by WebPKI, the route's `ca_file` or its
    /// `tls_pins`, and a client certificate presented when one is configured.
    Exchange {
        name: String,
        files: exchange::ExchangeTlsFiles,
    },
}

/// The bytes for one message, with our `Received` header in two forms.
struct Outbound {
    received_tls: Vec<u8>,
    received_clear: Vec<u8>,
    /// The pipeline's headers, then the message.
    rest: Vec<u8>,
    /// Where the message itself begins in `rest`.
    start: usize,
    /// A TLS-RPT report: its own delivery is not reported (RFC 8460 5.3).
    is_report: bool,
}

impl<D: DnsLookup> Deliverer<D> {
    pub fn new(spool: Arc<Spool>, cfg: Arc<Config>, dns: Arc<D>) -> Self {
        let tls = OutboundTls::webpki();
        let http = match tls.http_client(cfg.delivery.allow_private_mx) {
            Ok(client) => Some(client),
            Err(err) => {
                tracing::error!(%err, "HTTPS client for MTA-STS and TLS-RPT failed");
                None
            }
        };
        let db = cfg.delivery.tls_database.clone();
        let mta_sts = match (&http, cfg.delivery.mta_sts) {
            (Some(client), true) => Some(Arc::new(MtaSts::new(
                Box::new(HttpsFetcher::new(client.clone())),
                db.clone(),
            ))),
            _ => None,
        };
        let slots = Semaphore::new(cfg.delivery.max_concurrent.max(1));
        let large = Semaphore::new(large_kib(&cfg) as usize);
        let tlsrpt = cfg
            .delivery
            .tls_rpt
            .enabled
            .then(|| Arc::new(TlsRpt::new(db)));
        Self {
            spool,
            cfg,
            dns,
            clock: TokioClock::new(),
            mx_port: 25,
            tls,
            mta_sts,
            tlsrpt,
            http,
            destinations: dashmap::DashMap::new(),
            large,
            stranded: dashmap::DashMap::new(),
            freed: Default::default(),
            in_flight: dashmap::DashSet::new(),
            tenants: dashmap::DashMap::new(),
            slots,
            dsn_counts: Mutex::new(HashMap::new()),
            exchange_tls: exchange::ExchangeTlsCache::default(),
            exchange_hosts: HostRotation::default(),
            observer: None,
            locator: None,
            recall: None,
        }
    }

    pub fn with_locator(mut self, locator: Arc<dyn MailboxLocator>) -> Self {
        self.locator = Some(locator);
        self
    }

    pub fn with_recall(mut self, recall: Arc<dyn RecallCheck>) -> Self {
        self.recall = Some(recall);
        self
    }

    pub fn with_observer(mut self, observer: Arc<dyn DeliveryObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Report the recipients whose status is not what it was in `seen`, then
    /// bring `seen` up to date. Called straight after each save, so a later
    /// step that fails cannot lose a result already on disk.
    fn observe(&self, env: &Envelope, seen: &mut Vec<RcptStatus>) {
        for status in &env.rcpt_status {
            if status.status != PENDING && !seen.contains(status) {
                let outcome = match status.status.as_str() {
                    DELIVERED => DELIVERED,
                    TEMP => TEMP,
                    PERM => PERM,
                    BOUNCED => BOUNCED,
                    RECALLED => RECALLED,
                    _ => "other",
                };
                metrics::counter!(DELIVERY_OUTCOMES_TOTAL, "outcome" => outcome).increment(1);
                if let Some(observer) = &self.observer {
                    observer.delivery(env, &status.address, &status.status, &status.detail);
                }
            }
        }
        seen.clone_from(&env.rcpt_status);
    }

    /// Send TLS-RPT reports for finished days. The daemon calls this after
    /// each delivery pass.
    pub async fn send_tls_reports(&self) -> Result<usize, String> {
        let Some(tlsrpt) = &self.tlsrpt else {
            return Ok(0);
        };
        tlsrpt
            .send_due(
                &self.cfg,
                self.dns.as_ref(),
                &self.spool,
                self.http.as_ref(),
                self.clock.now().date(),
            )
            .await
    }

    /// One delivery attempt for every recipient still pending. Permanent
    /// failures are bounced straight away, even if others will be retried.
    pub async fn deliver(&self, id: &MessageId) -> Result<DeliveryOutcome, String> {
        let mut env = self.spool.load(id).await.map_err(|err| err.to_string())?;
        let body = self
            .spool
            .read_body(id)
            .await
            .map_err(|err| err.to_string())?;
        if env.rcpt_status.is_empty() {
            for rcpt in env.rcpt_to.clone() {
                set_status(&mut env, &rcpt, PENDING, "");
            }
        }
        let mut seen = env.rcpt_status.clone();
        let mut pending: Vec<String> = env
            .rcpt_status
            .iter()
            .filter(|status| status.status == PENDING || status.status == TEMP)
            .map(|status| status.address.clone())
            .collect();
        if let (Some(recall), false) = (&self.recall, pending.is_empty()) {
            let recalled = recall.recall(&env, &body, &pending).await?;
            if !recalled.is_empty() {
                for rcpt in &recalled {
                    set_status(&mut env, rcpt, RECALLED, "verdict changed before delivery");
                }
                pending.retain(|rcpt| !recalled.contains(rcpt));
                self.spool
                    .update(&env)
                    .await
                    .map_err(|err| err.to_string())?;
                self.observe(&env, &mut seen);
            }
        }
        let max_age = Duration::from_secs(self.cfg.delivery.max_age_days.saturating_mul(86_400));
        let age = self.clock.now() - env.received_at;
        let mut outcome = DeliveryOutcome::Delivered;
        if age > time::Duration::try_from(max_age).unwrap_or(time::Duration::days(5)) {
            // Only what has failed before. Mail that sat here while the gateway
            // was off gets its one attempt, however old it is.
            let failed: Vec<RcptStatus> = env
                .rcpt_status
                .iter()
                .filter(|status| status.status == TEMP && pending.contains(&status.address))
                .cloned()
                .collect();
            for status in failed {
                let detail = format!(
                    "5.4.7 message expired after {} days; last error: {}",
                    self.cfg.delivery.max_age_days, status.detail
                );
                set_status(&mut env, &status.address, PERM, &detail);
                pending.retain(|rcpt| *rcpt != status.address);
            }
        }
        let message = outbound(&env, body, &self.cfg.gateway.hostname);
        if !pending.is_empty() {
            let deadline = Instant::now() + DELIVER_TIMEOUT;
            let mut groups = Vec::new();
            for (domain, rcpts) in group_by_domain(&pending) {
                for (online, rcpts) in self.halves(&env, message.body(), &domain, rcpts).await {
                    groups.push((domain.clone(), online, rcpts));
                }
            }
            for (domain, online, rcpts) in groups {
                let attempt = self.deliver_domain(&env, &message, &domain, online, &rcpts);
                let results = match tokio::time::timeout_at(deadline, attempt).await {
                    Ok(results) => results,
                    Err(_) => {
                        self.strand(&domain, &env.id);
                        rcpts
                            .iter()
                            .map(|rcpt| {
                                let detail = "4.4.2 delivery attempt ran out of time".to_string();
                                (rcpt.clone(), DeliveryOutcome::TempFail(detail))
                            })
                            .collect()
                    }
                };
                for (rcpt, result) in results {
                    match result {
                        DeliveryOutcome::Delivered => set_status(&mut env, &rcpt, DELIVERED, "250"),
                        DeliveryOutcome::TempFail(detail) => {
                            set_status(&mut env, &rcpt, TEMP, &detail);
                            outcome = DeliveryOutcome::TempFail(detail);
                        }
                        DeliveryOutcome::PermFail(detail) => {
                            set_status(&mut env, &rcpt, PERM, &detail);
                            if outcome == DeliveryOutcome::Delivered {
                                outcome = DeliveryOutcome::PermFail(detail);
                            }
                        }
                    }
                }
                // Saved per domain, so a crash later in this pass cannot send
                // the same copy to this domain again.
                self.spool
                    .update(&env)
                    .await
                    .map_err(|err| err.to_string())?;
                self.observe(&env, &mut seen);
            }
        }
        // Persist results before bouncing, so a crash here leaves `perm`
        // recipients that the next pass bounces exactly once.
        self.spool
            .update(&env)
            .await
            .map_err(|err| err.to_string())?;
        self.observe(&env, &mut seen);
        if let Some(detail) = self.bounce(&mut env, message.body()).await? {
            if outcome == DeliveryOutcome::Delivered {
                outcome = DeliveryOutcome::PermFail(detail);
            }
        }
        let retry = env.rcpt_status.iter().any(|status| status.status == TEMP);
        if retry {
            env.attempts = env.attempts.saturating_add(1);
            let wait = next_retry(env.attempts);
            env.next_attempt_at = Some(
                self.clock.now()
                    + time::Duration::try_from(wait).unwrap_or(time::Duration::minutes(5)),
            );
        }
        self.spool
            .update(&env)
            .await
            .map_err(|err| err.to_string())?;
        self.observe(&env, &mut seen);
        let next = if retry {
            SpoolState::Deferred
        } else {
            SpoolState::Done
        };
        if env.state != next {
            self.spool
                .transition(&env.id, next)
                .await
                .map_err(|err| err.to_string())?;
        }
        Ok(outcome)
    }

    /// Queue one DSN for the recipients now `perm`, then mark them bounced.
    /// The DSN id is derived from the message and recipients, so a retry after
    /// a crash finds the DSN already spooled instead of sending another.
    async fn bounce(&self, env: &mut Envelope, body: &[u8]) -> Result<Option<String>, String> {
        let failed: Vec<RcptStatus> = env
            .rcpt_status
            .iter()
            .filter(|status| status.status == PERM)
            .cloned()
            .collect();
        let Some(first) = failed.first() else {
            return Ok(None);
        };
        let detail = first.detail.clone();
        let dsn_id = dsn_id(&env.id, &failed);
        let send = if !bounce_allowed(env, body) {
            tracing::info!(id = %env.id, sender = %env.mail_from, "sender not trusted, failure not bounced");
            false
        } else if self.spool.load(&dsn_id).await.is_ok() {
            // Already spooled before a crash: finish without counting it again.
            true
        } else if !self.dsn_quota(&env.mail_from) {
            tracing::warn!(id = %env.id, sender = %env.mail_from, "DSN rate limit reached, failure not bounced");
            false
        } else {
            true
        };
        if send {
            let exists = match self.spool.load(&dsn_id).await {
                Ok(_) => true,
                Err(SpoolError::NotFound(_)) => false,
                Err(err) => return Err(err.to_string()),
            };
            if !exists {
                let dsn = build_dsn(&self.cfg.gateway.hostname, env, body, &failed);
                let dsn_env = Envelope {
                    id: dsn_id,
                    tenant_id: env.tenant_id.clone(),
                    authenticated_as: None,
                    mail_from: String::new(),
                    rcpt_to: vec![env.mail_from.clone()],
                    received_at: self.clock.now(),
                    remote_ip: "127.0.0.1".parse().unwrap(),
                    helo: self.cfg.gateway.hostname.clone(),
                    attempts: 0,
                    next_attempt_at: None,
                    state: SpoolState::Incoming,
                    direction: currawong_core::Direction::Inbound,
                    tls_version: None,
                    tls_cipher: None,
                    rcpt_status: Vec::new(),
                    prepend_headers: Vec::new(),
                    dsn_sent: true,
                    tls: Default::default(),
                    pipeline: "pending".into(),
                };
                self.spool
                    .accept(dsn_env, std::io::Cursor::new(dsn))
                    .await
                    .map_err(|err| err.to_string())?;
            }
            env.dsn_sent = true;
        }
        for status in &failed {
            set_status(env, &status.address, BOUNCED, &status.detail);
        }
        Ok(Some(detail))
    }

    /// Count one DSN against the sender's and the sender domain's hourly
    /// allowance. False when either is spent.
    fn dsn_quota(&self, sender: &str) -> bool {
        let sender = sender.to_ascii_lowercase();
        let domain = sender
            .rsplit_once('@')
            .map(|(_, domain)| format!("@{domain}"))
            .unwrap_or_default();
        let now = Instant::now();
        let hour = Duration::from_secs(3600);
        let mut counts = self
            .dsn_counts
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if counts.len() > 10_000 {
            counts.retain(|_, (start, _)| now.duration_since(*start) < hour);
        }
        let mut current = |key: &str| {
            let entry = counts.entry(key.to_string()).or_insert((now, 0));
            if now.duration_since(entry.0) >= hour {
                *entry = (now, 0);
            }
            entry.1
        };
        if current(&sender) >= DSN_PER_SENDER || current(&domain) >= DSN_PER_DOMAIN {
            return false;
        }
        for key in [sender, domain] {
            if let Some(entry) = counts.get_mut(&key) {
                entry.1 += 1;
            }
        }
        true
    }

    /// Try the domain's hosts in order. Recipients a host accepted or refused
    /// for good are settled; the rest (4xx, or the host failing) go on to
    /// the next host. A recipient fails permanently only when every host that
    /// was tried failed permanently.
    async fn deliver_domain(
        &self,
        env: &Envelope,
        message: &Outbound,
        domain: &str,
        online: bool,
        rcpts: &[String],
    ) -> Vec<(String, DeliveryOutcome)> {
        let all = |outcome: DeliveryOutcome| {
            rcpts
                .iter()
                .map(|rcpt| (rcpt.clone(), outcome.clone()))
                .collect()
        };
        if !valid_domain(domain) {
            let detail = format!("5.1.2 bad recipient domain {}", client::sanitise(domain));
            return all(DeliveryOutcome::PermFail(detail));
        }
        let gate = Arc::clone(
            &self
                .destinations
                .entry(domain.to_string())
                .or_insert_with(|| {
                    Arc::new(Semaphore::new(self.cfg.delivery.max_per_destination.max(1)))
                }),
        );
        let Ok(_permit) = gate.acquire().await else {
            return all(DeliveryOutcome::TempFail(
                "4.3.0 delivery shutting down".into(),
            ));
        };
        let route = if online {
            route::resolve_online_route(domain, &self.cfg, self.dns.as_ref()).await
        } else {
            resolve_route(domain, &self.cfg, self.dns.as_ref()).await
        };
        // Exchange Online always offers TLS with a public certificate, so
        // anything less there is not Exchange Online.
        let wanted = if online {
            env.tls.max(TlsRequirement::Required)
        } else {
            env.tls
        };
        let mut route = match route {
            Ok(mut route) => {
                if route.via_mx {
                    for addr in route.hops.iter_mut().flat_map(|hop| hop.addrs.iter_mut()) {
                        addr.set_port(self.mx_port);
                    }
                }
                route
            }
            Err(RouteError::Temp(detail)) => return all(DeliveryOutcome::TempFail(detail)),
            Err(RouteError::Perm(detail)) => return all(DeliveryOutcome::PermFail(detail)),
        };
        let exchange = matches!(route.platform, Some(MailboxPlatform::ExchangeOnPrem { .. }));
        if exchange {
            route.hops = self
                .exchange_hosts
                .order(domain, route.hops, |hop| hop.to_string());
        }
        let report = !message.is_report;
        let sts = match (&self.mta_sts, route.via_mx) {
            (Some(sts), true) => {
                let now = self.clock.now().unix_timestamp();
                sts.discover(domain, self.dns.as_ref(), now).await
            }
            _ => Discovery::NoPolicy,
        };
        if let Discovery::Failed { result, .. } = &sts {
            let policy = PolicyDetails::new(PolicyType::Sts, domain);
            self.record(report, &policy, Some(failure(*result, "", None)))
                .await;
        }
        let mut settled = Vec::new();
        let mut remaining = rcpts.to_vec();
        let mut deferred: HashMap<String, String> = HashMap::new();
        let mut last = HostFailure::temp(format!("4.4.1 no host accepted mail for {domain}"));
        let mut all_permanent = true;
        'hosts: for hop in &route.hops {
            let plan = match self.plan(domain, &route, hop, &sts, wanted, report).await {
                Ok(plan) => plan,
                Err(failure) => {
                    tracing::info!(host = %hop.host, detail = %failure.detail, "MX host ruled out");
                    all_permanent &= failure.permanent;
                    last = failure;
                    continue;
                }
            };
            for addr in &hop.addrs {
                let tx = Transaction {
                    helo: &self.cfg.gateway.hostname,
                    mail_from: &env.mail_from,
                    rcpts: &remaining,
                    received_tls: &message.received_tls,
                    received_clear: &message.received_clear,
                    message: &message.rest,
                };
                match self
                    .attempt(domain, hop, *addr, &plan, wanted, &tx, report)
                    .await
                {
                    Ok(sent) => {
                        if exchange {
                            self.exchange_hosts.record(&hop.to_string(), !sent.put_off);
                        }
                        all_permanent = false;
                        remaining.clear();
                        for (rcpt, outcome) in sent.results {
                            match outcome {
                                DeliveryOutcome::TempFail(detail) => {
                                    deferred.insert(rcpt.clone(), detail);
                                    remaining.push(rcpt);
                                }
                                other => settled.push((rcpt, other)),
                            }
                        }
                        if remaining.is_empty() {
                            break 'hosts;
                        }
                        // A 4xx from this host: the next host may take them.
                        continue 'hosts;
                    }
                    Err(failure) => {
                        tracing::debug!(host = %hop.host, %addr, detail = %failure.detail, "delivery attempt failed");
                        all_permanent &= failure.permanent;
                        last = failure;
                    }
                }
            }
            if exchange {
                self.exchange_hosts.record(&hop.to_string(), false);
            }
        }
        if settled
            .iter()
            .any(|(_, outcome)| *outcome == DeliveryOutcome::Delivered)
        {
            self.free(domain);
        }
        // A recipient that the server put off is that recipient's affair.
        let no_server = remaining.iter().any(|rcpt| !deferred.contains_key(rcpt));
        if no_server && !(all_permanent && last.permanent) {
            self.strand(domain, &env.id);
        }
        for rcpt in remaining {
            let outcome = match deferred.remove(&rcpt) {
                Some(detail) => DeliveryOutcome::TempFail(detail),
                None if all_permanent && last.permanent => {
                    DeliveryOutcome::PermFail(last.detail.clone())
                }
                None => DeliveryOutcome::TempFail(last.detail.clone()),
            };
            settled.push((rcpt, outcome));
        }
        settled
    }

    /// Note that no server of `domain` took the message.
    fn strand(&self, domain: &str, id: &MessageId) {
        let mut ids = self.stranded.entry(domain.to_string()).or_default();
        if ids.len() < MAX_STRANDED && !ids.contains(id) {
            ids.push(id.clone());
        }
    }

    /// A server of `domain` took a message, so the others need not wait for
    /// their next try, which can be an hour away.
    fn free(&self, domain: &str) {
        if let Some((_, ids)) = self.stranded.remove(domain) {
            tracing::info!(%domain, messages = ids.len(), "destination is back, trying the mail that waits for it");
            let mut freed = self.freed.lock().unwrap_or_else(|e| e.into_inner());
            freed.extend(ids);
        }
    }

    /// DANE when the MX and address answers are DNSSEC-secure and usable
    /// TLSA records exist (RFC 7672 section 2.2), else MTA-STS, else
    /// opportunistic. Configured routes skip both policies. A message whose
    /// policy wants DANE only goes to a host with a DANE plan.
    async fn plan(
        &self,
        domain: &str,
        route: &route::Route,
        hop: &Hop,
        sts: &Discovery,
        wanted: TlsRequirement,
        report: bool,
    ) -> Result<Plan, HostFailure> {
        let plan = self.plan_for_host(domain, route, hop, sts, report).await?;
        if wanted == TlsRequirement::Dane && !matches!(plan, Plan::Dane(..)) {
            let why = if !self.cfg.delivery.dane {
                "delivery.dane is off"
            } else if !route.via_mx {
                "the next hop is a configured route"
            } else {
                "no DNSSEC-secure TLSA records were found"
            };
            return Err(HostFailure::temp(format!(
                "4.7.5 policy require_dane for {domain}: {} cannot be verified with DANE, {why}",
                hop.host
            )));
        }
        Ok(plan)
    }

    async fn plan_for_host(
        &self,
        domain: &str,
        route: &route::Route,
        hop: &Hop,
        sts: &Discovery,
        report: bool,
    ) -> Result<Plan, HostFailure> {
        if !route.via_mx {
            if let Some(platform @ MailboxPlatform::ExchangeOnPrem { tls_cert_name, .. }) =
                &route.platform
            {
                if let Some(files) = exchange::ExchangeTlsFiles::from_platform(platform) {
                    return Ok(Plan::Exchange {
                        name: tls_cert_name.clone(),
                        files,
                    });
                }
            }
            return Ok(Plan::Opportunistic);
        }
        if self.cfg.delivery.dane && route.mx_secure && hop.secure {
            // RFC 7672 2.2.2: the CNAME-expanded name first, then the original.
            let bases = hop.canonical.iter().chain(std::iter::once(&hop.host));
            for base in bases {
                let name = format!("_25._tcp.{base}");
                let ruled_out = |result: ResultType, reason: String| HostFailure {
                    detail: format!("4.7.5 DANE: {reason}"),
                    permanent: false,
                    tls: Some(result),
                };
                let failed = match self.dns.resolve_tlsa(&name).await {
                    Ok(answer) if answer.secure && !answer.records.is_empty() => {
                        let usable = dane::usable(&answer.records);
                        if !usable.is_empty() {
                            return Ok(Plan::Dane(usable, base.clone()));
                        }
                        // Published but none usable: the domain asked for
                        // DANE, so this host is not used without it.
                        ruled_out(
                            ResultType::TlsaInvalid,
                            format!("no usable TLSA record at {name}"),
                        )
                    }
                    Ok(_) | Err(crate::dns::LookupError::NxDomain) => continue,
                    // Fail closed: a TLSA answer that cannot be trusted rules
                    // the host out rather than letting delivery fall back.
                    Err(err) => {
                        let result = if err == crate::dns::LookupError::Bogus {
                            ResultType::DnssecInvalid
                        } else {
                            ResultType::TlsaInvalid
                        };
                        ruled_out(result, format!("TLSA lookup for {name} failed: {err}"))
                    }
                };
                let mut policy = PolicyDetails::new(PolicyType::Tlsa, domain);
                policy.mx_host = vec![hop.host.clone()];
                let result = failed.tls.unwrap_or_default();
                self.record(report, &policy, Some(failure(result, &hop.host, None)))
                    .await;
                return Err(failed);
            }
        }
        let Discovery::Found(policy) = sts else {
            return Ok(Plan::Opportunistic);
        };
        if policy.allows(&hop.host) {
            return Ok(Plan::Sts(Arc::clone(policy)));
        }
        let details = sts_policy(domain, policy);
        let result = ResultType::ValidationFailure;
        self.record(report, &details, Some(failure(result, &hop.host, None)))
            .await;
        if policy.mode == Mode::Enforce {
            return Err(HostFailure {
                detail: format!(
                    "4.7.5 MTA-STS policy for {domain} does not list MX host {}",
                    hop.host
                ),
                permanent: false,
                tls: Some(result),
            });
        }
        Ok(Plan::Opportunistic)
    }

    /// One session to `addr` under `plan`. TLS is verified or not used: when
    /// verification fails and the plan allows it (opportunistic, or an
    /// MTA-STS policy in testing mode), the message goes on a fresh
    /// connection without TLS, never over unverified TLS.
    #[allow(clippy::too_many_arguments)]
    async fn attempt(
        &self,
        domain: &str,
        hop: &Hop,
        addr: SocketAddr,
        plan: &Plan,
        wanted: TlsRequirement,
        tx: &Transaction<'_>,
        record: bool,
    ) -> Result<Sent, HostFailure> {
        // A policy's require_tls turns every fallback to clear text off.
        let policy_tls = wanted >= TlsRequirement::Required;
        let server_name = ServerName::try_from(hop.host.clone())
            .map_err(|_| HostFailure::temp(format!("4.7.5 bad host name {}", hop.host)))?;
        let webpki = || self.tls.webpki_config().map_err(HostFailure::temp);
        let (starttls, fallback, report) = match plan {
            Plan::Exchange { name, files } => {
                let config = self
                    .exchange_tls
                    .config(&self.tls, files)
                    .await
                    .map_err(HostFailure::temp)?
                    .config
                    .clone();
                let server_name = ServerName::try_from(name.clone()).map_err(|_| {
                    HostFailure::temp(format!("4.7.5 bad tls_cert_name {name} for {domain}"))
                })?;
                let starttls = Starttls {
                    config,
                    server_name,
                    required: true,
                    policy: format!("Exchange route for {domain}"),
                };
                (starttls, false, None)
            }
            Plan::Dane(records, base) => {
                // Reference names for DANE-TA (RFC 7672 3.2.2).
                let mut names: Vec<&str> = vec![base, &hop.host, domain];
                names.dedup();
                let names = names
                    .iter()
                    .filter_map(|name| ServerName::try_from(name.to_string()).ok())
                    .collect();
                let config = self
                    .tls
                    .dane_config(records.clone(), names)
                    .map_err(HostFailure::temp)?;
                let mut policy = PolicyDetails::new(PolicyType::Tlsa, domain);
                policy.policy_string = records.iter().map(ToString::to_string).collect();
                policy.mx_host = vec![hop.host.clone()];
                let starttls = Starttls {
                    config,
                    server_name,
                    required: true,
                    policy: format!("DANE for {}", hop.host),
                };
                (starttls, false, Some(policy))
            }
            Plan::Sts(policy) => {
                let starttls = Starttls {
                    config: webpki()?,
                    server_name,
                    required: true,
                    policy: format!("MTA-STS policy for {domain}"),
                };
                let testing = policy.mode == Mode::Testing && !policy_tls;
                (starttls, testing, Some(sts_policy(domain, policy)))
            }
            Plan::Opportunistic => {
                let required = self.cfg.delivery.require_tls || policy_tls;
                let policy = if self.cfg.delivery.require_tls {
                    "delivery.require_tls".into()
                } else {
                    format!("policy require_tls for {domain}")
                };
                let starttls = Starttls {
                    config: webpki()?,
                    server_name,
                    required,
                    policy,
                };
                (starttls, !required, None)
            }
        };
        let stream = client::connect(addr).await?;
        let result = client::send(stream, tx, Some(&starttls)).await;
        if let Some(policy) = &report {
            match &result {
                Ok(_) => self.record(record, policy, None).await,
                Err(HostFailure {
                    tls: Some(result), ..
                }) => {
                    let failed = failure(*result, &hop.host, Some(addr));
                    self.record(record, policy, Some(failed)).await;
                }
                Err(_) => {}
            }
        }
        match result {
            Err(failure) if failure.tls.is_some() && fallback => {
                let reason = if report.is_some() {
                    "sts_testing"
                } else {
                    "tls_failed"
                };
                client::cleartext_fallback(&starttls, reason, &failure.detail);
                let stream = client::connect(addr).await?;
                client::send(stream, tx, None).await
            }
            other => other,
        }
    }

    async fn record(
        &self,
        enabled: bool,
        policy: &PolicyDetails,
        failure: Option<crate::tlsrpt::Failure>,
    ) {
        if !enabled {
            return;
        }
        if let Some(store) = &self.tlsrpt {
            let day = self.clock.now().date();
            if let Err(err) = store.record(day, policy, failure.as_ref()).await {
                tracing::warn!(%err, "TLS-RPT result not recorded");
            }
        }
    }

    /// Start a delivery for every scanned message whose retry time has come,
    /// and do not wait for them: a mail server that hangs holds up its own
    /// tenant's mail only. A message already on its way is left alone.
    pub async fn start_due(self: &Arc<Self>) -> Result<(), String>
    where
        D: 'static,
    {
        for (id, tenant) in self.due().await? {
            self.spawn_turn(id, tenant);
        }
        self.start_freed().await;
        Ok(())
    }

    /// Start on one message that has just been scanned, without a look at the
    /// rest of the spool. When many are waiting already it waits with them, for
    /// [`Self::start_due`].
    pub async fn start_now(self: &Arc<Self>, id: MessageId)
    where
        D: 'static,
    {
        let Ok(env) = self.spool.load(&id).await else {
            return;
        };
        let queued = matches!(env.state, SpoolState::Incoming | SpoolState::Deferred);
        if queued
            && is_due(&env, self.clock.now())
            && self.in_flight.len() < MAX_WAITING
            && self.in_flight.insert(id.to_string())
        {
            self.spawn_turn(id, self.turn_of(&env));
        }
    }

    fn spawn_turn(self: &Arc<Self>, id: MessageId, tenant: Option<String>)
    where
        D: 'static,
    {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            this.take_turn(id, tenant).await;
            this.start_freed().await;
        });
    }

    /// Start on the messages whose destination is back, before their time.
    async fn start_freed(self: &Arc<Self>)
    where
        D: 'static,
    {
        let freed = {
            let mut freed = self.freed.lock().unwrap_or_else(|e| e.into_inner());
            // What there is no room for goes with a later turn or pass.
            let room = MAX_WAITING.saturating_sub(self.in_flight.len());
            let rest = freed.len().min(room);
            freed.drain(..rest).collect::<Vec<_>>()
        };
        for id in freed {
            let Ok(env) = self.spool.load(&id).await else {
                continue;
            };
            let waits = env.state == SpoolState::Deferred && env.pipeline == "deliver";
            if waits && self.in_flight.insert(id.to_string()) {
                self.spawn_turn(id, self.turn_of(&env));
            }
        }
    }

    /// As [`Self::start_due`], and wait for all of them.
    pub async fn poll_due(&self) -> Result<(), String> {
        let turns = self.due().await?.into_iter();
        let turns = turns.map(|(id, tenant)| self.take_turn(id, tenant));
        futures::future::join_all(turns).await;
        Ok(())
    }

    /// What is due and not in flight, now marked as in flight, with the
    /// tenant whose turn each one takes.
    async fn due(&self) -> Result<Vec<(MessageId, Option<String>)>, String> {
        for gates in [&self.destinations, &self.tenants] {
            gates.retain(|_, gate| Arc::strong_count(gate) > 1);
        }
        let now = self.clock.now();
        let mut due = Vec::new();
        let mut waiting: HashMap<Option<String>, usize> = HashMap::new();
        for state in [SpoolState::Incoming, SpoolState::Deferred] {
            let listed = self.spool.list(state).await;
            for env in listed.map_err(|err| err.to_string())? {
                if !is_due(&env, now) || self.in_flight.contains(env.id.as_str()) {
                    continue;
                }
                let tenant = self.turn_of(&env);
                let queue = waiting.entry(tenant.clone()).or_default();
                *queue += 1;
                if *queue <= MAX_WAITING && self.in_flight.insert(env.id.to_string()) {
                    due.push((env.id, tenant));
                }
            }
        }
        Ok(due)
    }

    /// Mail coming in takes the turn of the tenant whose server gets it, and
    /// mail going out that of the tenant who sent it.
    fn turn_of(&self, env: &Envelope) -> Option<String> {
        let live = self.cfg.live();
        let receiver = env
            .rcpt_to
            .iter()
            .filter_map(|rcpt| rcpt.rsplit_once('@'))
            .find_map(|(_, domain)| live.owner(domain));
        receiver.or_else(|| env.tenant_id.clone())
    }

    /// One attempt, once the tenant and then the gateway have room. A tenant
    /// waits for its own turn first, so its queue takes nobody else's place.
    /// One message failing or panicking cannot stop the others, and it backs
    /// off like a deferral, so it is not retried on every pass.
    async fn take_turn(&self, id: MessageId, tenant: Option<String>) {
        let _done = InFlight(&self.in_flight, id.to_string());
        let delivery = &self.cfg.delivery;
        let gate = tenant.map(|tenant| {
            let most = match delivery.max_per_tenant {
                0 => delivery.max_concurrent / 2,
                most => most,
            };
            let gate = self.tenants.entry(tenant);
            Arc::clone(&gate.or_insert_with(|| Arc::new(Semaphore::new(most.max(1)))))
        });
        let _turn = match &gate {
            Some(gate) => gate.acquire().await.ok(),
            None => None,
        };
        // Before the slot, so that a large message that waits keeps nobody else
        // from sending.
        let _room = match self.spool.size(&id).await {
            Some(size) if size > LARGE => {
                let kib = u32::try_from(size.div_ceil(1024)).unwrap_or(u32::MAX);
                let kib = kib.min(large_kib(&self.cfg));
                self.large.acquire_many(kib).await.ok()
            }
            _ => None,
        };
        let _slot = self.slots.acquire().await.ok();
        match AssertUnwindSafe(self.deliver(&id)).catch_unwind().await {
            Ok(Ok(_)) => return,
            Ok(Err(err)) => tracing::error!(%id, %err, "delivery failed"),
            Err(_) => tracing::error!(%id, "delivery panicked"),
        }
        self.back_off(&id).await;
    }

    async fn back_off(&self, id: &MessageId) {
        let Ok(mut env) = self.spool.load(id).await else {
            return;
        };
        env.attempts = env.attempts.saturating_add(1);
        let wait = time::Duration::try_from(next_retry(env.attempts))
            .unwrap_or(time::Duration::minutes(5));
        env.next_attempt_at = Some(self.clock.now() + wait);
        if let Err(err) = self.spool.update(&env).await {
            tracing::error!(%id, %err, "could not schedule a retry");
        }
    }
}

fn failure(result: ResultType, mx: &str, ip: Option<SocketAddr>) -> crate::tlsrpt::Failure {
    crate::tlsrpt::Failure {
        result,
        receiving_mx: mx.to_string(),
        receiving_ip: ip.map(|addr| addr.ip()),
    }
}

fn sts_policy(domain: &str, policy: &mta_sts::Policy) -> PolicyDetails {
    let mut details = PolicyDetails::new(PolicyType::Sts, domain);
    details.policy_string = policy.lines();
    details.mx_host = policy.mx.clone();
    details
}

/// A message above this many bytes counts towards the room for large ones. Those
/// below never wait for it.
const LARGE: u64 = 1024 * 1024;

/// Room for eight messages of the largest size.
fn large_kib(cfg: &Config) -> u32 {
    let kib = cfg
        .limits
        .max_message_bytes
        .div_ceil(1024)
        .saturating_mul(8);
    u32::try_from(kib).unwrap_or(u32::MAX).clamp(1, 1 << 28)
}

/// Messages of one tenant that wait for a turn at once. The rest stay in the
/// spool for a later pass.
const MAX_WAITING: usize = 1000;

/// Messages remembered for one domain that does not answer. The rest wait for
/// their time.
const MAX_STRANDED: usize = 10_000;

/// Takes the message off the list however its attempt ends.
struct InFlight<'a>(&'a dashmap::DashSet<String>, String);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.remove(&self.1);
    }
}

/// Scanned (`pipeline == "deliver"`) and past its retry time.
pub fn is_due(env: &Envelope, now: OffsetDateTime) -> bool {
    env.pipeline == "deliver" && env.next_attempt_at.is_none_or(|at| at <= now)
}

fn group_by_domain(rcpts: &[String]) -> Vec<(String, Vec<String>)> {
    let mut groups: Vec<(String, Vec<String>)> = Vec::new();
    for rcpt in rcpts {
        let domain = rcpt
            .rsplit_once('@')
            .map(|(_, d)| d.to_ascii_lowercase())
            .unwrap_or_default();
        if let Some(group) = groups.iter_mut().find(|item| item.0 == domain) {
            group.1.push(rcpt.clone());
        } else {
            groups.push((domain, vec![rcpt.clone()]));
        }
    }
    groups
}

fn dsn_id(original: &MessageId, failed: &[RcptStatus]) -> MessageId {
    let mut rcpts: Vec<&str> = failed
        .iter()
        .map(|status| status.address.as_str())
        .collect();
    rcpts.sort_unstable();
    let mut hash = Sha256::new();
    hash.update(original.as_str().as_bytes());
    hash.update(b"\0dsn\0");
    hash.update(rcpts.join("\n").as_bytes());
    let digest = hash.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    MessageId(ulid::Ulid::from_bytes(bytes).to_string())
}

fn set_status(env: &mut Envelope, rcpt: &str, status: &str, detail: &str) {
    if let Some(existing) = env.rcpt_status.iter_mut().find(|item| item.address == rcpt) {
        existing.status = status.into();
        existing.detail = detail.into();
    } else {
        env.rcpt_status.push(RcptStatus {
            address: rcpt.into(),
            status: status.into(),
            detail: detail.into(),
        });
    }
}

pub fn is_null_sender(mail_from: &str) -> bool {
    let trimmed = mail_from.trim();
    trimmed.is_empty() || trimmed == "<>"
}

/// Bounce only to a sender we can stand behind, so failures are not
/// backscatter: mail our own users submitted, or a sender that SPF or DMARC
/// passed. Never the null sender, a malformed address or automatic mail.
pub fn bounce_allowed(env: &Envelope, body: &[u8]) -> bool {
    if is_null_sender(&env.mail_from) || !client::valid_path(&env.mail_from) {
        return false;
    }
    let automatic = header_values(body, "auto-submitted")
        .iter()
        .any(|value| !value.eq_ignore_ascii_case("no"));
    if automatic {
        return false;
    }
    let submitted = env.direction == currawong_core::Direction::Outbound || env.tenant_id.is_some();
    // The pipeline's own Authentication-Results, never one from the sender.
    let verified = env.prepend_headers.iter().any(|header| {
        let header = header.to_ascii_lowercase();
        header.starts_with("authentication-results:")
            && header
                .split(|ch: char| ch == ';' || ch.is_whitespace())
                .any(|token| token == "spf=pass" || token == "dmarc=pass")
    });
    submitted || verified
}

/// Unfolded values of a header in the message's top header block.
fn header_values(body: &[u8], name: &str) -> Vec<String> {
    let mut values: Vec<String> = Vec::new();
    let mut current = false;
    for line in body.split(|&byte| byte == b'\n') {
        let line = String::from_utf8_lossy(line);
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            if current {
                if let Some(last) = values.last_mut() {
                    last.push(' ');
                    last.push_str(line.trim());
                }
            }
            continue;
        }
        current = false;
        if let Some((field, value)) = line.split_once(':') {
            if field.trim().eq_ignore_ascii_case(name) {
                current = true;
                values.push(value.trim().to_string());
            }
        }
    }
    values
}

/// `note` is a comment appended to the header, or empty.
fn received_header(env: &Envelope, hostname: &str, note: &str) -> String {
    let tls = match &env.tls_version {
        Some(version) => format!(
            "\r\n\t(using {} with cipher {})",
            sanitise_token(version),
            sanitise_token(env.tls_cipher.as_deref().unwrap_or("unknown"))
        ),
        None => String::new(),
    };
    let date = env
        .received_at
        .format(&time::format_description::well_known::Rfc2822)
        .unwrap_or_else(|_| "Thu, 01 Jan 1970 00:00:00 +0000".into());
    format!(
        "Received: from {} ([{}]) by {} with ESMTP id {}{tls}{note};\r\n\t{date}\r\n",
        sanitise_token(&env.helo),
        env.remote_ip,
        hostname,
        env.id
    )
}

fn sanitise_token(value: &str) -> String {
    value
        .chars()
        .map(|ch| if ch.is_ascii_graphic() { ch } else { '_' })
        .collect()
}

/// The bytes a TLS session sends: our `Received` header, the pipeline's
/// headers, then the message. A clear-text session differs only by a
/// comment in `Received`.
pub fn outbound_bytes(env: &Envelope, body: &[u8], hostname: &str) -> Vec<u8> {
    let message = outbound(env, body.to_vec(), hostname);
    [message.received_tls, message.rest].concat()
}

impl Outbound {
    fn body(&self) -> &[u8] {
        &self.rest[self.start..]
    }
}

/// Takes the message, so that there is one of it in memory and not two.
fn outbound(env: &Envelope, mut body: Vec<u8>, hostname: &str) -> Outbound {
    let is_report =
        is_null_sender(&env.mail_from) && !header_values(&body, "tls-report-domain").is_empty();
    let mut headers = Vec::new();
    for header in &env.prepend_headers {
        headers.extend_from_slice(header.as_bytes());
        if !header.ends_with("\r\n") {
            headers.extend_from_slice(b"\r\n");
        }
    }
    let start = headers.len();
    body.reserve_exact(start);
    body.splice(0..0, headers);
    Outbound {
        received_tls: received_header(env, hostname, "").into_bytes(),
        received_clear: received_header(env, hostname, "\r\n\t(relayed onward without TLS)")
            .into_bytes(),
        rest: body,
        start,
        is_report,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(address: &str) -> RcptStatus {
        RcptStatus {
            address: address.into(),
            status: PERM.into(),
            detail: "550 no".into(),
        }
    }

    #[test]
    fn dsn_id_is_stable_and_spool_safe() {
        let id = MessageId("01HZY0000000000000000000AA".into());
        let a = dsn_id(&id, &[status("a@x.test"), status("b@x.test")]);
        let b = dsn_id(&id, &[status("b@x.test"), status("a@x.test")]);
        assert_eq!(a, b);
        assert!(currawong_spool::is_safe_id(a.as_str()), "{a:?}");
        assert_ne!(a, dsn_id(&id, &[status("a@x.test")]));
    }
}
