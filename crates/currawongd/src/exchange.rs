//! The daemon's side of Exchange on-premises: scheduled health checks and
//! what they feed (metrics, events, `/readyz`, the board the admin UI reads),
//! recipient callout, and `currawongd exchange`.
use crate::{business_hours::BusinessHours, supervise};
use currawong_admin::state::RouteCheck;
use currawong_core::{
    config::{Config, DomainRoute, MailboxPlatform},
    telemetry::ReadinessCheck,
    Direction,
};
use currawong_integrations::export::{Event, EventKind};
use currawong_smtp::{
    checks::{CalloutVerifier, CheckStack},
    dns::DnsLookup,
    exchange_health::{
        probe, verify_domain, DomainCheck, FlowHealth, HealthBoard, HostHealth, ProbeResult,
        EXPIRY_NOTICE_DAYS, EXPIRY_URGENT_DAYS, PROBE_TIMEOUT,
    },
    exchange_probe::Prober,
};
use currawong_store::{MessageLog, State};
use futures::StreamExt;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;

pub const PROBE_OK: &str = "currawong_exchange_probe_ok";
pub const CERT_EXPIRY_DAYS: &str = "currawong_exchange_cert_expiry_days";
pub const LAST_FLOW_AGE: &str = "currawong_exchange_last_flow_age_seconds";

/// Servers probed at once.
const CONCURRENT: usize = 8;

#[derive(clap::Subcommand)]
pub enum ExchangeCommand {
    /// Show the certificate a server presents, and the tls_pins values for
    /// it. The certificate is read, not trusted.
    Pin {
        /// host or host:port.
        host: String,
    },
    /// Check every Exchange server a domain's mail is delivered to. No
    /// message is sent.
    Verify { domain: String },
}

/// Run one command and return what to print. A domain that fails its check
/// is an error, so scripts can test for it.
pub async fn run(
    cfg: &Config,
    command: ExchangeCommand,
    dns: Arc<dyn DnsLookup>,
) -> Result<String, String> {
    let prober = Prober::new(&cfg.gateway.hostname, dns);
    match command {
        ExchangeCommand::Pin { host } => {
            let cert = prober.server_certificate(&host, PROBE_TIMEOUT).await?;
            Ok(format!(
                "{host} presents a certificate for {}, valid until {}.\n\
                 Check it with the Exchange administrator before you pin it.\n\
                 public key (kept if a renewal reuses the key):\n  {}\n\
                 this certificate only:\n  {}\n",
                cert.names.join(", "),
                cert.not_after.date(),
                cert.key_pin,
                cert.certificate_pin
            ))
        }
        ExchangeCommand::Verify { domain } => {
            let route = cfg
                .domains
                .route_for(&domain)
                .ok_or_else(|| format!("no route for {domain}"))?;
            let check = verify_domain(route, &prober).await;
            let mut out = String::new();
            for host in &check.hosts {
                let result = if host.passed() { "passed" } else { "FAILED" };
                out.push_str(&format!("{} {result}, {} ms\n", host.host, host.latency_ms));
            }
            for message in &check.messages {
                out.push_str(&format!("{message}\n"));
            }
            if check.passed {
                Ok(out)
            } else {
                Err(format!("{domain} is not ready:\n{}", out.trim_end()))
            }
        }
    }
}

/// Add `exchange.callout` after the recipient directory, which answers first.
pub fn with_callout(checks: CheckStack, cfg: &Config, dns: Arc<dyn DnsLookup>) -> CheckStack {
    let prober = Arc::new(Prober::new(&cfg.gateway.hostname, dns));
    match CalloutVerifier::from_config(cfg, prober) {
        Some(callout) => checks.with_recipient_verifier(Arc::new(callout)),
        None => checks,
    }
}

/// How a server is doing, best first. An event is raised when it changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Healthy,
    /// The certificate expires within 30 days.
    ExpiresSoon,
    /// Within 7 days.
    ExpiresNow,
    Failing,
}

fn level(result: &ProbeResult) -> Level {
    match result.cert_expiry_days {
        _ if !result.passed() => Level::Failing,
        Some(days) if days <= EXPIRY_URGENT_DAYS => Level::ExpiresNow,
        Some(days) if days <= EXPIRY_NOTICE_DAYS => Level::ExpiresSoon,
        _ => Level::Healthy,
    }
}

/// Asks Exchange servers whether they would take our mail. A route a tenant
/// set for itself is checked at public addresses only.
pub struct Probers {
    open: Prober,
    public: Prober,
}

impl Probers {
    pub fn new(cfg: &Config, dns: Arc<dyn DnsLookup>) -> Self {
        let hostname = &cfg.gateway.hostname;
        Self {
            open: Prober::new(hostname, Arc::clone(&dns)),
            public: Prober::new(hostname, dns).public_only(),
        }
    }

    fn of(&self, vetted: bool) -> &Prober {
        if vetted {
            &self.open
        } else {
            &self.public
        }
    }
}

#[async_trait::async_trait]
impl RouteCheck for Probers {
    async fn check(&self, route: &DomainRoute, vetted: bool) -> Option<DomainCheck> {
        match route.platform {
            Some(MailboxPlatform::ExchangeOnPrem { .. }) => {
                Some(verify_domain(route, self.of(vetted)).await)
            }
            _ => None,
        }
    }
}

/// Where alerts go: the event bus, or a test.
pub type Emit = Arc<dyn Fn(Event) + Send + Sync>;

/// `exchange.health`: probes every server on a schedule and watches for
/// tenants whose mail has stopped.
pub struct ExchangeMonitor {
    cfg: Arc<Config>,
    probers: Probers,
    messages: MessageLog,
    emit: Emit,
    board: HealthBoard,
    levels: BTreeMap<(Option<String>, String), Level>,
    stalled: BTreeMap<(String, &'static str), bool>,
}

impl ExchangeMonitor {
    /// `None` when `exchange.health.enabled` is off.
    pub fn from_config(
        cfg: &Arc<Config>,
        state: &State,
        dns: Arc<dyn DnsLookup>,
        emit: Emit,
    ) -> Option<Self> {
        cfg.exchange.health.enabled.then(|| Self {
            cfg: Arc::clone(cfg),
            probers: Probers::new(cfg, dns),
            messages: state.messages.clone(),
            emit,
            board: HealthBoard::default(),
            levels: BTreeMap::new(),
            stalled: BTreeMap::new(),
        })
    }

    /// The latest results, for the admin UI.
    pub fn board(&self) -> HealthBoard {
        self.board.clone()
    }

    pub fn readiness(&self) -> Arc<dyn ReadinessCheck> {
        Arc::new(ExchangeReady {
            board: self.board(),
            fail: self.cfg.exchange.health.fail_readiness,
        })
    }

    /// Check now and then every `exchange.health.interval_secs`. Call it
    /// once the metrics recorder is installed.
    pub fn spawn(self, shutdown: CancellationToken) {
        metrics::describe_gauge!(PROBE_OK, "1 when an Exchange server passed its last check");
        metrics::describe_gauge!(
            CERT_EXPIRY_DAYS,
            "Days until an Exchange server's certificate expires"
        );
        metrics::describe_gauge!(
            LAST_FLOW_AGE,
            "Seconds since mail last flowed for a tenant with an Exchange route"
        );
        let every = Duration::from_secs(self.cfg.exchange.health.interval_secs);
        let monitor = Arc::new(tokio::sync::Mutex::new(self));
        let retry = Duration::from_secs(5);
        tokio::spawn(supervise("exchange health", shutdown, retry, move || {
            let monitor = Arc::clone(&monitor);
            async move {
                let mut tick = tokio::time::interval(every);
                loop {
                    tick.tick().await;
                    monitor.lock().await.pass(OffsetDateTime::now_utc()).await;
                }
            }
        }));
    }

    /// One round of probes and the flow check.
    pub async fn pass(&mut self, now: OffsetDateTime) {
        let hosts = self.probe_all(now).await;
        self.report_hosts(&hosts);
        self.board.set_hosts(hosts);
        let flows = self.flows(now).await;
        self.report_flows(&flows, now);
        self.board.set_flows(flows);
    }

    fn exchange_routes(&self) -> impl Iterator<Item = DomainRoute> {
        self.cfg
            .live()
            .routes()
            .into_iter()
            .filter(|route| matches!(route.platform, Some(MailboxPlatform::ExchangeOnPrem { .. })))
    }

    async fn probe_all(&self, now: OffsetDateTime) -> Vec<HostHealth> {
        // Built before streaming, so the whole pass stays `Send`.
        let routes: Vec<DomainRoute> = self.exchange_routes().collect();
        let mut probes = Vec::new();
        for route in &routes {
            for host in route.platform.iter().flat_map(|p| p.delivery_hosts()) {
                probes.push(self.probe_one(route, host, now));
            }
        }
        futures::stream::iter(probes)
            .buffered(CONCURRENT)
            .collect()
            .await
    }

    async fn probe_one(&self, route: &DomainRoute, host: &str, now: OffsetDateTime) -> HostHealth {
        let vetted = self.cfg.live().route_vetted(&route.domain);
        let prober = self.probers.of(vetted);
        HostHealth {
            tenant_id: self.cfg.live().owner(&route.domain),
            domain: route.domain.clone(),
            checked_at: now.unix_timestamp(),
            result: probe(host, route, prober).await,
        }
    }

    /// Metrics are per server. Events are per server and tenant, when the
    /// worst result over the tenant's domains changes.
    fn report_hosts(&mut self, hosts: &[HostHealth]) {
        let mut servers: BTreeMap<&str, (bool, Option<i64>)> = BTreeMap::new();
        let mut worst: BTreeMap<(Option<String>, String), &HostHealth> = BTreeMap::new();
        for health in hosts {
            let result = &health.result;
            let server = servers.entry(&result.host).or_insert((true, None));
            server.0 &= result.passed();
            server.1 = match (server.1, result.cert_expiry_days) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let key = (health.tenant_id.clone(), result.host.clone());
            let kept = worst.entry(key).or_insert(health);
            if level(result) > level(&kept.result) {
                *kept = health;
            }
        }
        for (host, (ok, days)) in servers {
            metrics::gauge!(PROBE_OK, "host" => host.to_string()).set(f64::from(u8::from(ok)));
            if let Some(days) = days {
                metrics::gauge!(CERT_EXPIRY_DAYS, "host" => host.to_string()).set(days as f64);
            }
        }
        for (key, health) in worst {
            let result = &health.result;
            let now = level(result);
            let before = self.levels.insert(key.clone(), now);
            if now == before.unwrap_or(Level::Healthy) {
                continue;
            }
            let message = result.problem.as_ref().or(result.warning.as_ref());
            let detail = match message {
                Some(message) => format!("{}: {message}", health.domain),
                None => "The check passed: mail can be delivered.".into(),
            };
            let (tenant, host) = key;
            self.alert(tenant.as_deref(), host, now == Level::Healthy, detail);
        }
    }

    /// When mail last flowed for each tenant that has an Exchange route. A
    /// tenant with nothing in the message log is not judged: it may not have
    /// moved its mail yet, and the wizard's check covers a new connector.
    async fn flows(&self, now: OffsetDateTime) -> Vec<FlowHealth> {
        let mut tenants: Vec<String> = self
            .exchange_routes()
            .filter_map(|route| self.cfg.live().owner(&route.domain))
            .collect();
        tenants.sort();
        tenants.dedup();
        let health = &self.cfg.exchange.health;
        let hours = BusinessHours {
            start: health.business_start_hour,
            end: health.business_end_hour,
        };
        let window = i64::try_from(health.flow_window_mins).unwrap_or(i64::MAX);
        let messages = self.messages.clone();
        let read = tokio::task::spawn_blocking(move || {
            let mut flows = Vec::new();
            for tenant_id in tenants {
                for direction in [Direction::Inbound, Direction::Outbound] {
                    let last = messages.last_flow(&tenant_id, direction)?;
                    flows.push((tenant_id.clone(), direction, last));
                }
            }
            currawong_store::Result::Ok(flows)
        });
        let flows = match read.await {
            Ok(Ok(flows)) => flows,
            Ok(Err(err)) => {
                tracing::error!(%err, "message log not read, mail flow not checked");
                return self.board.flows();
            }
            Err(err) => {
                tracing::error!(%err, "message log not read, mail flow not checked");
                return self.board.flows();
            }
        };
        flows
            .into_iter()
            .map(|(tenant_id, direction, last)| {
                let since = last.and_then(|at| OffsetDateTime::from_unix_timestamp(at).ok());
                let quiet = since.map(|at| hours.between(at, now).whole_minutes());
                FlowHealth {
                    tenant_id,
                    direction,
                    last,
                    stalled: window > 0 && quiet.is_some_and(|minutes| minutes >= window),
                }
            })
            .collect()
    }

    fn report_flows(&mut self, flows: &[FlowHealth], now: OffsetDateTime) {
        for flow in flows {
            let Some(last) = flow.last else { continue };
            let (label, name, what) = match flow.direction {
                Direction::Inbound => ("inbound", "inbound-flow", "delivered to Exchange"),
                Direction::Outbound => ("outbound", "outbound-flow", "received from Exchange"),
            };
            let age = (now.unix_timestamp() - last).max(0);
            metrics::gauge!(LAST_FLOW_AGE, "tenant" => flow.tenant_id.clone(), "direction" => label)
                .set(age as f64);
            let key = (flow.tenant_id.clone(), name);
            let before = self.stalled.insert(key, flow.stalled).unwrap_or(false);
            if flow.stalled == before {
                continue;
            }
            let detail = if flow.stalled {
                format!(
                    "No mail has been {what} for {} minutes of business hours. Check the \
                     connectors and, for inbound mail, the MX records.",
                    self.cfg.exchange.health.flow_window_mins
                )
            } else {
                format!("Mail is being {what} again.")
            };
            self.alert(Some(&flow.tenant_id), name.into(), !flow.stalled, detail);
        }
    }

    fn alert(&self, tenant: Option<&str>, host: String, healthy: bool, detail: String) {
        if healthy {
            tracing::info!(tenant, %host, %detail, "Exchange health recovered");
        } else {
            tracing::warn!(tenant, %host, %detail, "Exchange health alert");
        }
        (self.emit)(Event::new(
            tenant,
            EventKind::ExchangeHealthChanged {
                host,
                healthy,
                detail,
            },
        ));
    }
}

/// Fails while any server fails its probe. Advisory unless
/// `exchange.health.fail_readiness`.
struct ExchangeReady {
    board: HealthBoard,
    fail: bool,
}

#[async_trait::async_trait]
impl ReadinessCheck for ExchangeReady {
    fn name(&self) -> &'static str {
        "exchange"
    }

    fn advisory(&self) -> bool {
        !self.fail
    }

    async fn check(&self) -> Result<(), String> {
        let failing: Vec<String> = self
            .board
            .hosts()
            .into_iter()
            .filter(|health| !health.result.passed())
            .map(|health| format!("{} for {}", health.result.host, health.domain))
            .collect();
        if failing.is_empty() {
            Ok(())
        } else {
            Err(failing.join(", "))
        }
    }
}
