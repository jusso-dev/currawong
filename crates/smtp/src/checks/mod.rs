//! Cheap pre-DATA checks. Each one can be left unset to disable it.
//! The session skips them for trusted tenant networks and authenticated
//! submission; `allow_cidrs` skips them for listed networks.
mod callout;
mod dnsbl;
mod greylist;
mod ratelimit;
mod reputation;

pub use callout::CalloutVerifier;
pub use dnsbl::DnsblCheck;
pub use greylist::{GreylistCheck, GreylistDecision};
pub use ratelimit::RateLimitCheck;
pub use reputation::Reputation;

use crate::dns::DnsLookup;
use async_trait::async_trait;
use currawong_core::{
    config::{ChecksConfig, Config},
    telemetry::REFUSALS_NOT_KEPT_TOTAL,
};
use ipnet::IpNet;
use std::{
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};
use tokio_util::sync::CancellationToken;

/// How often in-memory limiter keys, reputation entries and old greylist rows are pruned.
const HOUSEKEEPING_EVERY: Duration = Duration::from_secs(60);
/// Reputation changes fed back from pipeline verdicts. Only malware and spam
/// count against a sender: DMARC failures and policy quarantines are common
/// for forwarders and mailing lists and say little about the connecting host.
const SCORE_DELIVERED: f32 = -2.0;
const SCORE_SPAM: f32 = 5.0;
const SCORE_MALWARE: f32 = 10.0;

/// What a pipeline verdict says about the host that sent the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictSignal {
    /// Delivered. `dmarc_pass` is an aligned DMARC pass.
    Delivered {
        dmarc_pass: bool,
    },
    Malware,
    Spam,
    /// Blocked or deferred for a reason that does not reflect on the sender.
    Neutral,
}

#[derive(Debug, Clone)]
pub struct ConnCtx {
    pub ip: IpAddr,
    pub helo: String,
}

#[derive(Debug, Clone)]
pub struct RcptCtx {
    pub ip: IpAddr,
    pub mail_from: String,
    pub recipient: String,
}

#[derive(Debug, Clone)]
pub struct MailCtx {
    pub ip: IpAddr,
    pub mail_from: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum CheckResult {
    Pass,
    Score(f32),
    TempFail(String),
    Reject(String),
}

#[async_trait]
pub trait ConnectionCheck: Send + Sync {
    async fn on_connect(&self, ctx: &ConnCtx) -> CheckResult;
    async fn on_rcpt(&self, ctx: &RcptCtx) -> CheckResult;
    async fn on_mail(&self, _ctx: &MailCtx) -> CheckResult {
        CheckResult::Pass
    }
}

/// Whether a local recipient exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipientVerdict {
    Exists,
    DoesNotExist,
    /// This source does not know: ask the next one, else accept.
    NoOpinion,
}

/// A source of truth about local mailboxes: the recipient directory, or a
/// probe of the next hop.
#[async_trait]
pub trait RecipientVerifier: Send + Sync {
    async fn verify(&self, address: &str) -> RecipientVerdict;
}

/// Mail that was turned away, for whoever keeps a record of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub ip: IpAddr,
    pub helo: String,
    /// `<>` for the null sender. Empty when it was not given.
    pub mail_from: String,
    /// Those the answer was about. Empty when none was given.
    pub recipients: Vec<String>,
    pub reply: String,
    /// The tenant whose own server or user it was.
    pub tenant_id: Option<String>,
}

pub struct CheckStack {
    pub dnsbl: Option<DnsblCheck>,
    pub rate: Option<RateLimitCheck>,
    pub greylist: Option<GreylistCheck>,
    pub reputation: Option<Reputation>,
    /// Asked in order until one has an opinion.
    recipients: Vec<Arc<dyn RecipientVerifier>>,
    /// More checks, such as threat intelligence, run after the built-in ones.
    extra: Vec<Arc<dyn ConnectionCheck>>,
    allow: Vec<IpNet>,
    refused: Option<tokio::sync::mpsc::Sender<Refusal>>,
}

impl CheckStack {
    pub fn from_config(cfg: &Config, dns: Arc<dyn DnsLookup>) -> Result<Self, String> {
        Self::from_checks(&cfg.checks, dns)
    }

    pub fn from_checks(cfg: &ChecksConfig, dns: Arc<dyn DnsLookup>) -> Result<Self, String> {
        let allow = cfg
            .allow_cidrs
            .iter()
            .map(|cidr| {
                cidr.parse::<IpNet>()
                    .map_err(|err| format!("allow cidr {cidr}: {err}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let dnsbl = if cfg.dnsbl_enabled {
            Some(DnsblCheck::new(cfg.dnsbl.clone(), dns))
        } else {
            None
        };
        let rate = if cfg.ratelimit_enabled {
            Some(RateLimitCheck::new(cfg))
        } else {
            None
        };
        let greylist = if cfg.greylist_enabled {
            Some(
                GreylistCheck::open(&cfg.greylist_database, cfg.greylist_delay_secs)
                    .map_err(|err| err.to_string())?,
            )
        } else {
            None
        };
        let reputation = if cfg.reputation_enabled {
            Some(Reputation::new(
                cfg.reputation_reject_score,
                cfg.reputation_half_life_secs,
            ))
        } else {
            None
        };
        Ok(Self {
            dnsbl,
            rate,
            greylist,
            reputation,
            recipients: Vec::new(),
            extra: Vec::new(),
            allow,
            refused: None,
        })
    }

    pub fn with_recipient_verifier(mut self, verifier: Arc<dyn RecipientVerifier>) -> Self {
        self.recipients.push(verifier);
        self
    }

    /// Tell `refused` about mail that is turned away. Never waits for it.
    pub fn with_refusals(mut self, refused: tokio::sync::mpsc::Sender<Refusal>) -> Self {
        self.refused = Some(refused);
        self
    }

    pub(crate) fn refused(&self, refusal: impl FnOnce() -> Refusal) {
        if let Some(refused) = &self.refused {
            if refused.try_send(refusal()).is_err() {
                metrics::counter!(REFUSALS_NOT_KEPT_TOTAL).increment(1);
            }
        }
    }

    pub fn with_check(mut self, check: Arc<dyn ConnectionCheck>) -> Self {
        self.extra.push(check);
        self
    }

    pub fn disabled() -> Self {
        Self {
            dnsbl: None,
            rate: None,
            greylist: None,
            reputation: None,
            recipients: Vec::new(),
            extra: Vec::new(),
            allow: Vec::new(),
            refused: None,
        }
    }

    fn allowed(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.allow.iter().any(|net| net.contains(&ip))
    }

    pub async fn on_connect(&self, ctx: &ConnCtx) -> CheckResult {
        if self.allowed(ctx.ip) {
            return CheckResult::Pass;
        }
        if let Some(rate) = &self.rate {
            let result = rate.on_connect(ctx).await;
            if blocking(&result) {
                return result;
            }
        }
        if let Some(rep) = &self.reputation {
            let result = rep.on_connect(ctx).await;
            if blocking(&result) {
                return result;
            }
        }
        if let Some(dnsbl) = &self.dnsbl {
            let result = dnsbl.on_connect(ctx).await;
            if blocking(&result) {
                return result;
            }
        }
        for check in &self.extra {
            let result = check.on_connect(ctx).await;
            if blocking(&result) {
                return result;
            }
        }
        CheckResult::Pass
    }

    pub async fn on_mail(&self, ctx: &MailCtx) -> CheckResult {
        if self.allowed(ctx.ip) {
            return CheckResult::Pass;
        }
        if let Some(rate) = &self.rate {
            let result = rate.on_mail(ctx).await;
            if blocking(&result) {
                return result;
            }
        }
        for check in &self.extra {
            let result = check.on_mail(ctx).await;
            if blocking(&result) {
                return result;
            }
        }
        CheckResult::Pass
    }

    /// Whether a local mailbox exists. The session asks this first and for
    /// every sender, authenticated or not: it says nothing about the sender,
    /// and an address that does not exist should not wait out greylisting.
    pub async fn on_recipient(&self, address: &str) -> CheckResult {
        for verifier in &self.recipients {
            match verifier.verify(address).await {
                RecipientVerdict::Exists => break,
                RecipientVerdict::DoesNotExist => {
                    return CheckResult::Reject("550 5.1.1 no such mailbox here".into())
                }
                RecipientVerdict::NoOpinion => {}
            }
        }
        CheckResult::Pass
    }

    pub async fn on_rcpt(&self, ctx: &RcptCtx) -> CheckResult {
        if self.allowed(ctx.ip) {
            return CheckResult::Pass;
        }
        if let Some(greylist) = &self.greylist {
            let result = greylist.on_rcpt(ctx).await;
            if blocking(&result) {
                return result;
            }
        }
        for check in &self.extra {
            let result = check.on_rcpt(ctx).await;
            if blocking(&result) {
                return result;
            }
        }
        CheckResult::Pass
    }

    /// Feed a pipeline verdict back. Blocked mail raises the sending address's
    /// reputation score and delivered mail lowers it. A delivered message that
    /// passed aligned DMARC lets that sender domain skip greylisting from the
    /// same network.
    pub fn record_verdict(&self, ip: IpAddr, mail_from: &str, signal: VerdictSignal) {
        let delta = match signal {
            VerdictSignal::Delivered { .. } => SCORE_DELIVERED,
            VerdictSignal::Malware => SCORE_MALWARE,
            VerdictSignal::Spam => SCORE_SPAM,
            VerdictSignal::Neutral => 0.0,
        };
        if let Some(rep) = &self.reputation {
            if delta != 0.0 {
                rep.record(ip, delta);
            }
        }
        if let (Some(greylist), VerdictSignal::Delivered { dmarc_pass: true }) =
            (&self.greylist, signal)
        {
            if let Some((_, domain)) = mail_from.rsplit_once('@') {
                if let Err(err) = greylist.allow_aligned_dmarc(domain, ip) {
                    tracing::warn!(%err, "greylist DMARC allow-list update failed");
                }
            }
        }
    }

    /// Run `housekeeping` every minute on its own task until the stack is
    /// dropped, so the connect path never pays for it.
    pub fn spawn_housekeeping(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        self.spawn_housekeeping_with_shutdown(CancellationToken::new())
    }

    /// Run `housekeeping` every minute until `shutdown` is cancelled or the
    /// stack is dropped.
    pub fn spawn_housekeeping_with_shutdown(
        self: &Arc<Self>,
        shutdown: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let stack = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(HOUSEKEEPING_EVERY);
            tick.tick().await;
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tick.tick() => {}
                }
                let Some(stack) = stack.upgrade() else {
                    return;
                };
                stack.housekeeping();
            }
        })
    }

    /// Drop limiter keys whose buckets have refilled, reputation entries that
    /// have decayed to nothing, and expired greylist rows. Attacker-chosen
    /// addresses would otherwise grow these without bound.
    pub fn housekeeping(&self) {
        if let Some(rate) = &self.rate {
            rate.housekeeping();
        }
        if let Some(rep) = &self.reputation {
            rep.prune();
        }
        if let Some(greylist) = &self.greylist {
            let greylist = greylist.clone();
            let run = move || {
                if let Err(err) = greylist.expire() {
                    tracing::warn!(%err, "greylist expiry failed");
                }
            };
            match tokio::runtime::Handle::try_current() {
                Ok(handle) => {
                    handle.spawn_blocking(run);
                }
                Err(_) => run(),
            }
        }
    }
}

fn blocking(result: &CheckResult) -> bool {
    matches!(result, CheckResult::Reject(_) | CheckResult::TempFail(_))
}

/// IPv4 /24 or IPv6 /64. IPv4-mapped IPv6 addresses count as IPv4.
pub(crate) fn net_key(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let prefix = Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0);
            format!("{prefix}/64")
        }
    }
}
