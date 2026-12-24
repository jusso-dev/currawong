//! Is each Exchange server ready to take mail from this gateway? The probe
//! goes as far as `RCPT TO` and never sends a message, so it can run every
//! few minutes and from the onboarding wizard.
//!
//! This lives beside delivery, not in `currawong-integrations`, because it
//! must use delivery's own TLS rules and `currawong-smtp` may not depend on a
//! crate that depends on it. The daemon turns results into events, metrics
//! and `/readyz`.
use crate::{
    delivery::{client, pin::ServerCertificate},
    exchange_probe::{exchange, mail_from_null, rcpt_to, Prober, Stage, Trace},
};
use currawong_core::{
    config::{DomainRoute, MailboxPlatform},
    Direction,
};
use futures::StreamExt;
use rustls::{CertificateError, Error};
use serde::Serialize;
use std::{
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};
use time::OffsetDateTime;

/// One host's whole probe. Exchange delays a refusal by 5 seconds unless
/// told otherwise (`TarpitInterval`).
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(20);
/// Days before a certificate expires when the first alert is raised, and the
/// second.
pub const EXPIRY_NOTICE_DAYS: i64 = 30;
pub const EXPIRY_URGENT_DAYS: i64 = 7;
/// Hosts probed at once for one domain.
const CONCURRENT: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProbeResult {
    /// As configured: `host` or `host:port`.
    pub host: String,
    pub tcp_ok: bool,
    /// The server's greeting.
    pub banner: Option<String>,
    pub starttls: bool,
    /// The certificate passed the route's own check.
    pub cert_valid: bool,
    /// Whole days left. Negative once it has expired.
    pub cert_expiry_days: Option<i64>,
    /// What the server presented, valid or not, with the pins to copy.
    pub certificate: Option<ServerCertificate>,
    /// `RCPT TO:<postmaster@domain>` was accepted.
    pub rcpt_ok: bool,
    /// From the first lookup to the last reply.
    pub latency_ms: u64,
    /// What is wrong and what to do about it. `None` when mail can flow.
    pub problem: Option<String>,
    /// Mail flows, but the certificate expires within 30 days.
    pub warning: Option<String>,
}

impl ProbeResult {
    pub fn passed(&self) -> bool {
        self.problem.is_none()
    }
}

/// Probe one of `route`'s servers.
pub async fn probe(host: &str, route: &DomainRoute, prober: &Prober) -> ProbeResult {
    probe_within(host, route, prober, PROBE_TIMEOUT).await
}

/// [`probe`] with another time limit.
pub async fn probe_within(
    host: &str,
    route: &DomainRoute,
    prober: &Prober,
    limit: Duration,
) -> ProbeResult {
    let started = Instant::now();
    let mut trace = Trace::default();
    let recipient = format!("postmaster@{}", route.domain);
    let talk = async {
        let mut conn = prober.session(route, host, &mut trace).await?;
        trace.stage = Stage::Mail;
        let mail = mail_from_null(&mut conn).await?;
        client::expect_2xx(&mail, "MAIL FROM")?;
        trace.stage = Stage::Rcpt;
        let rcpt = rcpt_to(&mut conn, &recipient).await?;
        // The result is in, so a slow goodbye must not turn it into a timeout.
        tokio::spawn(async move { client::quit(&mut conn).await });
        client::expect_2xx(&rcpt, "RCPT TO")
    };
    let failure = match tokio::time::timeout(limit, talk).await {
        Ok(Ok(())) => None,
        Ok(Err(failure)) => Some(failure.detail),
        Err(_) => Some(format!("no answer within {} seconds", limit.as_secs())),
    };
    let seen = trace
        .certificate
        .as_ref()
        .and_then(|recorder| recorder.seen());
    let certificate = seen.as_ref().and_then(|seen| seen.certificate.clone().ok());
    let cert_error = seen.as_ref().and_then(|seen| seen.error.clone());
    let cert_expiry_days = certificate
        .as_ref()
        .map(|cert| cert.expiry_days(OffsetDateTime::now_utc()));
    let problem = failure.as_deref().map(|detail| {
        explain(&Failure {
            host,
            route,
            stage: trace.stage,
            detail: plain(detail),
            recipient: &recipient,
            certificate: certificate.as_ref(),
            cert_error: cert_error.as_ref(),
        })
    });
    let warning = match cert_expiry_days {
        Some(days) if problem.is_none() && days <= EXPIRY_NOTICE_DAYS => Some(format!(
            "The certificate on {host} expires in {days} days. Renew it before then: \
             Currawong will hold mail for this domain once it expires."
        )),
        _ => None,
    };
    ProbeResult {
        host: host.to_string(),
        tcp_ok: !matches!(
            trace.stage,
            Stage::Settings | Stage::Resolve | Stage::Connect
        ),
        banner: trace.banner,
        starttls: trace.starttls,
        cert_valid: seen.is_some() && cert_error.is_none(),
        cert_expiry_days,
        certificate,
        rcpt_ok: failure.is_none(),
        latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        problem,
        warning,
    }
}

struct Failure<'a> {
    host: &'a str,
    route: &'a DomainRoute,
    stage: Stage,
    detail: &'a str,
    recipient: &'a str,
    certificate: Option<&'a ServerCertificate>,
    cert_error: Option<&'a Error>,
}

/// The failure in words an Exchange administrator can act on.
fn explain(failure: &Failure<'_>) -> String {
    let Failure {
        host,
        route,
        detail,
        recipient,
        ..
    } = failure;
    match failure.stage {
        Stage::Settings => format!(
            "Currawong could not load this route's TLS files ({detail}). Check ca_file, \
             client_cert and client_key."
        ),
        Stage::Resolve => format!(
            "The name {host} could not be looked up ({detail}). Check the spelling, and that \
             Currawong's DNS server knows the name."
        ),
        Stage::Connect => format!(
            "Could not connect to {host} ({detail}). Check that the server is up, that the \
             Receive connector listens on this port, and that firewalls let Currawong in."
        ),
        Stage::Greeting => format!(
            "{host} accepted the connection but did not greet Currawong ({detail}). Check that \
             RemoteIPRanges on the \"Currawong Inbound\" connector lists this gateway's address."
        ),
        Stage::Starttls => format!(
            "{host} does not offer STARTTLS ({detail}). Mail is never sent to it without TLS. \
             Assign a certificate to the SMTP service (Enable-ExchangeCertificate -Services \
             SMTP) and check the \"Currawong Inbound\" connector allows Tls."
        ),
        Stage::Handshake => explain_handshake(failure),
        Stage::Mail | Stage::Rcpt if !is_reply(detail) => format!(
            "{host} stopped answering part way through the check ({detail}). Look for this \
             gateway's address in the Receive connector's protocol log."
        ),
        Stage::Mail => format!(
            "{host} refused a message from Currawong before any recipient ({detail}). Check \
             PermissionGroups on the \"Currawong Inbound\" connector."
        ),
        Stage::Rcpt if detail.starts_with('4') => format!(
            "{host} is turning mail away for now ({detail}). If this lasts, check the server for \
             low disk space or memory (back pressure)."
        ),
        Stage::Rcpt if is_unknown_recipient(detail) => format!(
            "{host} says {recipient} does not exist ({detail}). Every mail domain must accept \
             postmaster: add that address to a mailbox. If it does exist, check that {} is an \
             accepted domain there and that recipient data is up to date.",
            route.domain
        ),
        Stage::Rcpt => format!(
            "{host} refused mail for {recipient} ({detail}). Check that {} is an accepted domain \
             in Exchange and that the \"Currawong Inbound\" connector's PermissionGroups are right.",
            route.domain
        ),
    }
}

fn explain_handshake(failure: &Failure<'_>) -> String {
    let Failure {
        host,
        route,
        detail,
        ..
    } = failure;
    let (Some(cert), Some(error)) = (failure.certificate, failure.cert_error) else {
        // The certificate was accepted, or never came.
        return if detail.contains("CertificateRequired") {
            format!(
                "{host} asked Currawong for a client certificate and did not accept the answer \
                 ({detail}). Set client_cert and client_key on the route, or use the anonymous \
                 Receive connector."
            )
        } else {
            format!(
                "The TLS handshake with {host} failed ({detail}). Exchange must allow TLS 1.2 or \
                 later."
            )
        };
    };
    let (platform, name) = exchange(route).unwrap_or((&MailboxPlatform::M365, ""));
    let pins: &[_] = match platform {
        MailboxPlatform::ExchangeOnPrem { tls_pins, .. } => tls_pins,
        _ => &[],
    };
    if !pins.is_empty() && !cert.matches(pins) {
        return format!(
            "The certificate on {host} does not match any tls_pins entry. If it was renewed, \
             check the new certificate with the Exchange administrator, then pin {}.",
            cert.key_pin
        );
    }
    match error {
        Error::InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. },
        ) => format!(
            "The certificate on {host} expired on {}. Renew it and assign it to the SMTP service.",
            cert.not_after.date()
        ),
        Error::InvalidCertificate(
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. },
        ) => format!(
            "The certificate on {host} is not valid until {}. Check the clocks on both servers.",
            cert.not_before.date()
        ),
        Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        ) => format!(
            "The certificate on {host} is not for {name}: it names {}. Set tls_cert_name to a \
             name on the certificate, or assign the right certificate to the SMTP service.",
            if cert.names.is_empty() {
                "no host at all".to_string()
            } else {
                cert.names.join(", ")
            }
        ),
        _ => format!(
            "The certificate on {host} is not from an authority Currawong trusts ({error}). Set \
             ca_file to the authority that issued it, or check it with the Exchange administrator \
             and pin {}.",
            cert.key_pin
        ),
    }
}

/// Our own failures start with an enhanced status code for the DSN, which
/// means nothing to the reader here.
fn plain(detail: &str) -> &str {
    match detail.split_once(' ') {
        Some((code, rest))
            if code.contains('.') && !code.contains(|ch: char| ch.is_alphabetic()) =>
        {
            rest
        }
        _ => detail,
    }
}

/// `detail` quotes the server: it starts with a three-digit reply code.
fn is_reply(detail: &str) -> bool {
    detail
        .split_once(' ')
        .is_some_and(|(code, _)| code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()))
}

/// 5.1.1 (bad mailbox) or 5.1.10 (recipient not found): the codes Exchange
/// gives for an address it does not have. Other refusals are about the
/// connection or policy, and say nothing about the address.
pub(crate) fn is_unknown_recipient(reply: &str) -> bool {
    let mut words = reply.split_whitespace();
    words.next().is_some_and(|code| code.starts_with('5'))
        && matches!(words.next(), Some("5.1.1" | "5.1.10"))
}

/// Every server of one domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DomainCheck {
    pub domain: String,
    /// The domain may be marked active: every server passed.
    pub passed: bool,
    pub hosts: Vec<ProbeResult>,
    /// Each problem and warning, in host order.
    pub messages: Vec<String>,
}

/// The wizard's verify button: probe every server mail for the route would
/// be delivered to. One failing server fails the domain, because mail would
/// be sent to it in turn.
pub async fn verify_domain(route: &DomainRoute, prober: &Prober) -> DomainCheck {
    let targets = route
        .platform
        .as_ref()
        .map(MailboxPlatform::delivery_hosts)
        .unwrap_or_default();
    // Built before streaming, so the future is `Send` for a web handler.
    let probes: Vec<_> = targets
        .iter()
        .map(|host| probe(host, route, prober))
        .collect();
    let hosts: Vec<ProbeResult> = futures::stream::iter(probes)
        .buffered(CONCURRENT)
        .collect()
        .await;
    let mut messages: Vec<String> = hosts
        .iter()
        .flat_map(|host| host.problem.iter().chain(&host.warning).cloned())
        .collect();
    if hosts.is_empty() {
        messages.push(format!(
            "{} has no Exchange server to check: its route is not exchange_onprem.",
            route.domain
        ));
    }
    DomainCheck {
        domain: route.domain.clone(),
        passed: !hosts.is_empty() && hosts.iter().all(ProbeResult::passed),
        hosts,
        messages,
    }
}

/// The last probe of one server for one domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostHealth {
    pub tenant_id: Option<String>,
    pub domain: String,
    /// Unix time.
    pub checked_at: i64,
    pub result: ProbeResult,
}

/// When mail last flowed for a tenant with an Exchange route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FlowHealth {
    pub tenant_id: String,
    pub direction: Direction,
    /// Unix time. `None`: nothing in the message log yet.
    pub last: Option<i64>,
    /// Nothing for longer than `exchange.health.flow_window_mins` of
    /// business hours.
    pub stalled: bool,
}

/// The latest results, written by the daemon and read by the admin UI. Rows
/// carry their tenant: the reader applies its own scope.
#[derive(Clone, Default)]
pub struct HealthBoard(Arc<RwLock<(Vec<HostHealth>, Vec<FlowHealth>)>>);

impl HealthBoard {
    pub fn hosts(&self) -> Vec<HostHealth> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).0.clone()
    }

    pub fn flows(&self) -> Vec<FlowHealth> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).1.clone()
    }

    pub fn set_hosts(&self, hosts: Vec<HostHealth>) {
        self.0.write().unwrap_or_else(|e| e.into_inner()).0 = hosts;
    }

    pub fn set_flows(&self, flows: Vec<FlowHealth>) {
        self.0.write().unwrap_or_else(|e| e.into_inner()).1 = flows;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_two_no_such_recipient_codes_count() {
        assert!(is_unknown_recipient("550 5.1.1 User unknown"));
        assert!(is_unknown_recipient(
            "550 5.1.10 RESOLVER.ADR.RecipientNotFound; not found"
        ));
        for other in [
            "550 5.7.54 SMTP; Unable to relay recipient in non-accepted domain",
            "550 5.7.1 Unable to relay",
            "550 5.1.100 x",
            "550 no such user",
            "450 5.1.1 later",
            "452 4.3.1 Insufficient system resources",
            "",
        ] {
            assert!(!is_unknown_recipient(other), "{other}");
        }
    }
}
