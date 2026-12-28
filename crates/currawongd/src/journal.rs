//! Monitor mode through Exchange journaling: unwrap each journal report, scan
//! the message inside as if it had come through the gateway, record what
//! would have happened, and stop. Nothing here can deliver, hold or answer a
//! message: the copy goes from the scan straight to `done`.
use crate::{pipeline::Pipeline, scheduler::headers, state::record_verdict};
use currawong_core::{
    config::{Config, TenantConfig},
    telemetry::JOURNAL_UNREADABLE_TOTAL,
    Direction, ScanReport, Verdict,
};
use currawong_integrations::export::{emit, Event, EventKind};
use currawong_policy::{canonical_domain, evaluate_message, Context, MessageDecision};
use currawong_smtp::{
    delivery::route::is_public,
    hops::received_from,
    journal::{unwrap_envelope_journal, JournalItem},
    session::JOURNAL_PIPELINE,
};
use currawong_spool::{Envelope, Spool, SpoolState};
use std::{borrow::Cow, sync::Arc, time::Duration};
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;

/// Pipeline labels of a report that is finished with.
const RECORDED: &str = "journal_recorded";
const UNREADABLE: &str = "journal_unreadable";
/// Between tries when the scanner is not available.
const RETRY: time::Duration = time::Duration::minutes(5);

pub(crate) fn is_journal(env: &Envelope) -> bool {
    env.pipeline == JOURNAL_PIPELINE
}

pub(crate) async fn process(
    spool: &Spool,
    pipeline: &Pipeline,
    env: Envelope,
) -> Result<(), String> {
    let raw = spool
        .read_body(&env.id)
        .await
        .map_err(|err| err.to_string())?;
    let (raw, item) = tokio::task::spawn_blocking(move || {
        let item = unwrap_envelope_journal(&raw);
        (raw, item)
    })
    .await
    .map_err(|err| format!("journal report not read: {err}"))?;
    let item = match item {
        Ok(item) => item,
        Err(err) => return unreadable(spool, pipeline, env, &raw, &err.to_string()).await,
    };
    let tenant = tenant_of(&pipeline.cfg, &env);
    let observed = as_received(&env, &item, tenant.as_ref());
    let original = &item.original;
    let (report, decision) = pipeline.assess(&observed, original, None).await;
    // The scanner was not there to give a verdict. Nobody is waiting for
    // this copy, so try again before settling for `defer` in the record.
    let deferred = decision
        .decisions
        .iter()
        .any(|d| matches!(d.verdict, Verdict::Defer { .. }));
    if deferred && env.attempts < pipeline.cfg.scanner.max_scan_deferrals {
        return retry_later(spool, env).await;
    }
    let score = report.spam.as_ref().map(|spam| spam.total);
    let mut clean = Vec::new();
    for group in decision.split() {
        let recipients: Vec<String> = group.iter().map(|d| d.recipient.clone()).collect();
        let verdict = &group[0].verdict;
        crate::state::record_trials(pipeline, &env.id, &group).await;
        tracing::info!(
            id = %env.id, ?verdict, explanation = %group[0].explanation.join("; "),
            "journal copy scanned"
        );
        let event = Event::message_verdict(
            env.tenant_id.as_deref(),
            &env.id,
            observed.direction,
            &observed.mail_from,
            &recipients,
            verdict,
        )
        .with_monitor(true)
        .with_classification(report.marking.as_ref().and_then(|m| m.classification));
        record_verdict(pipeline, &event, &observed, original, score).await;
        emit(event);
        if *verdict == Verdict::Deliver {
            clean.extend(recipients);
        }
    }
    // The trial learns who writes to whom, as it would in front of the
    // mailboxes; otherwise every sender would stay a first-time sender.
    if let Some(sender) = pipeline.history_sender(&observed, original, &report) {
        pipeline.record_delivery(&observed, &sender, clean).await;
    }
    finish(spool, env, RECORDED).await
}

/// Kept in the spool and recorded where an operator will see it: the log, the
/// `currawong_journal_unreadable_total` counter, the message log, the trial
/// report and the event export. Never answered.
async fn unreadable(
    spool: &Spool,
    pipeline: &Pipeline,
    env: Envelope,
    raw: &[u8],
    reason: &str,
) -> Result<(), String> {
    metrics::counter!(JOURNAL_UNREADABLE_TOTAL).increment(1);
    tracing::error!(id = %env.id, tenant = ?env.tenant_id, %reason, "journal report not read, kept in the spool");
    let event = Event::new(
        env.tenant_id.as_deref(),
        EventKind::MessageVerdict {
            message_id: env.id.to_string(),
            direction: "inbound".into(),
            mail_from: env.mail_from.clone(),
            rcpt_to: env.rcpt_to.clone(),
            verdict: "unreadable".into(),
            reason: Some(reason.to_string()),
            monitor: true,
            classification: None,
        },
    );
    record_verdict(pipeline, &event, &env, raw, None).await;
    emit(event);
    finish(spool, env, UNREADABLE).await
}

async fn retry_later(spool: &Spool, mut env: Envelope) -> Result<(), String> {
    env.attempts = env.attempts.saturating_add(1);
    env.next_attempt_at = Some(OffsetDateTime::now_utc() + RETRY);
    spool.update(&env).await.map_err(|err| err.to_string())?;
    spool
        .transition(&env.id, SpoolState::Deferred)
        .await
        .map_err(|err| err.to_string())
}

async fn finish(spool: &Spool, mut env: Envelope, label: &str) -> Result<(), String> {
    env.pipeline = label.into();
    spool.update(&env).await.map_err(|err| err.to_string())?;
    spool
        .transition(&env.id, SpoolState::Done)
        .await
        .map_err(|err| err.to_string())
}

fn tenant_of(cfg: &Config, env: &Envelope) -> Option<TenantConfig> {
    cfg.live().tenant(env.tenant_id.as_deref()?)
}

fn owns(tenant: Option<&TenantConfig>, address: &str) -> bool {
    let Some((_, domain)) = address.rsplit_once('@') else {
        return false;
    };
    let domain = canonical_domain(domain);
    tenant.is_some_and(|t| t.domains.iter().any(|d| canonical_domain(d) == domain))
}

/// The envelope the original had, as far as the report and the original's
/// own trace fields tell. Still labelled as journal mail.
fn as_received(env: &Envelope, item: &JournalItem, tenant: Option<&TenantConfig>) -> Envelope {
    let fields = headers(&item.original);
    // Exchange's own word for "this came from outside", which it does not
    // accept from outside. Without it a forged colleague would pass for one.
    let anonymous = fields.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("x-ms-exchange-organization-authas")
            && value.eq_ignore_ascii_case("anonymous")
    });
    let mut out = env.clone();
    out.mail_from = item.sender.clone();
    out.rcpt_to = item.recipients.clone();
    out.direction = if owns(tenant, &item.sender) && !anonymous {
        Direction::Outbound
    } else {
        Direction::Inbound
    };
    if let Some((ip, helo)) = outside_hop(&fields, tenant) {
        out.remote_ip = ip;
        out.helo = helo;
    }
    out
}

/// The host outside the tenant's network that its servers took the message
/// from: the newest hop whose address is public and not the tenant's own.
/// Every field above that one was written by the tenant's servers.
fn outside_hop(
    fields: &[(String, String)],
    tenant: Option<&TenantConfig>,
) -> Option<(std::net::IpAddr, String)> {
    let own = |ip| tenant.is_some_and(|tenant| tenant.trusted_prefix(ip).is_some());
    fields
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("received"))
        .filter_map(|(_, value)| received_from(value))
        .find(|(ip, _)| is_public(ip) && !own(*ip))
}

impl Pipeline {
    /// The envelope sender checks see. Mail a tenant's own servers pass on
    /// for someone outside arrives from their address, where SPF can only
    /// fail, so it is judged by the host they took it from.
    pub(crate) fn sender_view<'a>(&self, env: &'a Envelope, raw: &[u8]) -> Cow<'a, Envelope> {
        if env.direction == Direction::Outbound || is_journal(env) {
            return Cow::Borrowed(env);
        }
        let Some(tenant) = self.cfg.live().trusted_tenant(env.remote_ip) else {
            return Cow::Borrowed(env);
        };
        match outside_hop(&headers(raw), Some(&tenant)) {
            Some((ip, helo)) => {
                let mut seen = env.clone();
                seen.remote_ip = ip;
                seen.helo = helo;
                Cow::Owned(seen)
            }
            None => Cow::Borrowed(env),
        }
    }

    /// Policy for a journal copy. The whole report belongs to the tenant that
    /// sent it, Bcc included, so nothing in it is decided for or recorded
    /// under another tenant, even one with mailboxes on this gateway.
    pub(crate) fn decide_journal(&self, env: &Envelope, report: &ScanReport) -> MessageDecision {
        let tenant = tenant_of(&self.cfg, env);
        let contexts: Vec<Context> = env
            .rcpt_to
            .iter()
            .map(|rcpt| Context {
                tenant_id: env.tenant_id.as_deref(),
                direction: if env.direction == Direction::Outbound && !owns(tenant.as_ref(), rcpt) {
                    Direction::Outbound
                } else {
                    Direction::Inbound
                },
                sender: &env.mail_from,
                sender_identity: None,
                recipient: rcpt,
            })
            .collect();
        let mut decision = evaluate_message(report, &contexts, &self.policies());
        decision.decisions = decision
            .decisions
            .into_iter()
            .map(|d| d.into_monitor())
            .collect();
        decision
    }
}

/// Say which tenants are only watched, and delete journal copies older than
/// `quarantine.retention_days`: they are whole messages kept for a trial.
/// Runs whether or not a tenant still journals, so copies outlive neither
/// the retention nor the trial.
pub fn start_monitoring(cfg: &Config, spool: &Arc<Spool>, shutdown: CancellationToken) {
    for tenant in cfg.relay.tenants.iter().filter(|tenant| tenant.monitors()) {
        tracing::warn!(
            tenant = %tenant.id,
            "tenant is in monitor mode: its mail is delivered whatever the verdict"
        );
    }
    let (spool, days) = (Arc::clone(spool), cfg.quarantine.retention_days);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(24 * 3600));
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tick.tick() => {}
            }
            let keep = time::Duration::days(i64::try_from(days).unwrap_or(i64::MAX).min(36_500));
            match purge_journal_copies(&spool, OffsetDateTime::now_utc() - keep).await {
                Ok(0) => {}
                Ok(copies) => tracing::info!(copies, "old journal copies removed"),
                Err(err) => tracing::error!(%err, "journal copy purge failed"),
            }
        }
    });
}

/// A finished journal copy. It is kept for as long as quarantined mail.
pub(crate) fn is_copy(env: &Envelope) -> bool {
    env.pipeline == RECORDED || env.pipeline == UNREADABLE
}

/// Delete finished journal copies received before `before`.
pub async fn purge_journal_copies(spool: &Spool, before: OffsetDateTime) -> Result<usize, String> {
    let done = spool
        .list(SpoolState::Done)
        .await
        .map_err(|err| err.to_string())?;
    let mut removed = 0;
    for env in done {
        if is_copy(&env) && env.received_at < before {
            spool
                .remove_done(&env.id)
                .await
                .map_err(|err| err.to_string())?;
            removed += 1;
        }
    }
    Ok(removed)
}
