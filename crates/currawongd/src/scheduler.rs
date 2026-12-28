//! Run the pipeline before delivery. Unscanned mail is never handed to the deliverer.
use currawong_core::{
    config::Config, Direction, MessageId, ScanReport, TlsRequirement, Verdict, SANDBOX_PENDING,
};
use currawong_integrations::export::{self, Event};
use currawong_policy::{canonical_domain, Action, Decision};
use currawong_quarantine::{Hold, QuarantineStore, RELEASE_HAM_PIPELINE, RELEASE_PIPELINE};
use currawong_smtp::delivery::{build_dsn, is_null_sender};
use currawong_spool::{Envelope, RcptStatus, Spool, SpoolState};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{io::Cursor, path::PathBuf};
use time::OffsetDateTime;

use crate::{encrypt, journal, pipeline::Pipeline, stamp::Relayed};

/// A copy made from a split plan and not yet acted on. Neither classified
/// nor delivered; the original's retry finishes it.
const SPLIT: &str = "split";

/// Tenant redirect and bcc are skipped once mail has passed through this
/// gateway this many times. Platform and mandatory ones always apply.
const MAX_OWN_HOPS: usize = 3;

/// Everything decided for a message whose recipients must be split. Saved
/// before any copy is made, so a retry finishes this plan instead of
/// deciding again under policies that may have changed.
#[derive(Debug, Serialize, Deserialize)]
struct Plan {
    /// Our headers for every copy: Authentication-Results (inbound), ARC
    /// set (modified inbound) or DKIM signatures (outbound).
    #[serde(default)]
    headers: Vec<String>,
    bounce: bool,
    groups: Vec<Vec<Decision>>,
    /// Delivered copies carry rewritten links. A retry rebuilds the same
    /// bytes, which the headers above were computed over.
    #[serde(default)]
    rewritten: bool,
    /// The authenticated From address to remember once the message is
    /// delivered, for BEC first-time sender checks.
    #[serde(default)]
    history_sender: Option<String>,
    /// Spam score, kept on quarantine index rows.
    #[serde(default)]
    score: Option<f64>,
    /// Our headers for copies to tenants in monitor mode, whose body is
    /// never rewritten.
    #[serde(default)]
    monitor_headers: Vec<String>,
    /// Scanned on an earlier pass. `headers` holds the stamp that says so,
    /// and no new one is issued.
    #[serde(default)]
    relayed: bool,
}

impl Plan {
    /// Deliver a message on the verdict of an earlier pass.
    fn relayed(env: &Envelope, stamp: Relayed) -> Self {
        let decide = |rcpt: &String| Decision {
            recipient: rcpt.clone(),
            tenant_id: Some(stamp.tenant_id.clone()),
            verdict: Verdict::Deliver,
            actions: Vec::new(),
            enforced: Vec::new(),
            matched: Vec::new(),
            explanation: vec![format!("already scanned as {}: deliver", stamp.first_id)],
            monitor: false,
        };
        Self {
            groups: vec![env.rcpt_to.iter().map(decide).collect()],
            headers: vec![stamp.header],
            relayed: true,
            bounce: false,
            rewritten: false,
            history_sender: None,
            score: None,
            monitor_headers: Vec::new(),
        }
    }
}

/// Everything in the spool that is due. One failing message is logged and
/// skipped; it does not stall the rest. Up to `scanner.max_concurrent` messages
/// are worked on at once.
pub async fn classify_pending(
    spool: &Spool,
    pipeline: &Pipeline,
    quarantine: &QuarantineStore,
) -> Result<(), String> {
    let mut due = Vec::new();
    for state in [SpoolState::Incoming, SpoolState::Deferred] {
        let found = spool.list(state).await.map_err(|err| err.to_string())?;
        let now = OffsetDateTime::now_utc();
        due.extend(found.into_iter().filter(|env| is_due(env, now)));
    }
    let (released, due): (Vec<_>, Vec<_>) = due.into_iter().partition(is_release);
    let parallel = pipeline.cfg.scanner.max_concurrent.max(1);
    futures::stream::iter(due)
        .for_each_concurrent(parallel, |env| async move {
            classify_new(spool, pipeline, quarantine, &env.id).await
        })
        .await;
    for env in released {
        classify_new(spool, pipeline, quarantine, &env.id).await;
    }
    Ok(())
}

/// Scan mail that has come in, mail whose scan was put off until now, a
/// journal report, or a release.
fn is_due(env: &Envelope, now: OffsetDateTime) -> bool {
    match env.state {
        SpoolState::Incoming => pending_scan(env) || is_release(env) || journal::is_journal(env),
        SpoolState::Deferred => {
            (env.pipeline == "scan_defer" || journal::is_journal(env))
                && env.next_attempt_at.is_none_or(|when| when <= now)
        }
        _ => false,
    }
}

/// Work on one message, once there is room. Nothing happens when it is not due
/// or somebody has it in hand. What fails here is found again by
/// [`classify_pending`].
pub async fn classify_new(
    spool: &Spool,
    pipeline: &Pipeline,
    quarantine: &QuarantineStore,
    id: &MessageId,
) {
    let Some(_claim) = pipeline.claim(id.as_str()) else {
        return;
    };
    // Read only now: whoever had it before may have finished it.
    let Ok(env) = spool.load(id).await else {
        return;
    };
    if !is_due(&env, OffsetDateTime::now_utc()) {
        return;
    }
    let size = match spool_body(spool, &env) {
        Some(path) => tokio::fs::metadata(path).await.map_or(0, |meta| meta.len()),
        None => 0,
    };
    let Some(_room) = pipeline.room_for(size).await else {
        return;
    };
    let result = if is_release(&env) {
        deliver_released(spool, pipeline, quarantine, env).await
    } else if journal::is_journal(&env) {
        journal::process(spool, pipeline, env).await
    } else {
        classify_one(spool, pipeline, quarantine, env).await
    };
    if let Err(err) = result {
        tracing::error!(%id, %err, "message not handled, will retry");
    }
}

fn is_release(env: &Envelope) -> bool {
    env.pipeline == RELEASE_PIPELINE || env.pipeline == RELEASE_HAM_PIPELINE
}

/// A message released from quarantine is delivered without running policy
/// again, so this one release cannot be quarantined a second time, but with
/// what the decision that held it required: its TLS requirement, and the
/// same encrypt step as first delivery when it asked for encryption. Mail
/// that still cannot be encrypted is held again, never sent in clear, and
/// the item it was released from gets a `release_failed` audit row. The
/// release itself is in the quarantine audit trail; a spam release trains
/// the Bayes classifier as ham. Inbound mail keeps the headers it was held
/// with; outbound mail is signed now.
async fn deliver_released(
    spool: &Spool,
    pipeline: &Pipeline,
    quarantine: &QuarantineStore,
    mut env: Envelope,
) -> Result<(), String> {
    // Without its item there is no telling what the policy required.
    let item = quarantine
        .released_item(&env)
        .map_err(|err| err.to_string())?
        .ok_or("quarantine item of this release not found")?;
    if let Some(sandbox) = &pipeline.sandbox {
        sandbox.copied(&item.message_id, env.id.as_str()).await;
    }
    let raw = spool
        .read_body(&env.id)
        .await
        .map_err(|err| err.to_string())?;
    // Only a spam release says the classifier was wrong about spam.
    if env.pipeline == RELEASE_HAM_PIPELINE {
        pipeline.learn_released(&env, &raw).await;
    }
    env.tls = env.tls.max(item.tls);
    if let Some(mode) = item.encrypt {
        let id = env.id.clone();
        let fallback = encrypt::Fallback {
            store: quarantine,
            hold: Hold {
                message_id: id.clone(),
                tenant_id: item.tenant_id.clone(),
                queue: item.queue.clone(),
                reason: String::new(),
                reasons: item.reasons.clone(),
                sender: env.mail_from.clone(),
                recipients: env.rcpt_to.clone(),
                score: item.score,
                direction: env.direction,
                headers: env.prepend_headers.clone(),
                tls: env.tls,
                encrypt: Some(mode),
            },
        };
        // Released mail is not rewritten (#29): recipients get the held bytes.
        encrypt::deliver_encrypted(spool, &fallback, pipeline, env, &raw, &raw, mode).await?;
        let held = spool.load(&id).await.map_err(|err| err.to_string())?;
        let applied = applied_verdict(quarantine, &held);
        let tenant = item.tenant_id.as_deref();
        let event = Event::message_verdict(
            tenant,
            &id,
            held.direction,
            &held.mail_from,
            &held.rcpt_to,
            &applied,
        );
        crate::state::record_verdict(pipeline, &event, &held, &raw, item.score).await;
        if let Verdict::Quarantine { reason } = applied {
            let now = OffsetDateTime::now_utc();
            if let Err(err) = quarantine.release_failed(&item, &reason, &id, now) {
                tracing::error!(%id, item = %item.id, %err, "release_failed audit row not written");
            }
        }
        return Ok(());
    }
    if env.direction == Direction::Outbound {
        let report = ScanReport::new(env.id.clone());
        env.prepend_headers = pipeline.delivery_headers(&env, &raw, &report).await?;
    }
    env.pipeline = "deliver".into();
    // A release has its own message id, so it gets its own log rows, written
    // before the delivery loop can see the message.
    let event = Event::message_verdict(
        item.tenant_id.as_deref(),
        &env.id,
        env.direction,
        &env.mail_from,
        &env.rcpt_to,
        &Verdict::Deliver,
    );
    crate::state::record_verdict(pipeline, &event, &env, &raw, item.score).await;
    spool.update(&env).await.map_err(|err| err.to_string())?;
    tracing::info!(id = %env.id, "released from quarantine, policy skipped");
    Ok(())
}

async fn classify_one(
    spool: &Spool,
    pipeline: &Pipeline,
    quarantine: &QuarantineStore,
    mut env: Envelope,
) -> Result<(), String> {
    // Held for the sandbox: scanning again before its results are in would
    // only repeat the work.
    if let (Some(sandbox), "scan_defer") = (&pipeline.sandbox, env.pipeline.as_str()) {
        if sandbox.waiting(env.id.as_str()).await {
            return Ok(());
        }
    }
    let raw = spool
        .read_body(&env.id)
        .await
        .map_err(|err| err.to_string())?;
    let body_path = spool_body(spool, &env);
    // A copy of the arrival bytes outlives a crash between storing
    // rewritten links and marking the message for delivery: put it back and
    // classify what arrived, not our own output.
    let original = original_path(spool, &env.id);
    let raw = match (tokio::fs::read(&original).await, body_path.as_deref()) {
        (Ok(saved), Some(path)) => {
            crate::pipeline::rewrite_body(path, &saved)
                .await
                .map_err(|err| format!("could not restore the original body: {err}"))?;
            let _ = tokio::fs::remove_file(&original).await;
            saved
        }
        _ => raw,
    };
    let raw = pipeline.strip_spooled(raw, body_path.as_deref()).await?;
    let (raw, relayed) = pipeline
        .take_stamps(&env, raw, body_path.as_deref())
        .await?;
    let plan_path = plan_path(spool, &env.id);
    let mut bimi_auth = None;
    // The body delivered copies get when links were rewritten. Quarantine
    // and bounces keep the original.
    let mut rewritten_body = None;
    let plan = match (tokio::fs::read(&plan_path).await, relayed) {
        (Ok(bytes), _) => {
            let plan: Plan = serde_json::from_slice(&bytes).map_err(|err| err.to_string())?;
            if plan.rewritten {
                // Every recipient of the plan, as on the first pass, though
                // the envelope may already be narrowed to the first group.
                let mut whole = env.clone();
                whole.rcpt_to = plan
                    .groups
                    .iter()
                    .flatten()
                    .map(|d| d.recipient.clone())
                    .collect();
                let mut report = ScanReport::new(env.id.clone());
                rewritten_body = pipeline.rewrite_urls(&whole, &raw, &mut report).await;
            }
            plan
        }
        (Err(_), Some(stamp)) => Plan::relayed(&env, stamp),
        (Err(_), None) => {
            let (report, decision, rewritten) = pipeline
                .assess_for_delivery(&env, &raw, body_path.as_deref())
                .await;
            bimi_auth = report.auth.clone();
            let mut groups: Vec<Vec<Decision>> = decision
                .split()
                .into_iter()
                .map(|group| group.into_iter().cloned().collect())
                .collect();
            let delivers = groups
                .iter()
                .flatten()
                .any(|d| matches!(d.applied(), Verdict::Deliver));
            if groups.iter().flatten().any(takes_rewritten) {
                rewritten_body = rewritten;
            }
            let headers = if !delivers {
                pipeline.auth_headers(&env, &report)
            } else {
                match pipeline
                    .delivery_headers_for(&env, &raw, rewritten_body.as_deref(), &report)
                    .await
                {
                    Ok(headers) => headers,
                    // Never send a tenant's mail unsigned when it has a key.
                    Err(reason) => {
                        tracing::error!(id = %env.id, %reason, "outbound signing failed, deferring");
                        for d in groups.iter_mut().flatten() {
                            if matches!(d.applied(), Verdict::Deliver) {
                                // Not a verdict on the mail, so not one
                                // monitor mode may only record.
                                d.monitor = false;
                                d.verdict = Verdict::Defer {
                                    reason: reason.clone(),
                                };
                            }
                        }
                        Vec::new()
                    }
                }
            };
            let plan = Plan {
                monitor_headers: match env.direction {
                    Direction::Inbound => pipeline.auth_headers(&env, &report),
                    Direction::Outbound => headers.clone(),
                },
                relayed: false,
                headers,
                bounce: bounce_allowed(&env, &report, &raw),
                history_sender: pipeline.history_sender(&env, &raw, &report),
                score: report.spam.as_ref().map(|spam| spam.total),
                groups,
                rewritten: rewritten_body.is_some(),
            };
            if plan.groups.len() > 1 {
                write_atomic(
                    &plan_path,
                    &serde_json::to_vec(&plan).map_err(|e| e.to_string())?,
                )
                .await?;
            }
            plan
        }
    };
    let delivered: Vec<String> = plan
        .groups
        .iter()
        .flatten()
        .filter(|d| matches!(d.verdict, Verdict::Deliver))
        .map(|d| d.recipient.clone())
        .collect();
    let history = plan
        .history_sender
        .clone()
        .map(|sender| (env.clone(), sender));
    if plan.groups.len() > 1 {
        // Copies get ids derived from the original and their recipients, so a
        // retry finds them instead of making more. They carry the plan's
        // decision and are not scanned again.
        for group in &plan.groups[1..] {
            let rcpts: Vec<String> = group.iter().map(|d| d.recipient.clone()).collect();
            let mut sorted = rcpts.clone();
            sorted.sort();
            let id = derived_id(&env.id, &sorted.join("\n"));
            if let Some(sandbox) = &pipeline.sandbox {
                sandbox.copied(env.id.as_str(), id.as_str()).await;
            }
            note_trials(pipeline, &env, &id, group).await;
            if let Ok(existing) = spool.load(&id).await {
                // A crash between making the copy and acting on it left it
                // marked `split`: finish it from the plan. It is never
                // classified on its own (its body may carry rewritten links).
                if existing.pipeline == SPLIT {
                    act(
                        spool, quarantine, pipeline, existing, &raw, &group[0], &plan, None,
                    )
                    .await?;
                }
                continue;
            }
            let mut copy = env.clone();
            copy.id = id;
            copy.state = SpoolState::Incoming;
            copy.next_attempt_at = None;
            copy.pipeline = SPLIT.into();
            narrow(&mut copy, &rcpts);
            tracing::info!(id = %env.id, split = %copy.id, "recipients differ, message split");
            let body = match &rewritten_body {
                Some(rewritten) if takes_rewritten(&group[0]) => rewritten.clone(),
                _ => raw.clone(),
            };
            spool
                .accept(copy.clone(), Cursor::new(body))
                .await
                .map_err(|err| err.to_string())?;
            act(
                spool, quarantine, pipeline, copy, &raw, &group[0], &plan, None,
            )
            .await?;
        }
        let rcpts: Vec<String> = plan.groups[0].iter().map(|d| d.recipient.clone()).collect();
        narrow(&mut env, &rcpts);
        spool.update(&env).await.map_err(|err| err.to_string())?;
        let _ = tokio::fs::remove_file(&plan_path).await;
    }
    let id = env.id.clone();
    let first = &plan.groups[0][0];
    note_trials(pipeline, &env, &id, &plan.groups[0]).await;
    let quarantined = matches!(first.applied(), Verdict::Quarantine { .. });
    let rewritten = rewritten_body.as_deref().filter(|_| takes_rewritten(first));
    act(
        spool,
        quarantine,
        pipeline,
        env,
        &raw,
        &plan.groups[0][0],
        &plan,
        rewritten,
    )
    .await?;
    if let (true, Some(auth)) = (quarantined, bimi_auth) {
        pipeline.queue_bimi(id, auth);
    }
    // Only once the message was handed to delivery.
    if let Some((env, sender)) = history {
        pipeline.record_delivery(&env, &sender, delivered).await;
    }
    Ok(())
}

/// What policies in a dry run would have done, once the message is through with
/// scanning: a later pass may find something else, and splits it anew.
async fn note_trials(pipeline: &Pipeline, env: &Envelope, id: &MessageId, group: &[Decision]) {
    let again = |d: &&Decision| {
        matches!(d.applied(), Verdict::Defer { .. })
            && (waits_for_sandbox(d) || env.attempts < pipeline.cfg.scanner.max_scan_deferrals)
    };
    let done: Vec<&Decision> = group.iter().filter(|d| !again(d)).collect();
    crate::state::record_trials(pipeline, id, &done).await;
}

/// Delivered copies carry rewritten links. Monitored mail is left as it came.
fn takes_rewritten(decision: &Decision) -> bool {
    !decision.monitor && matches!(decision.verdict, Verdict::Deliver)
}

/// `rewritten` replaces the spool body when the message is delivered.
#[allow(clippy::too_many_arguments)]
async fn act(
    spool: &Spool,
    quarantine: &QuarantineStore,
    pipeline: &Pipeline,
    mut env: Envelope,
    raw: &[u8],
    decision: &Decision,
    plan: &Plan,
    rewritten: Option<&[u8]>,
) -> Result<(), String> {
    let cfg = &pipeline.cfg;
    // The addresses decided about, before a redirect or bcc changes them.
    let recipients = env.rcpt_to.clone();
    tracing::info!(id = %env.id, explanation = %decision.explanation.join("; "), "policy decision");
    // Replace, never extend: a re-evaluated deferred message must not
    // carry a second set of our headers.
    env.prepend_headers = if decision.monitor {
        plan.monitor_headers.clone()
    } else {
        plan.headers.clone()
    };
    let finish = |env: &Envelope| {
        let id = env.id.clone();
        async move {
            spool
                .transition(&id, SpoolState::Done)
                .await
                .map_err(|err| err.to_string())
        }
    };
    // A message the scanner keeps deferring is held rather than retried
    // forever. Waiting for the sandbox is not a failed scan, and has its own
    // limit (`sandbox.max_wait_secs`).
    let capped;
    let verdict = match decision.applied() {
        Verdict::Defer { reason }
            if !waits_for_sandbox(decision) && env.attempts >= cfg.scanner.max_scan_deferrals =>
        {
            capped = Verdict::Quarantine {
                reason: format!("scan deferred {} times: {reason}", env.attempts),
            };
            &capped
        }
        verdict => verdict,
    };
    match verdict {
        Verdict::Deliver => {
            // Never delivered as is: the encrypted form, with any rewritten
            // links, goes out as new mail. The spooled body stays the original.
            if let Some(mode) = encrypt::requested(decision) {
                apply_actions(&mut env, decision, cfg, raw);
                let sent = rewritten.unwrap_or(raw);
                let fallback = encrypt::Fallback {
                    store: quarantine,
                    hold: hold_for(&env, decision, plan, decision.queue(), String::new()),
                };
                let original = env.clone();
                encrypt::deliver_encrypted(spool, &fallback, pipeline, env, raw, sent, mode)
                    .await?;
                let done = spool
                    .load(&original.id)
                    .await
                    .map_err(|err| err.to_string())?;
                let applied = applied_verdict(quarantine, &done);
                let event = verdict_event(&original, raw, decision, &recipients, &applied);
                crate::state::record_verdict(pipeline, &event, &original, raw, plan.score).await;
                export::emit(event);
                return Ok(());
            }
            let original = original_path(spool, &env.id);
            if let Some(body) = rewritten {
                let path = spool_body(spool, &env).ok_or("spool body missing")?;
                write_atomic(&original, raw).await?;
                crate::pipeline::rewrite_body(&path, body)
                    .await
                    .map_err(|err| format!("could not store rewritten links: {err}"))?;
            }
            apply_actions(&mut env, decision, cfg, raw);
            if !plan.relayed {
                let stamp = pipeline.stamp(spool, &env, decision, &recipients).await;
                env.prepend_headers.extend(stamp);
            }
            env.pipeline = "deliver".into();
            // These were tries at a scan. Delivery counts its own.
            env.attempts = 0;
            // Logged before the envelope says `deliver`: from then on the
            // delivery loop may finish it, and its result needs these rows.
            let event = verdict_event(&env, raw, decision, &recipients, verdict);
            crate::state::record_verdict(pipeline, &event, &env, raw, plan.score).await;
            spool.update(&env).await.map_err(|err| err.to_string())?;
            if rewritten.is_some() {
                let _ = tokio::fs::remove_file(&original).await;
            }
        }
        Verdict::Defer { reason } => {
            env.pipeline = "scan_defer".into();
            let wait = if waits_for_sandbox(decision) {
                std::time::Duration::from_secs(cfg.sandbox.poll_secs)
            } else {
                env.attempts = env.attempts.saturating_add(1);
                scan_retry(env.attempts)
            };
            env.next_attempt_at = Some(OffsetDateTime::now_utc() + wait);
            tracing::info!(id = %env.id, %reason, "scan deferred");
            spool.update(&env).await.map_err(|err| err.to_string())?;
            if env.state != SpoolState::Deferred {
                spool
                    .transition(&env.id, SpoolState::Deferred)
                    .await
                    .map_err(|err| err.to_string())?;
            }
        }
        Verdict::Quarantine { reason } => {
            // A scan that never completed is a scan failure, whatever the
            // deferring policy named.
            let queue = if matches!(decision.verdict, Verdict::Defer { .. }) {
                Some("scan-failed")
            } else {
                decision.queue()
            };
            let reason = match queue {
                Some(queue) => format!("{reason} (queue {queue})"),
                None => reason.clone(),
            };
            let hold = hold_for(&env, decision, plan, queue, reason.clone());
            quarantine
                .hold(&hold, raw, OffsetDateTime::now_utc())
                .await
                .map_err(|err| err.to_string())?;
            env.pipeline = "quarantine".into();
            spool.update(&env).await.map_err(|err| err.to_string())?;
            finish(&env).await?;
            tracing::info!(id = %env.id, %reason, "quarantined");
        }
        // Mail is already accepted, so a reject is a bounce, and only to a
        // sender we can trust; anything else would be backscatter.
        Verdict::Reject { code, reason } => {
            // The policy id stays in our log, not in mail to the sender.
            let detail = format!("{code} message refused by recipient policy");
            env.rcpt_status = env
                .rcpt_to
                .iter()
                .map(|address| RcptStatus {
                    address: address.clone(),
                    status: "perm".into(),
                    detail: detail.clone(),
                })
                .collect();
            if plan.bounce && !env.dsn_sent {
                let dsn = bounce(&env, cfg);
                if spool.load(&dsn.id).await.is_err() {
                    let body = build_dsn(&cfg.gateway.hostname, &env, raw, &env.rcpt_status);
                    spool
                        .accept(dsn, Cursor::new(body))
                        .await
                        .map_err(|err| err.to_string())?;
                }
                env.dsn_sent = true;
            } else if !plan.bounce {
                tracing::info!(id = %env.id, "sender not verified, rejected without a bounce");
            }
            env.pipeline = "reject".into();
            spool.update(&env).await.map_err(|err| err.to_string())?;
            finish(&env).await?;
            tracing::info!(id = %env.id, policy = %reason, %detail, "rejected");
        }
        Verdict::Discard => {
            env.pipeline = "discard".into();
            spool.update(&env).await.map_err(|err| err.to_string())?;
            finish(&env).await?;
            tracing::info!(id = %env.id, "discarded");
        }
    }
    let event = verdict_event(&env, raw, decision, &recipients, verdict);
    if !matches!(verdict, Verdict::Deliver) {
        crate::state::record_verdict(pipeline, &event, &env, raw, plan.score).await;
    }
    export::emit(event);
    Ok(())
}

/// When to scan again after so many tries. A clamd that restarts or a name
/// server that missed one question costs a moment, and a long outage no more
/// than a scan every five minutes.
fn scan_retry(attempts: u32) -> std::time::Duration {
    let doubled = 15u64.saturating_mul(1 << attempts.saturating_sub(1).min(10));
    std::time::Duration::from_secs(doubled.min(300))
}

/// The floor deferred this message until the sandbox has results. Told by the
/// floor rule, not the reason: a policy may be named `sandbox_pending` too,
/// but policy ids cannot contain a colon.
fn waits_for_sandbox(decision: &Decision) -> bool {
    let rule = format!("floor:{SANDBOX_PENDING}");
    decision.matched.iter().any(|matched| matched.id == rule)
}

/// The event for a verdict applied to `recipients` or, in monitor mode, the
/// one that would have been.
fn verdict_event(
    env: &Envelope,
    raw: &[u8],
    decision: &Decision,
    recipients: &[String],
    verdict: &Verdict,
) -> Event {
    Event::message_verdict(
        decision.tenant_id.as_deref().or(env.tenant_id.as_deref()),
        &env.id,
        env.direction,
        &env.mail_from,
        recipients,
        if decision.monitor {
            &decision.verdict
        } else {
            verdict
        },
    )
    .with_monitor(decision.monitor)
    // Read again, not kept: the decision may come from an earlier pass.
    .with_classification(currawong_dlp::pspf::inspect(raw).classification)
}

/// What became of a message the encrypt step finished: mail that could not
/// be encrypted was held.
fn applied_verdict(quarantine: &QuarantineStore, done: &Envelope) -> Verdict {
    if done.pipeline == "quarantine" {
        Verdict::Quarantine {
            reason: quarantine.reason(done.id.as_str()).unwrap_or_default(),
        }
    } else {
        Verdict::Deliver
    }
}

/// Bounce only to senders we can stand behind: our own authenticated users,
/// or a sender SPF or DMARC vouched for. Never to the null sender or to
/// automatic mail.
fn bounce_allowed(env: &Envelope, report: &ScanReport, raw: &[u8]) -> bool {
    if is_null_sender(&env.mail_from) {
        return false;
    }
    let auto = headers(raw).iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("auto-submitted") && !value.trim().eq_ignore_ascii_case("no")
    });
    if auto {
        return false;
    }
    let submitted = env.direction == Direction::Outbound || env.tenant_id.is_some();
    let verified = report.auth.as_ref().is_some_and(|auth| {
        auth.spf.result.eq_ignore_ascii_case("pass")
            || auth.dmarc.result.eq_ignore_ascii_case("pass")
    });
    submitted || verified
}

/// The DSN envelope: from the null sender, back to the original sender, under
/// an id derived from the original so a retry cannot queue a second one.
fn bounce(env: &Envelope, cfg: &Config) -> Envelope {
    let mut dsn = env.clone();
    dsn.id = derived_id(&env.id, "dsn");
    dsn.mail_from = String::new();
    // The gateway sends the bounce; it is not the submitting user's mail.
    dsn.authenticated_as = None;
    dsn.rcpt_to = vec![env.mail_from.clone()];
    dsn.received_at = OffsetDateTime::now_utc();
    dsn.remote_ip = std::net::Ipv4Addr::LOCALHOST.into();
    dsn.helo = cfg.gateway.hostname.clone();
    dsn.attempts = 0;
    dsn.next_attempt_at = None;
    dsn.state = SpoolState::Incoming;
    dsn.direction = Direction::Inbound;
    dsn.tls_version = None;
    dsn.tls_cipher = None;
    dsn.rcpt_status = Vec::new();
    dsn.prepend_headers = Vec::new();
    dsn.dsn_sent = true;
    dsn.tls = TlsRequirement::None;
    dsn.pipeline = "pending".into();
    dsn
}

/// The quarantine index entry for `env` under `decision`.
fn hold_for(
    env: &Envelope,
    decision: &Decision,
    plan: &Plan,
    queue: Option<&str>,
    reason: String,
) -> Hold {
    Hold {
        message_id: env.id.clone(),
        tenant_id: decision.tenant_id.clone(),
        queue: queue.unwrap_or("policy").to_string(),
        reason,
        reasons: decision.explanation.clone(),
        sender: env.mail_from.clone(),
        recipients: env.rcpt_to.clone(),
        score: plan.score,
        direction: env.direction,
        headers: env.prepend_headers.clone(),
        tls: policy_tls(env.tls, decision),
        encrypt: encrypt::requested(decision),
    }
}

/// The stronger of `tls` and what the decision's require_tls and
/// require_dane actions ask for.
fn policy_tls(tls: TlsRequirement, decision: &Decision) -> TlsRequirement {
    decision
        .actions
        .iter()
        .fold(tls, |tls, action| match action {
            Action::RequireTls => tls.max(TlsRequirement::Required),
            Action::RequireDane => tls.max(TlsRequirement::Dane),
            _ => tls,
        })
}

/// A spool-safe id (26 upper-case hex characters) derived from another id.
pub(crate) fn derived_id(id: &MessageId, salt: &str) -> MessageId {
    let digest = Sha256::digest(format!("{id}\n{salt}"));
    MessageId(hex::encode_upper(digest)[..26].to_string())
}

/// The arrival bytes of a message whose rewritten body is being stored.
fn original_path(spool: &Spool, id: &MessageId) -> PathBuf {
    spool.root().join("rewrite").join(format!("{id}.eml"))
}

fn plan_path(spool: &Spool, id: &MessageId) -> PathBuf {
    spool.root().join("split").join(format!("{id}.json"))
}

async fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    let dir = path.parent().ok_or("plan path has no parent")?;
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(|err| err.to_string())?;
    let tmp = path.with_extension("json.tmp");
    let mut file = tokio::fs::File::create(&tmp)
        .await
        .map_err(|err| err.to_string())?;
    tokio::io::AsyncWriteExt::write_all(&mut file, bytes)
        .await
        .map_err(|err| err.to_string())?;
    file.sync_all().await.map_err(|err| err.to_string())?;
    tokio::fs::rename(&tmp, path)
        .await
        .map_err(|err| err.to_string())?;
    crate::pipeline::sync_dir(dir)
        .await
        .map_err(|err| err.to_string())
}

fn narrow(env: &mut Envelope, rcpts: &[String]) {
    env.rcpt_to = rcpts.to_vec();
    env.rcpt_status
        .retain(|status| rcpts.contains(&status.address));
}

/// Header, TLS, redirect and bcc actions, applied before delivery. Redirect and bcc
/// only reach the recipient tenant's domains or `policy.forward_domains`.
/// Tenant ones stop on mail that has looped through this gateway.
fn apply_actions(env: &mut Envelope, decision: &Decision, cfg: &Config, raw: &[u8]) {
    let looping = own_hops(raw, &cfg.gateway.hostname) >= MAX_OWN_HOPS;
    // Delivery defers rather than send this message without it.
    env.tls = policy_tls(env.tls, decision);
    let mut redirect = Vec::new();
    let mut bcc = Vec::new();
    for (action, enforced) in decision.actions.iter().zip(&decision.enforced) {
        match action {
            Action::AddHeader { name, value } => {
                env.prepend_headers.push(format!("{name}: {value}\r\n"))
            }
            Action::Redirect(to) | Action::Bcc(to) => {
                if !forward_allowed(cfg, decision.tenant_id.as_deref(), to) {
                    tracing::warn!(id = %env.id, %to, "policy forward target not allowed, skipped");
                } else if looping && !enforced {
                    tracing::warn!(id = %env.id, %to, "mail is looping, policy forward skipped");
                } else if matches!(action, Action::Redirect(_)) {
                    redirect.push(to.clone());
                } else {
                    bcc.push(to.clone());
                }
            }
            _ => {}
        }
    }
    if redirect.is_empty() && bcc.is_empty() {
        return;
    }
    let mut rcpts = if redirect.is_empty() {
        env.rcpt_to.clone()
    } else {
        redirect
    };
    for to in bcc {
        if !rcpts.contains(&to) {
            rcpts.push(to);
        }
    }
    rcpts.dedup();
    // Delivery reads rcpt_status when it has entries, so keep both in step.
    if !env.rcpt_status.is_empty() {
        env.rcpt_status = rcpts
            .iter()
            .map(|address| {
                env.rcpt_status
                    .iter()
                    .find(|s| &s.address == address)
                    .cloned()
                    .unwrap_or_else(|| RcptStatus {
                        address: address.clone(),
                        status: "pending".into(),
                        detail: String::new(),
                    })
            })
            .collect();
    }
    env.rcpt_to = rcpts;
}

fn forward_allowed(cfg: &Config, tenant: Option<&str>, to: &str) -> bool {
    let Some((_, domain)) = to.rsplit_once('@') else {
        return false;
    };
    let domain = canonical_domain(domain);
    let live = cfg.live();
    let owned = live
        .owner(&domain)
        .is_some_and(|owner| tenant.is_none_or(|id| owner == id));
    let local = tenant.is_none() && live.accepts(&domain);
    owned
        || local
        || cfg
            .policy
            .forward_domains
            .iter()
            .any(|d| canonical_domain(d) == domain)
}

/// Unfolded header fields of the message.
pub(crate) fn headers(raw: &[u8]) -> Vec<(String, String)> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let mut out: Vec<(String, String)> = Vec::new();
    for line in String::from_utf8_lossy(&raw[..end]).split('\n') {
        let line = line.trim_end_matches('\r');
        if line.starts_with([' ', '\t']) {
            if let Some((_, value)) = out.last_mut() {
                value.push(' ');
                value.push_str(line.trim());
            }
        } else if let Some((name, value)) = line.split_once(':') {
            out.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    out
}

/// `Received` fields this gateway wrote on delivery (`by <hostname> with ESMTP`).
fn own_hops(raw: &[u8], hostname: &str) -> usize {
    let marker = format!("by {} with esmtp", hostname.to_ascii_lowercase());
    headers(raw)
        .iter()
        .filter(|(name, value)| {
            name.eq_ignore_ascii_case("received") && value.to_ascii_lowercase().contains(&marker)
        })
        .count()
}

fn spool_body(spool: &Spool, env: &Envelope) -> Option<std::path::PathBuf> {
    let path = spool
        .root()
        .join(env.state.dir_name())
        .join(format!("{}.eml", env.id));
    path.exists().then_some(path)
}

/// Delivery is only legal once the pipeline has marked the message.
pub fn ready_to_deliver(env: &Envelope) -> bool {
    env.pipeline == "deliver"
}

pub fn pending_scan(env: &Envelope) -> bool {
    matches!(env.pipeline.as_str(), "pending" | "scan_defer" | "")
}
