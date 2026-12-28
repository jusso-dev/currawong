//! The daemon's use of the state database: verdicts and delivery results go
//! to the message log, and the recipient directory answers `RCPT TO`.
use crate::{recall, Pipeline};
use currawong_core::{MessageId, Verdict, VerdictChange, VerdictSink};
use currawong_integrations::export::{Event, EventKind};
use currawong_policy::{Decision, PolicySet};
use currawong_quarantine::Hold;
use currawong_smtp::{
    checks::{RecipientVerdict, RecipientVerifier},
    delivery::DeliveryObserver,
};
use currawong_spool::Envelope;
use currawong_store::{
    recipients::normalise,
    refusals::{MAX_ROWS, MAX_TENANT_ROWS},
    Lookup, MessageLog, NewMessage, RecipientDirectory, State, Trial,
};
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

/// The decoded subject and the `Message-ID` header of `raw`.
pub(crate) fn header_summary(raw: &[u8]) -> (String, String) {
    let Some(message) = mail_parser::MessageParser::new().parse_headers(raw) else {
        return Default::default();
    };
    let subject = message.subject().unwrap_or_default().to_string();
    let id = message.message_id().unwrap_or_default().trim();
    let id = if id.is_empty() {
        String::new()
    } else {
        format!("<{}>", id.trim_matches(['<', '>']))
    };
    (subject, id)
}

/// Write down which policies in a dry run would have acted on message `id`. A
/// failure is logged and does not hold up mail.
pub(crate) async fn record_trials(pipeline: &Pipeline, id: &MessageId, decisions: &[&Decision]) {
    let found: Vec<(Trial, String)> = decisions
        .iter()
        .flat_map(|decision| {
            let tried = decision.matched.iter().filter(|matched| matched.would_act);
            tried.map(|matched| {
                let trial = Trial {
                    owner: matched.owner.clone(),
                    policy: matched.id.clone(),
                    version: matched.version.clone(),
                };
                (trial, decision.recipient.clone())
            })
        })
        .collect();
    let (Some(state), false) = (pipeline.state.clone(), found.is_empty()) else {
        return;
    };
    let (id, now) = (
        id.to_string(),
        time::OffsetDateTime::now_utc().unix_timestamp(),
    );
    match tokio::task::spawn_blocking(move || state.trials.record(&id, &found, now)).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => tracing::error!(%err, "dry run of a policy not recorded"),
        Err(err) => tracing::error!(%err, "dry run of a policy not recorded"),
    }
}

/// Start the count of each policy that `set` tries, and drop the results of
/// those it does not.
pub(crate) async fn begin_trials(state: &State, set: &PolicySet) {
    let tried = set.policies.iter().filter(|p| p.dry_run && p.enabled);
    let trials: Vec<Trial> = tried
        .map(|policy| Trial {
            owner: policy.tenant_id.clone(),
            policy: policy.id.clone(),
            version: policy.version(),
        })
        .collect();
    let (log, now) = (
        state.trials.clone(),
        time::OffsetDateTime::now_utc().unix_timestamp(),
    );
    match tokio::task::spawn_blocking(move || log.begin(&trials, now)).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => tracing::error!(%err, "dry runs of policies not started"),
        Err(err) => tracing::error!(%err, "dry runs of policies not started"),
    }
}

/// Log the verdict in `event`. A failure is logged and does not hold up mail.
pub(crate) async fn record_verdict(
    pipeline: &Pipeline,
    event: &Event,
    env: &Envelope,
    raw: &[u8],
    score: Option<f64>,
) {
    let Some(state) = pipeline.state.clone() else {
        return;
    };
    let EventKind::MessageVerdict {
        rcpt_to,
        verdict,
        reason,
        monitor,
        ..
    } = event.kind.clone()
    else {
        return;
    };
    let (subject, internet_message_id) = header_summary(raw);
    let (tenant, env) = (event.tenant_id.clone(), env.clone());
    let logged = tokio::task::spawn_blocking(move || {
        state.messages.record(&NewMessage {
            id: &env.id,
            tenant_id: tenant.as_deref(),
            direction: env.direction,
            mail_from: &env.mail_from,
            recipients: &rcpt_to,
            subject: &subject,
            internet_message_id: &internet_message_id,
            verdict: &verdict,
            reason: reason.as_deref().unwrap_or_default(),
            monitor,
            score,
            received_at: env.received_at.unix_timestamp(),
        })
    })
    .await;
    match logged {
        Ok(Ok(())) => {}
        Ok(Err(err)) => tracing::error!(%err, "message log not written"),
        Err(err) => tracing::error!(%err, "message log not written"),
    }
}

/// Before `copy` is queued: log that message `env` is to be delivered as it.
/// The verdict is logged again, with its reason, once it has been applied.
pub(crate) async fn record_copy(
    pipeline: &Pipeline,
    env: &Envelope,
    copy: &MessageId,
    hold: &Hold,
    raw: &[u8],
) {
    let Some(state) = pipeline.state.clone() else {
        return;
    };
    let event = Event::message_verdict(
        hold.tenant_id.as_deref(),
        &env.id,
        env.direction,
        &env.mail_from,
        &env.rcpt_to,
        &Verdict::Deliver,
    );
    record_verdict(pipeline, &event, env, raw, hold.score).await;
    let (id, copy) = (env.id.clone(), copy.clone());
    let linked =
        tokio::task::spawn_blocking(move || state.messages.copied(id.as_str(), copy.as_str()));
    match linked.await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => tracing::error!(%err, "delivery of an encrypted copy will not be logged"),
        Err(err) => tracing::error!(%err, "delivery of an encrypted copy will not be logged"),
    }
}

/// Delivery results for the message log.
pub struct LogDeliveries {
    log: MessageLog,
    late: Option<Arc<dyn VerdictSink>>,
}

impl LogDeliveries {
    pub fn new(log: MessageLog) -> Self {
        Self { log, late: None }
    }

    /// Tell `sink` about a copy that arrived although its verdict had
    /// changed: the attempt was under way when it did.
    pub fn with_late(mut self, sink: Arc<dyn VerdictSink>) -> Self {
        self.late = Some(sink);
        self
    }
}

impl DeliveryObserver for LogDeliveries {
    fn delivery(&self, env: &Envelope, recipient: &str, status: &str, detail: &str) {
        let write = || {
            self.log
                .delivery(env.id.as_str(), recipient, status, detail)
        };
        // SQLite may wait for another writer, so let the runtime move other
        // work off this thread. Tests run on a current-thread runtime.
        let multi = tokio::runtime::Handle::try_current().is_ok_and(|handle| {
            handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
        });
        let written = if multi {
            tokio::task::block_in_place(write)
        } else {
            write()
        };
        if let Err(err) = written {
            tracing::error!(id = %env.id, %err, "delivery result not logged");
        }
        if let (Some(sink), "delivered") = (&self.late, status) {
            tokio::spawn(report_late(
                self.log.clone(),
                Arc::clone(sink),
                env.id.to_string(),
                normalise(recipient),
            ));
        }
    }
}

async fn report_late(log: MessageLog, sink: Arc<dyn VerdictSink>, id: String, recipient: String) {
    let rows = match recall::rows(&log, &id).await {
        Ok(rows) => rows,
        Err(err) => {
            tracing::error!(%id, %err, "delivered copy not checked against the message log");
            return;
        }
    };
    let row = rows
        .into_iter()
        .find(|row| row.recipient == recipient && recall::condemned(row));
    if let Some(row) = row {
        sink.verdict_changed(VerdictChange {
            // The message's own id, when this was its encrypted copy.
            message_id: row.id,
            from: row.verdict.clone(),
            to: row.verdict,
            reason: row.reason,
            changed_by: "delivery".into(),
            recipients: vec![recipient],
        })
        .await;
    }
}

/// `recipients.validate`: refuse addresses missing from a directory that
/// covers their domain. A directory that cannot be read refuses nothing.
pub struct DirectoryVerifier(pub RecipientDirectory);

#[async_trait::async_trait]
impl RecipientVerifier for DirectoryVerifier {
    async fn verify(&self, address: &str) -> RecipientVerdict {
        // RFC 5321 section 4.5.1: postmaster is always accepted.
        if address
            .split('@')
            .next()
            .is_some_and(|local| local.eq_ignore_ascii_case("postmaster"))
        {
            return RecipientVerdict::Exists;
        }
        let (directory, owned) = (self.0.clone(), address.to_string());
        match tokio::task::spawn_blocking(move || directory.lookup(&owned)).await {
            Ok(Ok(Lookup::Known { .. })) => RecipientVerdict::Exists,
            Ok(Ok(Lookup::Unknown)) => RecipientVerdict::DoesNotExist,
            Ok(Ok(Lookup::NoData)) => RecipientVerdict::NoOpinion,
            Ok(Err(err)) => {
                tracing::error!(%err, "recipient directory unavailable, address accepted");
                RecipientVerdict::NoOpinion
            }
            Err(err) => {
                tracing::error!(%err, "recipient directory unavailable, address accepted");
                RecipientVerdict::NoOpinion
            }
        }
    }
}

/// Hourly: drop message log rows older than `state.message_retention_days`.
pub async fn purge_messages(state: State, retention_days: u64, shutdown: CancellationToken) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tick.tick() => {}
        }
        let keep = i64::try_from(retention_days.saturating_mul(86_400)).unwrap_or(i64::MAX);
        let before = time::OffsetDateTime::now_utc()
            .unix_timestamp()
            .saturating_sub(keep);
        let (log, refusals, trials) = (
            state.messages.clone(),
            state.refusals.clone(),
            state.trials.clone(),
        );
        let purge = move || {
            let refused = refusals.purge(before, MAX_TENANT_ROWS, MAX_ROWS)?;
            let tried = trials.purge(before)?;
            log.purge(before).map(|rows| rows + refused + tried)
        };
        match tokio::task::spawn_blocking(purge).await {
            Ok(Ok(0)) => {}
            Ok(Ok(rows)) => tracing::info!(rows, "old message log rows removed"),
            Ok(Err(err)) => tracing::error!(%err, "message log purge failed"),
            Err(err) => tracing::error!(%err, "message log purge failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_summary_decodes_the_subject_and_keeps_the_brackets() {
        let raw = b"Subject: =?utf-8?Q?Caf=C3=A9?=\r\n menu\r\nMessage-Id: <a@b.example>\r\n\r\nx";
        assert_eq!(
            header_summary(raw),
            ("Café menu".into(), "<a@b.example>".into())
        );
        assert_eq!(header_summary(b"\r\nbody"), Default::default());
    }

    #[tokio::test]
    async fn only_a_directory_that_covers_the_domain_refuses() {
        let state = State::in_memory().unwrap();
        state
            .recipients
            .replace(
                "a",
                "csv",
                &[currawong_store::Recipient::new("sam@a.example")],
            )
            .unwrap();
        let verifier = DirectoryVerifier(state.recipients);
        for (address, expected) in [
            ("Sam@A.example", RecipientVerdict::Exists),
            ("nobody@a.example", RecipientVerdict::DoesNotExist),
            ("Postmaster@a.example", RecipientVerdict::Exists),
            ("nobody@b.example", RecipientVerdict::NoOpinion),
        ] {
            assert_eq!(verifier.verify(address).await, expected, "{address}");
        }
    }
}
