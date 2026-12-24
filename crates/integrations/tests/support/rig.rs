//! Message log entries and a removal engine that does not wait long.
use currawong_core::{Direction, MessageId, VerdictChange};
use currawong_integrations::{
    mailbox::Router,
    remediation::{Options, Remediator},
};
use currawong_store::{NewMessage, Scope, State};
use std::{sync::Arc, time::Duration};

/// Retries after a second, and treats a missing copy as final at once.
pub fn options() -> Options {
    Options {
        removal: Default::default(),
        give_up: Duration::from_secs(3600),
        retry_initial: Duration::ZERO,
        retry_max: Duration::ZERO,
        settle: Duration::ZERO,
        history: Duration::from_secs(86_400),
    }
}

pub fn engine(state: &State, router: Router) -> Arc<Remediator> {
    Remediator::new(state.clone(), Arc::new(router), options()).unwrap()
}

pub struct Logged<'a> {
    pub id: &'a str,
    pub tenant: Option<&'a str>,
    pub direction: Direction,
    pub recipients: &'a [&'a str],
    pub message_id: &'a str,
    pub verdict: &'a str,
    pub monitor: bool,
}

impl Default for Logged<'_> {
    fn default() -> Self {
        Self {
            id: "M1",
            tenant: Some("agency"),
            direction: Direction::Inbound,
            recipients: &["sam@agency.example"],
            message_id: "<m1@mail.example.net>",
            verdict: "deliver",
            monitor: false,
        }
    }
}

impl Logged<'_> {
    pub fn record(&self, state: &State) {
        let recipients: Vec<String> = self.recipients.iter().map(|r| r.to_string()).collect();
        state
            .messages
            .record(&NewMessage {
                id: &MessageId(self.id.into()),
                tenant_id: self.tenant,
                direction: self.direction,
                mail_from: "billing@example.net",
                recipients: &recipients,
                subject: "Invoice",
                internet_message_id: self.message_id,
                verdict: self.verdict,
                reason: "",
                monitor: self.monitor,
                score: None,
                received_at: time::OffsetDateTime::now_utc().unix_timestamp(),
            })
            .unwrap();
    }

    /// Recorded, then delivered to every recipient.
    pub fn delivered(&self, state: &State) {
        self.record(state);
        for recipient in self.recipients {
            state
                .messages
                .delivery(self.id, recipient, "delivered", "250 OK")
                .unwrap();
        }
    }
}

pub fn malicious(id: &str) -> VerdictChange {
    VerdictChange {
        message_id: id.into(),
        from: "deliver".into(),
        to: "quarantine".into(),
        reason: "sandbox: malicious".into(),
        changed_by: "sandbox".into(),
        recipients: Vec::new(),
    }
}

/// Run passes until nothing is waiting.
pub async fn finish(engine: &Arc<Remediator>) {
    for _ in 0..100 {
        engine.run_due().await.unwrap();
        if engine
            .jobs(&Scope::All, Some("pending"), None, 1)
            .unwrap()
            .is_empty()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!(
        "jobs still waiting: {:?}",
        engine.jobs(&Scope::All, Some("pending"), None, 10).unwrap()
    );
}

/// `(recipient, state, provider)` of every job, sorted.
pub fn results(engine: &Remediator) -> Vec<(String, String, String)> {
    let mut out: Vec<_> = engine
        .jobs(&Scope::All, None, None, 500)
        .unwrap()
        .into_iter()
        .map(|job| (job.recipient, job.state, job.provider))
        .collect();
    out.sort();
    out
}
