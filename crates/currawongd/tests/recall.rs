//! A verdict that changes while a message is queued stops its delivery.
use async_trait::async_trait;
use currawong_core::{config::Config, Direction, MessageId, VerdictChange, VerdictSink};
use currawong_quarantine::{Principal, QuarantineStore};
use currawong_smtp::{
    delivery::{Deliverer, DeliveryObserver},
    dns::MapDns,
};
use currawong_spool::{Envelope, Spool, SpoolState};
use currawong_store::{MessageQuery, NewMessage, Scope, State};
use currawongd::{LogDeliveries, Recall};
use std::sync::{Arc, Mutex};

const ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

#[derive(Default)]
struct Sink(Mutex<Vec<VerdictChange>>);

#[async_trait]
impl VerdictSink for Sink {
    async fn verdict_changed(&self, change: VerdictChange) {
        self.0.lock().unwrap().push(change);
    }
}

fn envelope(rcpts: &[&str]) -> Envelope {
    Envelope {
        id: MessageId(ID.into()),
        tenant_id: None,
        authenticated_as: None,
        mail_from: "a@outside.test".into(),
        rcpt_to: rcpts.iter().map(|rcpt| rcpt.to_string()).collect(),
        received_at: time::OffsetDateTime::now_utc(),
        remote_ip: "203.0.113.8".parse().unwrap(),
        helo: "client.test".into(),
        attempts: 0,
        next_attempt_at: None,
        state: SpoolState::Incoming,
        direction: Direction::Inbound,
        tls_version: None,
        tls_cipher: None,
        rcpt_status: Vec::new(),
        prepend_headers: Vec::new(),
        dsn_sent: false,
        tls: Default::default(),
        pipeline: "deliver".into(),
    }
}

fn log(state: &State, rcpts: &[&str], monitor: bool, verdict: &str) {
    state
        .messages
        .record(&NewMessage {
            id: &MessageId(ID.into()),
            tenant_id: Some("t"),
            direction: Direction::Inbound,
            mail_from: "a@outside.test",
            recipients: &rcpts.iter().map(|r| r.to_string()).collect::<Vec<_>>(),
            subject: "invoice",
            internet_message_id: "<m@outside.test>",
            verdict,
            reason: "",
            monitor,
            score: None,
            received_at: 1,
        })
        .unwrap();
}

/// One delivery attempt after `change`. The statuses it left, by recipient.
async fn attempt(
    rcpts: &[&str],
    change: impl FnOnce(&State),
) -> (Vec<(String, String)>, Vec<String>, State) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.spool.dir = dir.path().join("spool");
    cfg.delivery.tls_database = dir.path().join("tls.sqlite");
    let spool = Arc::new(Spool::open(&cfg.spool.dir).await.unwrap());
    let state = State::in_memory().unwrap();
    let quarantine = QuarantineStore::open(dir.path().join("held")).unwrap();
    let env = envelope(rcpts);
    spool
        .accept(
            env.clone(),
            std::io::Cursor::new(b"Subject: invoice\r\n\r\nx\r\n".to_vec()),
        )
        .await
        .unwrap();
    change(&state);
    // Nobody resolves, so whoever is tried ends with a failure and not `recalled`.
    let deliverer = Deliverer::new(spool.clone(), Arc::new(cfg), Arc::new(MapDns::new()))
        .with_observer(Arc::new(LogDeliveries::new(state.messages.clone())))
        .with_recall(Arc::new(Recall {
            messages: state.messages.clone(),
            quarantine: quarantine.clone(),
        }));
    deliverer.deliver(&env.id).await.unwrap();
    let mut statuses: Vec<_> = spool
        .load(&env.id)
        .await
        .unwrap()
        .rcpt_status
        .into_iter()
        .map(|status| (status.address, status.status))
        .collect();
    statuses.sort();
    let held = quarantine
        .list(&platform(), &Default::default())
        .unwrap()
        .items
        .into_iter()
        .map(|item| format!("{} {} {}", item.queue, item.recipient, item.reason))
        .collect();
    (statuses, held, state)
}

fn platform() -> Principal {
    Principal {
        actor: "root".into(),
        role: currawong_quarantine::Role::PlatformAdmin,
        tenant_id: None,
    }
}

#[tokio::test]
async fn a_queued_message_is_held_for_the_recipients_whose_verdict_changed() {
    let rcpts = ["sam@example.test", "Kim@example.test"];
    let (statuses, held, state) = attempt(&rcpts, |state| {
        log(state, &rcpts, false, "deliver");
        let kim = ["kim@example.test".to_string()];
        state
            .messages
            .set_verdict_for(ID, &kim, "quarantine", "sandbox: malicious")
            .unwrap();
    })
    .await;
    assert_eq!(statuses[0], ("Kim@example.test".into(), "recalled".into()));
    assert_ne!(statuses[1].1, "recalled", "{statuses:?}");
    assert_eq!(
        held,
        ["recalled Kim@example.test recalled before delivery: sandbox: malicious"]
    );
    let query = MessageQuery {
        recipient: Some("kim@example.test".into()),
        ..MessageQuery::default()
    };
    let row = state.messages.list(&Scope::All, &query).unwrap().remove(0);
    assert_eq!(row.delivery.as_deref(), Some("recalled"));
}

#[tokio::test]
async fn redirect_targets_follow_the_message_and_monitor_mode_recalls_nothing() {
    // The policy sent the message to someone else, so the log names sam.
    let (statuses, held, _) = attempt(&["archive@example.test"], |state| {
        log(state, &["sam@example.test"], false, "deliver");
        state
            .messages
            .set_verdict(ID, "quarantine", "malicious")
            .unwrap();
    })
    .await;
    assert_eq!(statuses[0].1, "recalled");
    assert_eq!(held.len(), 1);

    // What would have happened, for mail that is delivered all the same.
    let (statuses, held, _) = attempt(&["sam@example.test"], |state| {
        log(state, &["sam@example.test"], true, "quarantine");
    })
    .await;
    assert_ne!(statuses[0].1, "recalled");
    assert!(held.is_empty());

    // Our own mail, such as a bounce, has no rows.
    let (statuses, held, _) = attempt(&["sam@example.test"], |_| {}).await;
    assert_ne!(statuses[0].1, "recalled");
    assert!(held.is_empty());
}

#[tokio::test]
async fn a_copy_that_was_in_flight_when_the_verdict_changed_is_reported_for_removal() {
    let state = State::in_memory().unwrap();
    let sink = Arc::new(Sink::default());
    let observer = LogDeliveries::new(state.messages.clone()).with_late(sink.clone());
    let env = envelope(&["sam@example.test"]);
    log(&state, &["sam@example.test"], false, "deliver");
    observer.delivery(&env, "sam@example.test", "delivered", "250");
    // Let that check finish: the verdict still stands, so nothing is reported.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(sink.0.lock().unwrap().is_empty());
    state
        .messages
        .set_verdict(ID, "quarantine", "malicious")
        .unwrap();
    observer.delivery(&env, "sam@example.test", "temp", "451");
    observer.delivery(&env, "sam@example.test", "delivered", "250");
    for _ in 0..100 {
        if !sink.0.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let changes = sink.0.lock().unwrap();
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].recipients, ["sam@example.test"]);
    assert_eq!(
        (changes[0].to.as_str(), changes[0].reason.as_str()),
        ("quarantine", "malicious")
    );
}
