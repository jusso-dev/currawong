//! What a SIEM hears about password guessing. The event bus is one per
//! process, so this has a file of its own.
use currawong_integrations::export::{self, BusOptions, Event, EventBus, EventKind, ExportError};
use currawong_smtp::relay::{Login, Relay};
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::{sync::mpsc, time::timeout};

struct Capture(mpsc::UnboundedSender<Event>);

#[async_trait::async_trait]
impl export::Exporter for Capture {
    fn name(&self) -> &'static str {
        "capture"
    }

    async fn send(&self, batch: &[Event]) -> Result<(), ExportError> {
        for event in batch {
            let _ = self.0.send(event.clone());
        }
        Ok(())
    }
}

#[tokio::test]
async fn a_lock_out_is_reported_once_and_never_with_an_unknown_username() {
    let dir = tempfile::tempdir().unwrap();
    let (tx, mut events) = mpsc::unbounded_channel();
    let options = BusOptions {
        queue_capacity: 16,
        batch_size: 1,
        overflow_dir: dir.path().join("events"),
        overflow_max_files: 16,
        retry_initial: Duration::from_millis(10),
        retry_max: Duration::from_millis(10),
    };
    let bus = EventBus::start(vec![Arc::new(Capture(tx))], &options).unwrap();
    export::install(bus).ok().expect("the only bus here");
    let relay = Relay::open(&dir.path().join("relay.sqlite"), &[]).unwrap();
    relay
        .upsert_credential("acme", "scanner@acme.test", "right")
        .unwrap();
    let relay = Arc::new(relay);
    let guess = |ip: [u8; 4], user: &str| {
        let (relay, user) = (Arc::clone(&relay), user.to_string());
        async move { relay.login(IpAddr::from(ip), user, "wrong".into()).await }
    };

    // From ten addresses each, so no address is locked. First text that is not
    // a login, then a login in another spelling.
    for n in 1..=10 {
        assert_eq!(guess([192, 0, 2, n], "hunter2").await, Login::Rejected);
    }
    for n in 1..=10 {
        let tried = guess([198, 51, 100, n], "Scanner@ACME.test").await;
        assert_eq!(tried, Login::Rejected);
    }
    assert_eq!(
        guess([198, 51, 100, 11], "scanner@acme.test").await,
        Login::Locked
    );
    // From one address, a different username each time.
    for n in 1..=10 {
        let tried = guess([203, 0, 113, 7], &format!("user{n}")).await;
        assert_eq!(tried, Login::Rejected);
    }
    assert_eq!(guess([203, 0, 113, 7], "user11").await, Login::Locked);

    let mut next = async || timeout(Duration::from_secs(10), events.recv()).await;
    let username = next().await.expect("an event").unwrap();
    assert_eq!(username.tenant_id.as_deref(), Some("acme"));
    assert_eq!(
        username.kind,
        EventKind::LoginLocked {
            scope: "username".into(),
            remote_ip: "198.51.100.10".into(),
            username: Some("scanner@acme.test".into()),
            failures: 10,
        }
    );
    let address = next().await.expect("an event").unwrap();
    assert_eq!(address.tenant_id, None);
    assert_eq!(
        address.kind,
        EventKind::LoginLocked {
            scope: "address".into(),
            remote_ip: "203.0.113.7".into(),
            username: None,
            failures: 10,
        }
    );
    assert!(events.try_recv().is_err(), "one event for each lock-out");
}
