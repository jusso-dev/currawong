//! #49 and #52 in the daemon: the health monitor's metrics, events and
//! readiness, the mail flow alert, and recipient callout at `RCPT TO`.
//! Exchange is an in-process server with real TLS.
#[path = "../../smtp/tests/common/fake_exchange.rs"]
mod fake_exchange;

use currawong_core::{
    config::{Config, DomainRoute, ListenerRole, TenantConfig},
    telemetry, Direction, MessageId,
};
use currawong_integrations::export::{Event, EventKind};
use currawong_smtp::{
    checks::CheckStack, dns::MapDns, relay::Relay, run_session, session::SessionContext,
    stream::BoxIo,
};
use currawong_spool::Spool;
use currawong_store::{NewMessage, State};
use currawongd::exchange::{run, with_callout, ExchangeCommand, ExchangeMonitor};
use fake_exchange::{FakeExchange, Identity, Script, CERT_NAME};
use std::sync::{Arc, Mutex};
use time::{macros::datetime, OffsetDateTime};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn route(domain: &str, hosts: &[String], identity: &Identity) -> DomainRoute {
    serde_json::from_value(serde_json::json!({
        "domain": domain,
        "mailbox_platform": "exchange_onprem",
        "exchange_version": "2019",
        "mailbox_hosts": hosts,
        "tls_cert_name": CERT_NAME,
        "tls_pins": [identity.spki_pin],
    }))
    .unwrap()
}

fn config(routes: Vec<DomainRoute>) -> Config {
    let mut cfg = Config::default();
    cfg.gateway.hostname = "gw.currawong.example".into();
    cfg.exchange.health.enabled = true;
    cfg.domains.accept = routes.iter().map(|route| route.domain.clone()).collect();
    cfg.relay.tenants = vec![TenantConfig {
        id: "agency".into(),
        domains: cfg.domains.accept.clone(),
        trusted_cidrs: Vec::new(),
        ..Default::default()
    }];
    cfg.domains.routes = routes;
    cfg
}

struct Watched {
    monitor: ExchangeMonitor,
    state: State,
    events: Arc<Mutex<Vec<Event>>>,
}

fn watch(cfg: Config) -> Watched {
    let state = State::in_memory().unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    let monitor = ExchangeMonitor::from_config(
        &Arc::new(cfg),
        &state,
        Arc::new(MapDns::new()),
        Arc::new(move |event| sink.lock().unwrap().push(event)),
    )
    .unwrap();
    Watched {
        monitor,
        state,
        events,
    }
}

impl Watched {
    /// One pass, and the `(host, healthy, detail)` of each event it raised.
    async fn pass(&mut self, now: OffsetDateTime) -> Vec<(String, bool, String)> {
        self.monitor.pass(now).await;
        std::mem::take(&mut *self.events.lock().unwrap())
            .into_iter()
            .map(|event| {
                assert_eq!(event.tenant_id.as_deref(), Some("agency"));
                match event.kind {
                    EventKind::ExchangeHealthChanged {
                        host,
                        healthy,
                        detail,
                    } => (host, healthy, detail),
                    other => panic!("{other:?}"),
                }
            })
            .collect()
    }

    /// `/readyz`, served as the daemon serves it.
    async fn readyz(&self) -> String {
        let bind = "127.0.0.1:0".parse().unwrap();
        let addr = telemetry::serve(bind, vec![self.monitor.readiness()]).unwrap();
        let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request = "GET /readyz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
        sock.write_all(request.as_bytes()).await.unwrap();
        let mut text = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut sock, &mut text)
            .await
            .unwrap();
        text
    }
}

fn gauge(name: &str, labels: &str) -> Option<String> {
    let line = format!("{name}{{{labels}}} ");
    let body = telemetry::metrics_body();
    body.lines()
        .find_map(|text| text.strip_prefix(&line).map(str::to_string))
}

#[tokio::test]
async fn exchange_health_reports_changes_once_and_keeps_the_gateway_ready() {
    telemetry::metrics_body(); // The recorder, as the daemon installs it.
    let identity = Identity::self_signed(CERT_NAME);
    let up = FakeExchange::start(Script::new(identity.clone())).await;
    let mut refusing = Script::new(identity.clone());
    let accept = Arc::new(Mutex::new(false));
    let gate = Arc::clone(&accept);
    refusing.rcpt = Arc::new(move |_| {
        if *gate.lock().unwrap() {
            "250 2.1.5 Recipient OK".into()
        } else {
            "550 5.7.54 SMTP; Unable to relay".into()
        }
    });
    let refusing = FakeExchange::start(refusing).await;
    let hosts = [up.addr.to_string(), refusing.addr.to_string()];
    let mut watched = watch(config(vec![route("agency.example", &hosts, &identity)]));
    let now = OffsetDateTime::now_utc();

    // Only the failing server raises an event, and only the first time.
    let events = watched.pass(now).await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(
        (events[0].0.as_str(), events[0].1),
        (hosts[1].as_str(), false)
    );
    assert!(events[0].2.contains("agency.example") && events[0].2.contains("5.7.54"));
    assert!(watched.pass(now).await.is_empty());

    let label = |host: &str| format!("host=\"{host}\"");
    let ok = "currawong_exchange_probe_ok";
    assert_eq!(gauge(ok, &label(&hosts[0])).as_deref(), Some("1"));
    assert_eq!(gauge(ok, &label(&hosts[1])).as_deref(), Some("0"));
    let days = "currawong_exchange_cert_expiry_days";
    assert_eq!(gauge(days, &label(&hosts[0])).as_deref(), Some("364"));

    // One customer's server is down: said, and the gateway stays in service.
    let ready = watched.readyz().await;
    assert!(ready.contains("200 OK"), "{ready}");
    assert!(ready.ends_with("ready; degraded: exchange"), "{ready}");
    let board = watched.monitor.board().hosts();
    assert_eq!(board.len(), 2);
    assert_eq!(board[1].tenant_id.as_deref(), Some("agency"));
    assert!(board[1].result.problem.is_some());

    *accept.lock().unwrap() = true;
    let events = watched.pass(now).await;
    assert_eq!((events.len(), events[0].1), (1, true), "{events:?}");
    assert_eq!(gauge(ok, &label(&hosts[1])).as_deref(), Some("1"));
    assert!(watched.readyz().await.ends_with("\r\n\r\nready"));
}

#[tokio::test]
async fn exchange_health_fails_readiness_only_when_told_to() {
    let identity = Identity::self_signed(CERT_NAME);
    let hosts = ["127.0.0.1:1".to_string()];
    let mut cfg = config(vec![route("agency.example", &hosts, &identity)]);
    cfg.exchange.health.fail_readiness = true;
    let mut watched = watch(cfg);
    watched.pass(OffsetDateTime::now_utc()).await;
    let ready = watched.readyz().await;
    assert!(ready.contains("503"), "{ready}");
    assert!(ready.ends_with("not ready: exchange"), "{ready}");
}

/// Alerts at 30 and at 7 days, while mail still flows.
#[tokio::test]
async fn exchange_health_alerts_twice_before_a_certificate_expires() {
    for (days, alert) in [(40, false), (30, true), (7, true)] {
        let identity = Identity::with_days(CERT_NAME, days);
        let server = FakeExchange::start(Script::new(identity.clone())).await;
        let hosts = [server.addr.to_string()];
        let mut watched = watch(config(vec![route("agency.example", &hosts, &identity)]));
        let now = OffsetDateTime::now_utc();
        let events = watched.pass(now).await;
        assert_eq!(events.len(), usize::from(alert), "{days}: {events:?}");
        assert!(watched.pass(now).await.is_empty());
        if let Some((_, healthy, detail)) = events.first() {
            let left = format!("expires in {} days", days - 1);
            assert!(!healthy && detail.contains(&left), "{detail}");
        }
        assert!(watched.readyz().await.ends_with("\r\n\r\nready"));
    }
}

/// The second threshold raises its own event on a server already past the first.
#[tokio::test]
async fn exchange_health_raises_the_seven_day_alert_after_the_thirty_day_one() {
    let key = rcgen::KeyPair::generate().unwrap();
    let now = OffsetDateTime::now_utc();
    let days = |days| Identity::with_key(CERT_NAME, &key, now + time::Duration::days(days));
    let first = FakeExchange::start(Script::new(days(20))).await;
    let second = FakeExchange::start(Script::new(days(5))).await;
    // One name whose address is moved from one server to the other.
    let forward = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = forward.local_addr().unwrap().to_string();
    let target = Arc::new(Mutex::new(first.addr));
    let to = Arc::clone(&target);
    tokio::spawn(async move {
        while let Ok((mut client, _)) = forward.accept().await {
            let to = *to.lock().unwrap();
            tokio::spawn(async move {
                let mut server = tokio::net::TcpStream::connect(to).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    let mut watched = watch(config(vec![route("agency.example", &[host], &days(20))]));
    assert!(watched.pass(now).await[0].2.contains("19 days"));
    *target.lock().unwrap() = second.addr;
    let events = watched.pass(now).await;
    assert_eq!(events.len(), 1);
    assert!(!events[0].1 && events[0].2.contains("4 days"), "{events:?}");
}

/// Two business hours without mail, on Sydney's clock and over a changeover.
#[tokio::test]
async fn exchange_health_alerts_when_a_tenants_mail_stops() {
    telemetry::metrics_body();
    let identity = Identity::self_signed(CERT_NAME);
    let server = FakeExchange::start(Script::new(identity.clone())).await;
    let hosts = [server.addr.to_string()];
    let mut watched = watch(config(vec![route("agency.example", &hosts, &identity)]));
    let messages = watched.state.messages.clone();
    let relayed = |id: &str, at: OffsetDateTime| {
        let message = NewMessage {
            id: &MessageId(id.into()),
            tenant_id: Some("agency"),
            direction: Direction::Outbound,
            mail_from: "kim@agency.example",
            recipients: &["x@partner.example".to_string()],
            subject: "",
            internet_message_id: "",
            verdict: "deliver",
            reason: "",
            monitor: false,
            score: None,
            received_at: at.unix_timestamp(),
        };
        messages.record(&message).unwrap();
    };
    // Friday 2 October 2026, 5 pm; the clocks go forward on Sunday.
    relayed("M1", datetime!(2026-10-02 07:00 UTC));
    // Monday 8:59 am is 1 hour 59 minutes of business hours later.
    let quiet = watched.pass(datetime!(2026-10-04 21:59 UTC)).await;
    assert!(quiet.is_empty(), "{quiet:?}");
    let events = watched.pass(datetime!(2026-10-04 22:00 UTC)).await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(
        (events[0].0.as_str(), events[0].1),
        ("outbound-flow", false)
    );
    assert!(events[0].2.contains("120 minutes"), "{events:?}");
    let age = gauge(
        "currawong_exchange_last_flow_age_seconds",
        "tenant=\"agency\",direction=\"outbound\"",
    );
    assert_eq!(age.as_deref(), Some((63 * 3600).to_string().as_str()));
    // Once, until mail flows again. Inbound has no history and is not judged.
    assert!(watched
        .pass(datetime!(2026-10-05 02:00 UTC))
        .await
        .is_empty());
    let flows = watched.monitor.board().flows();
    assert_eq!(flows.len(), 2);
    assert!(flows.iter().any(|flow| flow.stalled));
    relayed("M2", datetime!(2026-10-05 02:01 UTC));
    let events = watched.pass(datetime!(2026-10-05 02:05 UTC)).await;
    assert_eq!((events.len(), events[0].1), (1, true));
}

#[tokio::test]
async fn an_unknown_recipient_is_refused_at_rcpt_by_callout() {
    let identity = Identity::self_signed(CERT_NAME);
    let script = Script::new(identity.clone()).knows(&["sam@agency.example"]);
    let edge = FakeExchange::start(script).await;
    let mailbox = ["exch01.agency.example".to_string()];
    let mut route = route("agency.example", &mailbox, &identity);
    if let Some(currawong_core::config::MailboxPlatform::ExchangeOnPrem { exchange_edge, .. }) =
        &mut route.platform
    {
        *exchange_edge = Some(currawong_core::config::EdgeConfig {
            edge_hosts: vec![edge.addr.to_string()],
        });
    }
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(vec![route]);
    cfg.spool.dir = dir.path().join("spool");
    cfg.exchange.callout.domains = vec!["agency.example".into()];
    let checks = with_callout(CheckStack::disabled(), &cfg, Arc::new(MapDns::new()));
    let ctx = Arc::new(SessionContext {
        spool: Arc::new(Spool::open(&cfg.spool.dir).await.unwrap()),
        cfg: Arc::new(cfg),
        tls: None,
        checks: Arc::new(checks),
        relay: Arc::new(Relay::empty()),
        role: ListenerRole::Inbound,
    });
    let (client, server) = tokio::io::duplex(64 * 1024);
    let peer = "203.0.113.8:41000".parse().unwrap();
    tokio::spawn(async move {
        let shutdown = tokio_util::sync::CancellationToken::new();
        run_session(BoxIo::new(server), peer, ctx, shutdown, None).await;
    });
    let mut io = BufReader::new(client);
    let mut say = async |line: &str| {
        if !line.is_empty() {
            let line = format!("{line}\r\n");
            io.get_mut().write_all(line.as_bytes()).await.unwrap();
        }
        loop {
            let mut reply = String::new();
            io.read_line(&mut reply).await.unwrap();
            if reply.as_bytes().get(3) != Some(&b'-') {
                return reply.trim_end().to_string();
            }
        }
    };
    say("").await;
    say("EHLO client.outside.example").await;
    say("MAIL FROM:<sender@outside.example>").await;
    let refused = say("RCPT TO:<nobody@agency.example>").await;
    assert!(refused.starts_with("550 5.1.1"), "{refused}");
    let accepted = say("RCPT TO:<sam@agency.example>").await;
    assert!(accepted.starts_with("250"), "{accepted}");
    assert_eq!(edge.count("DATA"), 0);
}

#[tokio::test]
async fn the_command_line_shows_pins_and_verifies_a_domain() {
    let identity = Identity::self_signed(CERT_NAME);
    let server = FakeExchange::start(Script::new(identity.clone())).await;
    let host = server.addr.to_string();
    let cfg = config(vec![
        route("agency.example", std::slice::from_ref(&host), &identity),
        route("down.example", &["127.0.0.1:1".into()], &identity),
    ]);
    let run = |command| run(&cfg, command, Arc::new(MapDns::new()));
    let out = run(ExchangeCommand::Pin { host: host.clone() })
        .await
        .unwrap();
    for part in [&identity.spki_pin, &identity.cert_pin(), CERT_NAME] {
        assert!(out.contains(part), "{out}");
    }
    let verify = |domain: &str| ExchangeCommand::Verify {
        domain: domain.into(),
    };
    let out = run(verify("agency.example")).await.unwrap();
    assert!(out.contains(&format!("{host} passed")), "{out}");
    let err = run(verify("down.example")).await.unwrap_err();
    assert!(err.contains("Could not connect"), "{err}");
    assert!(run(verify("other.example")).await.is_err());
}
