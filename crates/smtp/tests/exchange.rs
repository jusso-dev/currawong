//! Exchange on-premises routes against in-process servers posing as Exchange:
//! certificate pins and taking turns (#47), recipient callout (#49) and the
//! health probe (#52). The TLS is real; no Exchange server is involved.
#[path = "common/fake_exchange.rs"]
mod fake_exchange;

use currawong_core::config::{CertPin, Config, DomainRoute, EdgeConfig, MailboxPlatform};
use currawong_smtp::{
    checks::{CalloutVerifier, CheckResult, CheckStack, RecipientVerdict, RecipientVerifier},
    delivery::{Deliverer, DeliveryOutcome},
    dns::MapDns,
    exchange_health::{probe, probe_within, verify_domain, ProbeResult},
    exchange_probe::Prober,
};
use currawong_spool::{Envelope, Spool, SpoolState};
use fake_exchange::{ca, issued_by, FakeExchange, Identity, Script, CERT_NAME};
use std::{sync::Arc, time::Duration};

fn route(hosts: &[String], pins: &[String]) -> DomainRoute {
    DomainRoute {
        domain: "agency.example".into(),
        next_hop: String::new(),
        platform: Some(MailboxPlatform::ExchangeOnPrem {
            version: currawong_core::config::ExchangeVersion::Ex2019,
            mailbox_hosts: hosts.to_vec(),
            tls_cert_name: CERT_NAME.into(),
            ca_file: None,
            client_cert: None,
            client_key: None,
            exchange_edge: None,
            tls_pins: pins.iter().map(|pin| pin.parse().unwrap()).collect(),
        }),
    }
}

fn prober() -> Arc<Prober> {
    Arc::new(Prober::new("gw.currawong.example", Arc::new(MapDns::new())))
}

/// A server with its own self-signed certificate, and the route that pins it.
async fn pinned(script: impl FnOnce(Script) -> Script) -> (FakeExchange, DomainRoute) {
    let identity = Identity::self_signed(CERT_NAME);
    let pin = identity.spki_pin.clone();
    let server = FakeExchange::start(script(Script::new(identity))).await;
    let route = route(&[server.addr.to_string()], &[pin]);
    (server, route)
}

struct Gateway {
    deliverer: Deliverer<MapDns>,
    _dir: tempfile::TempDir,
}

async fn gateway(route: DomainRoute) -> Gateway {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.spool.dir = dir.path().join("spool");
    cfg.gateway.hostname = "gw.currawong.example".into();
    cfg.delivery.tls_database = dir.path().join("tls.sqlite");
    cfg.domains.routes = vec![route];
    let spool = Arc::new(Spool::open(&cfg.spool.dir).await.unwrap());
    Gateway {
        deliverer: Deliverer::new(spool, Arc::new(cfg), Arc::new(MapDns::new())),
        _dir: dir,
    }
}

impl Gateway {
    async fn deliver(&self) -> DeliveryOutcome {
        let env = Envelope {
            id: Envelope::new_id(),
            tenant_id: None,
            authenticated_as: None,
            mail_from: "sender@outside.example".into(),
            rcpt_to: vec!["sam@agency.example".into()],
            received_at: time::OffsetDateTime::now_utc(),
            remote_ip: "203.0.113.8".parse().unwrap(),
            helo: "client.outside.example".into(),
            attempts: 0,
            next_attempt_at: None,
            state: SpoolState::Incoming,
            direction: currawong_core::Direction::Inbound,
            tls_version: None,
            tls_cipher: None,
            rcpt_status: Vec::new(),
            prepend_headers: Vec::new(),
            dsn_sent: false,
            tls: Default::default(),
            pipeline: "deliver".into(),
        };
        let body = std::io::Cursor::new(b"Subject: x\r\n\r\nx\r\n".to_vec());
        let spool = &self.deliverer.spool;
        spool.accept(env.clone(), body).await.unwrap();
        self.deliverer.deliver(&env.id).await.unwrap()
    }
}

fn refused(outcome: &DeliveryOutcome) -> &str {
    match outcome {
        DeliveryOutcome::TempFail(detail) => detail,
        other => panic!("{other:?}"),
    }
}

// ---- #47: pins ----

#[tokio::test]
async fn a_pinned_self_signed_certificate_is_accepted_without_a_ca_file() {
    let identity = Identity::self_signed(CERT_NAME);
    for pin in [identity.spki_pin.clone(), identity.cert_pin()] {
        let server = FakeExchange::start(Script::new(identity.clone())).await;
        let route = route(&[server.addr.to_string()], &[pin]);
        let outcome = gateway(route).await.deliver().await;
        assert_eq!(outcome, DeliveryOutcome::Delivered);
        assert_eq!(server.count("DATA"), 1);
    }
}

#[tokio::test]
async fn either_of_two_pins_carries_a_route_through_a_renewal() {
    let (old, new) = (
        Identity::self_signed(CERT_NAME),
        Identity::self_signed(CERT_NAME),
    );
    let pins = [old.spki_pin.clone(), new.spki_pin.clone()];
    for identity in [old, new] {
        let server = FakeExchange::start(Script::new(identity)).await;
        let outcome = gateway(route(&[server.addr.to_string()], &pins))
            .await
            .deliver()
            .await;
        assert_eq!(outcome, DeliveryOutcome::Delivered);
    }
}

/// A pin replaces the chain and nothing else.
#[tokio::test]
async fn a_pin_does_not_excuse_another_key_name_date_or_plaintext() {
    let other = Identity::self_signed(CERT_NAME);
    let wrong_name = Identity::self_signed("exch01.agency.example");
    let expired = Identity::with_days(CERT_NAME, -1);
    // A CA that would be trusted if chains still counted does not help.
    let ca = ca();
    let issued = issued_by(&ca, CERT_NAME);
    for (served, pin, reason) in [
        (&other, &expired.spki_pin, "tls_pins"),
        (&issued, &other.spki_pin, "tls_pins"),
        (&wrong_name, &wrong_name.spki_pin, "not valid for name"),
        (&expired, &expired.spki_pin, "xpired"),
    ] {
        let server = FakeExchange::start(Script::new(served.clone())).await;
        let route = route(&[server.addr.to_string()], std::slice::from_ref(pin));
        let outcome = gateway(route).await.deliver().await;
        assert!(refused(&outcome).contains(reason), "{reason}: {outcome:?}");
        assert_eq!(server.count("MAIL"), 0);
    }
    let mut plain = Script::new(other.clone());
    plain.identity = None;
    let server = FakeExchange::start(plain).await;
    let route = route(&[server.addr.to_string()], &[other.spki_pin]);
    let outcome = gateway(route).await.deliver().await;
    assert!(
        refused(&outcome).contains("STARTTLS not offered"),
        "{outcome:?}"
    );
    assert_eq!(server.count("MAIL"), 0);
}

#[tokio::test]
async fn the_current_pin_can_be_read_from_a_server_without_trusting_it() {
    let identity = Identity::self_signed(CERT_NAME);
    let server = FakeExchange::start(Script::new(identity.clone())).await;
    let host = server.addr.to_string();
    let limit = Duration::from_secs(5);
    let cert = prober().server_certificate(&host, limit).await.unwrap();
    assert_eq!(cert.key_pin.to_string(), identity.spki_pin);
    assert_eq!(cert.certificate_pin.to_string(), identity.cert_pin());
    assert_eq!(cert.names, [CERT_NAME]);
    // What it prints is what the route takes, and nothing was sent.
    assert!(cert.key_pin.to_string().parse::<CertPin>().is_ok());
    assert_eq!(server.count("MAIL"), 0);
    let mut plain = Script::new(identity);
    plain.identity = None;
    let plain = FakeExchange::start(plain).await;
    let host = plain.addr.to_string();
    let err = prober().server_certificate(&host, limit).await.unwrap_err();
    assert!(err.contains("STARTTLS not offered"), "{err}");
}

// ---- #47: round robin ----

#[tokio::test]
async fn new_messages_take_turns_and_a_failed_server_is_tried_last() {
    let identity = Identity::self_signed(CERT_NAME);
    let first = FakeExchange::start(Script::new(identity.clone())).await;
    let second = FakeExchange::start(Script::new(identity.clone())).await;
    let mut down = Script::new(identity.clone());
    down.greeting = "421 4.3.2 Service not available".into();
    let down = FakeExchange::start(down).await;
    let hosts = [&down, &first, &second].map(|server| server.addr.to_string());
    let gateway = gateway(route(&hosts, &[identity.spki_pin])).await;
    for _ in 0..6 {
        assert_eq!(gateway.deliver().await, DeliveryOutcome::Delivered);
    }
    // The server that is down cost one attempt, not one in three, and the
    // others shared the messages.
    assert_eq!(down.sessions(), 1);
    let (a, b) = (first.count("DATA"), second.count("DATA"));
    assert_eq!(a + b, 6);
    assert!(a >= 2 && b >= 2, "{a} and {b}");
}

#[tokio::test]
async fn a_server_that_puts_messages_off_is_tried_last_but_not_for_one_recipient() {
    let full = "452 4.3.1 Insufficient system resources";
    let identity = Identity::self_signed(CERT_NAME);
    let well = Script::new(identity.clone());
    let (mut at_mail, mut at_data) = (well.clone(), well.clone());
    at_mail.mail = full.into();
    at_data.data = full.into();
    // One mailbox is over its limit; the server is well, so it keeps its turn.
    let one_mailbox = well.clone().rcpt("452 4.2.2 Mailbox full");
    for (script, sessions) in [(at_mail, 1), (at_data, 1), (one_mailbox, 2)] {
        let first = FakeExchange::start(script).await;
        let second = FakeExchange::start(well.clone()).await;
        let hosts = [&first, &second].map(|server| server.addr.to_string());
        let gateway = gateway(route(&hosts, std::slice::from_ref(&identity.spki_pin))).await;
        for _ in 0..4 {
            assert_eq!(gateway.deliver().await, DeliveryOutcome::Delivered);
        }
        assert_eq!((first.sessions(), second.sessions()), (sessions, 4));
    }
}

#[tokio::test]
async fn every_server_is_tried_before_a_message_defers() {
    let identity = Identity::self_signed(CERT_NAME);
    let mut script = Script::new(identity.clone());
    script.greeting = "421 4.3.2 Service not available".into();
    let servers = [
        FakeExchange::start(script.clone()).await,
        FakeExchange::start(script.clone()).await,
        FakeExchange::start(script).await,
    ];
    let hosts: Vec<String> = servers.iter().map(|s| s.addr.to_string()).collect();
    let gateway = gateway(route(&hosts, &[identity.spki_pin])).await;
    // The second message finds all three marked as failed and still tries them.
    for round in 1..=2 {
        assert!(refused(&gateway.deliver().await).contains("421"));
        assert!(servers.iter().all(|server| server.sessions() == round));
    }
}

// ---- #49: Edge ----

#[tokio::test]
async fn an_edge_route_delivers_to_the_edge_and_never_to_the_mailbox_servers() {
    let identity = Identity::self_signed(CERT_NAME);
    let mailbox = FakeExchange::start(Script::new(identity.clone())).await;
    let edge = FakeExchange::start(Script::new(identity.clone())).await;
    let mut route = route(&[mailbox.addr.to_string()], &[identity.spki_pin]);
    if let Some(MailboxPlatform::ExchangeOnPrem { exchange_edge, .. }) = &mut route.platform {
        *exchange_edge = Some(EdgeConfig {
            edge_hosts: vec![edge.addr.to_string()],
        });
    }
    let check = verify_domain(&route, &prober()).await;
    assert!(check.passed, "{check:?}");
    assert_eq!(check.hosts.len(), 1);
    assert_eq!(check.hosts[0].host, edge.addr.to_string());
    let gateway = gateway(route).await;
    assert_eq!(gateway.deliver().await, DeliveryOutcome::Delivered);
    assert_eq!((edge.count("DATA"), mailbox.sessions()), (1, 0));
}

// ---- #49: callout ----

fn callout_config(route: &DomainRoute, change: impl FnOnce(&mut Config)) -> Config {
    let mut cfg = Config::default();
    cfg.domains.routes = vec![route.clone()];
    cfg.exchange.callout.domains = vec!["agency.example".into()];
    change(&mut cfg);
    cfg
}

fn callout(route: &DomainRoute, change: impl FnOnce(&mut Config)) -> Arc<CalloutVerifier> {
    let cfg = callout_config(route, change);
    Arc::new(CalloutVerifier::from_config(&cfg, prober()).unwrap())
}

#[tokio::test]
async fn callout_refuses_unknown_recipients_and_never_sends_a_message() {
    let (edge, route) = pinned(|s| s.knows(&["sam@agency.example"])).await;
    let stack = CheckStack::disabled().with_recipient_verifier(callout(&route, |_| {}));
    assert_eq!(
        stack.on_recipient("nobody@agency.example").await,
        CheckResult::Reject("550 5.1.1 no such mailbox here".into())
    );
    assert_eq!(
        stack.on_recipient("Sam@Agency.example").await,
        CheckResult::Pass
    );
    // Other domains and postmaster are not asked about.
    let sessions = edge.sessions();
    for address in ["postmaster@agency.example", "x@other.example"] {
        assert_eq!(stack.on_recipient(address).await, CheckResult::Pass);
    }
    assert_eq!(edge.sessions(), sessions);
    assert_eq!(edge.count("MAIL FROM:<>"), sessions);
    assert_eq!(edge.count("DATA"), 0);
}

#[tokio::test]
async fn callout_answers_are_cached() {
    let (edge, route) = pinned(|s| s.knows(&["sam@agency.example"])).await;
    let verifier = callout(&route, |cfg| cfg.exchange.callout.negative_cache_secs = 1);
    // An hour for addresses that exist, less for those that do not.
    let defaults = Config::default().exchange.callout;
    assert_eq!(defaults.cache_secs, 3600);
    assert!(defaults.negative_cache_secs < defaults.cache_secs);
    for _ in 0..5 {
        assert_eq!(
            verifier.verify("sam@agency.example").await,
            RecipientVerdict::Exists
        );
        assert_eq!(
            verifier.verify("nobody@agency.example").await,
            RecipientVerdict::DoesNotExist
        );
    }
    assert_eq!(edge.sessions(), 2);
    // A refusal is asked about again once it expires; an acceptance is not yet.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    verifier.verify("nobody@agency.example").await;
    verifier.verify("sam@agency.example").await;
    assert_eq!(edge.sessions(), 3);
}

#[tokio::test]
async fn callout_trouble_never_refuses_mail() {
    for reply in [
        "450 4.7.1 try later",
        "452 4.3.1 Insufficient system resources",
        "550 5.7.54 SMTP; Unable to relay recipient in non-accepted domain",
        "550 no",
        "",
    ] {
        let (_server, route) = pinned(|s| s.rcpt(reply)).await;
        let verdict = callout(&route, |_| {}).verify("sam@agency.example").await;
        assert_eq!(verdict, RecipientVerdict::NoOpinion, "{reply}");
    }
    // A certificate the route would not deliver to is not believed either.
    let (server, _) = pinned(|s| s.rcpt("550 5.1.1 User unknown")).await;
    let other = Identity::self_signed(CERT_NAME).spki_pin;
    let untrusted = route(&[server.addr.to_string()], &[other]);
    let verifier = callout(&untrusted, |_| {});
    assert_eq!(
        verifier.verify("sam@agency.example").await,
        RecipientVerdict::NoOpinion
    );
    assert_eq!(server.count("RCPT"), 0);
    // A server that failed is left alone for a while.
    let sessions = server.sessions();
    verifier.verify("kim@agency.example").await;
    assert_eq!(server.sessions(), sessions);
}

#[tokio::test]
async fn callout_does_not_take_a_busy_server_to_know_its_recipients() {
    // It takes the real address, and is too busy to judge the made-up one.
    let (server, route) = pinned(|mut s| {
        s.rcpt = Arc::new(|address| {
            if address.starts_with("currawong-check-") {
                "452 4.3.1 Insufficient system resources".into()
            } else {
                "250 2.1.5 Recipient OK".into()
            }
        });
        s
    })
    .await;
    let verifier = callout(&route, |_| {});
    for sessions in 1..=2 {
        let verdict = verifier.verify("sam@agency.example").await;
        assert_eq!(verdict, RecipientVerdict::NoOpinion);
        assert_eq!(server.sessions(), sessions, "nothing was cached");
    }
}

#[tokio::test]
async fn a_server_that_ignores_quit_costs_no_answer() {
    let (server, route) = pinned(|mut s| {
        s.ignores_quit = true;
        s.knows(&["sam@agency.example", "postmaster@agency.example"])
    })
    .await;
    let verifier = callout(&route, |_| {});
    let soon = Duration::from_secs(3);
    let verdict = tokio::time::timeout(soon, verifier.verify("sam@agency.example")).await;
    assert_eq!(verdict.unwrap(), RecipientVerdict::Exists);
    let host = server.addr.to_string();
    let result = probe_within(&host, &route, &prober(), soon).await;
    assert!(result.passed() && result.rcpt_ok, "{result:?}");
}

#[tokio::test]
async fn callout_asks_the_next_server_when_one_is_down() {
    let identity = Identity::self_signed(CERT_NAME);
    let up = FakeExchange::start(Script::new(identity.clone()).knows(&[])).await;
    // Port 1 is privileged and refuses connections.
    let hosts = ["127.0.0.1:1".to_string(), up.addr.to_string()];
    let verifier = callout(&route(&hosts, &[identity.spki_pin]), |_| {});
    assert_eq!(
        verifier.verify("nobody@agency.example").await,
        RecipientVerdict::DoesNotExist
    );
}

#[tokio::test]
async fn callout_has_no_opinion_on_a_server_that_accepts_every_address() {
    let (server, route) = pinned(|s| s).await;
    let verifier = callout(&route, |_| {});
    for n in 0..5 {
        let address = format!("user{n}@agency.example");
        let verdict = verifier.verify(&address).await;
        assert_eq!(verdict, RecipientVerdict::NoOpinion);
    }
    // One session found out, with the real address and a made-up one.
    assert_eq!((server.sessions(), server.count("RCPT")), (1, 2));
}

/// An attacker guessing addresses must not reach the customer's server at
/// the speed they reach the gateway.
#[tokio::test]
async fn a_dictionary_attack_is_not_passed_on_to_exchange() {
    let (edge, route) = pinned(|s| {
        let mut script = s.knows(&["sam@agency.example"]);
        script.rcpt_delay = Duration::from_millis(20);
        script
    })
    .await;
    let verifier = callout(&route, |cfg| {
        cfg.exchange.callout.per_minute = 10;
        cfg.exchange.callout.max_concurrent = 2;
    });
    let guesses = (0..200).map(|n| {
        let verifier = Arc::clone(&verifier);
        async move { verifier.verify(&format!("guess{n}@agency.example")).await }
    });
    let verdicts = futures::future::join_all(guesses).await;
    // One more may start as the bucket refills.
    assert!(edge.sessions() <= 11, "{}", edge.sessions());
    assert!(edge.peak() <= 2, "{}", edge.peak());
    let refused = verdicts
        .iter()
        .filter(|v| **v == RecipientVerdict::DoesNotExist)
        .count();
    assert_eq!(refused, edge.sessions());
    // Everything past the limit is accepted, not refused.
    assert!(verdicts.iter().all(|v| *v != RecipientVerdict::Exists));
}

// ---- #52: health ----

async fn check(script: impl FnOnce(Script) -> Script) -> (FakeExchange, ProbeResult) {
    let (server, route) = pinned(script).await;
    let result = probe(&server.addr.to_string(), &route, &prober()).await;
    assert_eq!(server.count("DATA"), 0, "a probe never sends a message");
    (server, result)
}

fn problem(result: &ProbeResult) -> &str {
    result.problem.as_deref().expect("a problem")
}

#[tokio::test]
async fn exchange_health_passes_a_server_that_takes_mail() {
    let (server, result) = check(|s| s).await;
    assert!(result.passed(), "{result:?}");
    assert!(result.tcp_ok && result.starttls && result.cert_valid && result.rcpt_ok);
    assert!(result.banner.unwrap().contains("Microsoft ESMTP"));
    assert_eq!(result.cert_expiry_days, Some(364));
    assert_eq!(result.warning, None);
    assert_eq!(server.count("MAIL FROM:<>"), 1);
    assert_eq!(server.count("RCPT TO:<postmaster@agency.example>"), 1);
    // It still says goodbye, after giving its answer.
    let goodbye = async {
        while server.count("QUIT") == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), goodbye)
        .await
        .expect("QUIT");
}

#[tokio::test]
async fn exchange_health_warns_before_a_certificate_expires() {
    let identity = Identity::with_days(CERT_NAME, 12);
    let server = FakeExchange::start(Script::new(identity.clone())).await;
    let route = route(&[server.addr.to_string()], &[identity.spki_pin]);
    let result = verify_domain(&route, &prober()).await;
    assert!(result.passed);
    assert!(
        result.messages[0].contains("expires in 11 days"),
        "{result:?}"
    );
}

/// Each way a connector is misconfigured has its own message.
#[tokio::test]
async fn exchange_health_explains_each_smtp_failure() {
    for (change, tcp, starttls, needles) in [
        (
            (|s: Script| Script {
                identity: None,
                ..s
            }) as fn(Script) -> Script,
            true,
            false,
            ["does not offer STARTTLS", "Enable-ExchangeCertificate"],
        ),
        (
            |s| Script {
                greeting: "554 5.7.1 Access denied".into(),
                ..s
            },
            true,
            false,
            ["554 5.7.1 Access denied", "RemoteIPRanges"],
        ),
        (
            |s| Script {
                mail: "530 5.7.57 Client not authenticated".into(),
                ..s
            },
            true,
            true,
            ["530 5.7.57", "PermissionGroups"],
        ),
        (
            |s| s.rcpt("550 5.7.54 SMTP; Unable to relay"),
            true,
            true,
            [
                "refused mail for postmaster@agency.example",
                "accepted domain",
            ],
        ),
        (
            |s| s.rcpt("550 5.1.1 User unknown"),
            true,
            true,
            ["does not exist", "Every mail domain must accept"],
        ),
        (
            |s| s.rcpt("452 4.3.1 Insufficient system resources"),
            true,
            true,
            ["for now", "back pressure"],
        ),
        (
            |s| s.rcpt(""),
            true,
            true,
            ["stopped answering", "protocol log"],
        ),
    ] {
        let (_server, result) = check(change).await;
        assert_eq!((result.tcp_ok, result.starttls), (tcp, starttls));
        assert!(!result.rcpt_ok && !result.passed());
        for needle in needles {
            let text = problem(&result);
            assert!(text.contains(needle), "{needle}: {text}");
        }
    }
}

#[tokio::test]
async fn exchange_health_explains_an_unreachable_or_silent_server() {
    let probe_of = |host: &'static str| async move {
        let route = route(&[host.to_string()], &[]);
        probe(host, &route, &prober()).await
    };
    let result = probe_of("127.0.0.1:1").await;
    assert!(!result.tcp_ok);
    assert!(problem(&result).contains("Could not connect"), "{result:?}");
    let result = probe_of("exch01.agency.example").await;
    assert!(
        problem(&result).contains("could not be looked up"),
        "{result:?}"
    );
    // Accepts the connection and says nothing.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = silent.local_addr().unwrap().to_string();
    let route = route(std::slice::from_ref(&host), &[]);
    let limit = Duration::from_millis(300);
    let result = probe_within(&host, &route, &prober(), limit).await;
    assert!(result.tcp_ok && result.banner.is_none());
    assert!(problem(&result).contains("did not greet"), "{result:?}");
}

#[tokio::test]
async fn exchange_health_explains_each_certificate_failure() {
    let good = Identity::self_signed(CERT_NAME);
    // Half way through a day, so a slow run counts the same number of them.
    let expired = Identity::expiring_in(CERT_NAME, time::Duration::hours(-60));
    let wrong_name = Identity::self_signed("exch01.agency.local");
    for (served, pin, days, needles) in [
        (&expired, Some(&expired), -3, ["expired on", "Renew it"]),
        (
            &wrong_name,
            Some(&wrong_name),
            364,
            ["not for mail.agency.example", "exch01.agency.local"],
        ),
        (
            &good,
            Some(&expired),
            364,
            ["does not match any tls_pins", good.spki_pin.as_str()],
        ),
        (
            &good,
            None,
            364,
            ["not from an authority", good.spki_pin.as_str()],
        ),
    ] {
        let server = FakeExchange::start(Script::new(served.clone())).await;
        let host = server.addr.to_string();
        let pins: Vec<String> = pin.iter().map(|pin| pin.spki_pin.clone()).collect();
        let result = probe(&host, &route(std::slice::from_ref(&host), &pins), &prober()).await;
        assert!(result.starttls && !result.cert_valid && !result.rcpt_ok);
        assert_eq!(result.cert_expiry_days, Some(days));
        for needle in needles {
            let text = problem(&result);
            assert!(text.contains(needle), "{needle}: {text}");
        }
        assert_eq!(server.count("MAIL"), 0);
    }
}

/// The wizard may activate a domain only when this passes.
#[tokio::test]
async fn one_failing_server_fails_the_domain() {
    let identity = Identity::self_signed(CERT_NAME);
    let up = FakeExchange::start(Script::new(identity.clone())).await;
    let hosts = [up.addr.to_string(), "127.0.0.1:1".to_string()];
    let mut route = route(&hosts, &[identity.spki_pin]);
    // Spawned, as a web handler would be: the future must be `Send`.
    let checked = route.clone();
    let result = tokio::spawn(async move { verify_domain(&checked, &prober()).await })
        .await
        .unwrap();
    assert!(!result.passed);
    assert!(result.hosts[0].passed() && !result.hosts[1].passed());
    assert_eq!(result.messages.len(), 1);
    assert!(result.messages[0].contains("127.0.0.1:1"));
    // Nothing to check is not a pass.
    route.platform = None;
    let result = verify_domain(&route, &prober()).await;
    assert!(!result.passed && !result.messages.is_empty());
}
