//! Outbound delivery through `Deliverer::poll_due` and `deliver`, the calls
//! the daemon makes, against scripted in-process SMTP sinks.
use async_trait::async_trait;
use currawong_core::config::{Config, DomainRoute};
use currawong_smtp::{
    delivery::{Deliverer, DeliveryObserver, DeliveryOutcome},
    dns::{Answer, DnsLookup, LookupError, MapDns},
};
use currawong_spool::{Envelope, RcptStatus, Spool, SpoolState};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::mpsc,
};

type RcptReply = Arc<dyn Fn(&str) -> Vec<u8> + Send + Sync>;

#[derive(Clone)]
struct Script {
    /// `None` accepts the connection and never greets.
    greeting: Option<Vec<u8>>,
    ehlo: Vec<u8>,
    rcpt: RcptReply,
}

impl Script {
    fn ok() -> Self {
        Self {
            greeting: Some(b"220 sink ESMTP\r\n".to_vec()),
            ehlo: b"250-sink\r\n250 8BITMIME\r\n".to_vec(),
            rcpt: Arc::new(|_| b"250 2.1.5 ok\r\n".to_vec()),
        }
    }

    fn rcpt(reply: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static) -> Self {
        Self {
            rcpt: Arc::new(reply),
            ..Self::ok()
        }
    }
}

#[derive(Debug, Default)]
struct Session {
    commands: Vec<String>,
    data: Vec<u8>,
}

struct Sink {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    sessions: mpsc::UnboundedReceiver<Session>,
}

async fn sink(script: Script) -> Sink {
    sink_at("127.0.0.1:0", script).await
}

async fn sink_at(bind: &str, script: Script) -> Sink {
    let listener = TcpListener::bind(bind).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let (tx, sessions) = mpsc::unbounded_channel();
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let script = script.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let (read, mut write) = sock.into_split();
                let mut read = BufReader::new(read);
                let Some(greeting) = script.greeting.clone() else {
                    // Tarpit: hold the socket open and say nothing.
                    let mut line = Vec::new();
                    let _ = read.read_until(b'\n', &mut line).await;
                    tokio::time::sleep(Duration::from_secs(86_400)).await;
                    return;
                };
                let _ = write.write_all(&greeting).await;
                let mut session = Session::default();
                loop {
                    let mut line = Vec::new();
                    if read.read_until(b'\n', &mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let text = String::from_utf8_lossy(&line).into_owned();
                    session.commands.push(text.clone());
                    let verb = text
                        .split([' ', ':', '\r', '\n'])
                        .next()
                        .unwrap_or("")
                        .to_ascii_uppercase();
                    let reply: Vec<u8> = match verb.as_str() {
                        "EHLO" | "HELO" => script.ehlo.clone(),
                        "MAIL" | "RSET" => b"250 2.1.0 ok\r\n".to_vec(),
                        "RCPT" => {
                            let addr = text
                                .split_once('<')
                                .and_then(|(_, rest)| rest.split_once('>'))
                                .map(|(addr, _)| addr.to_string())
                                .unwrap_or_default();
                            (script.rcpt)(&addr)
                        }
                        "DATA" => {
                            let _ = write.write_all(b"354 go\r\n").await;
                            loop {
                                let mut line = Vec::new();
                                if read.read_until(b'\n', &mut line).await.unwrap_or(0) == 0 {
                                    break;
                                }
                                if line == b".\r\n" {
                                    break;
                                }
                                session.data.extend_from_slice(&line);
                            }
                            b"250 2.0.0 queued\r\n".to_vec()
                        }
                        "QUIT" => {
                            let _ = write.write_all(b"221 bye\r\n").await;
                            break;
                        }
                        _ => b"500 what\r\n".to_vec(),
                    };
                    let _ = write.write_all(&reply).await;
                }
                let _ = tx.send(session);
            });
        }
    });
    Sink {
        addr,
        hits,
        sessions,
    }
}

struct Harness {
    cfg: Config,
    spool: Arc<Spool>,
    _dir: tempfile::TempDir,
}

async fn harness() -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.spool.dir = dir.path().join("spool");
    cfg.gateway.hostname = "mx.example.test".into();
    cfg.delivery.tls_database = dir.path().join("tls.sqlite");
    let spool = Arc::new(Spool::open(&cfg.spool.dir).await.unwrap());
    Harness {
        cfg,
        spool,
        _dir: dir,
    }
}

fn route(cfg: &mut Config, domain: &str, addr: SocketAddr) {
    cfg.domains.routes.push(DomainRoute {
        domain: domain.into(),
        next_hop: addr.to_string(),
        platform: None,
    });
}

fn envelope(from: &str, rcpts: &[&str]) -> Envelope {
    Envelope {
        id: Envelope::new_id(),
        tenant_id: None,
        authenticated_as: None,
        mail_from: from.into(),
        rcpt_to: rcpts.iter().map(|rcpt| rcpt.to_string()).collect(),
        received_at: time::OffsetDateTime::now_utc(),
        remote_ip: "203.0.113.8".parse().unwrap(),
        helo: "client.test".into(),
        attempts: 0,
        next_attempt_at: None,
        state: SpoolState::Incoming,
        direction: currawong_core::Direction::Outbound,
        tls_version: None,
        tls_cipher: None,
        rcpt_status: Vec::new(),
        prepend_headers: Vec::new(),
        dsn_sent: false,
        tls: Default::default(),
        pipeline: "deliver".into(),
    }
}

const BODY: &[u8] = b"Subject: hi\r\n\r\nhello\r\n";

async fn queue(spool: &Spool, env: Envelope) -> Envelope {
    spool
        .accept(env.clone(), std::io::Cursor::new(BODY.to_vec()))
        .await
        .unwrap();
    env
}

async fn dsns(spool: &Spool) -> Vec<(Envelope, String)> {
    let mut out = Vec::new();
    for state in [
        SpoolState::Incoming,
        SpoolState::Active,
        SpoolState::Deferred,
        SpoolState::Done,
    ] {
        for env in spool.list(state).await.unwrap() {
            if env.mail_from.is_empty() {
                let body = spool.read_body(&env.id).await.unwrap();
                out.push((env, String::from_utf8_lossy(&body).into_owned()));
            }
        }
    }
    out
}

fn status<'a>(env: &'a Envelope, rcpt: &str) -> &'a RcptStatus {
    env.rcpt_status
        .iter()
        .find(|status| status.address == rcpt)
        .unwrap()
}

#[tokio::test]
async fn poll_due_honours_next_attempt_and_skips_unscanned() {
    let h = harness().await;
    let busy = sink(Script::rcpt(|_| b"450 4.2.0 busy\r\n".to_vec())).await;
    let mut cfg = h.cfg.clone();
    route(&mut cfg, "example.test", busy.addr);
    let env = queue(&h.spool, envelope("a@outside.test", &["b@example.test"])).await;
    let mut unscanned = envelope("a@outside.test", &["c@example.test"]);
    unscanned.pipeline = "pending".into();
    let unscanned = queue(&h.spool, unscanned).await;
    let deliverer = Deliverer::new(Arc::clone(&h.spool), Arc::new(cfg), Arc::new(MapDns::new()));

    deliverer.poll_due().await.unwrap();
    assert_eq!(busy.hits.load(Ordering::SeqCst), 1);
    let mut stored = h.spool.load(&env.id).await.unwrap();
    assert_eq!(stored.state, SpoolState::Deferred);
    assert_eq!(stored.attempts, 1);
    let wait = stored.next_attempt_at.unwrap() - time::OffsetDateTime::now_utc();
    assert!(wait > time::Duration::minutes(4), "{wait}");

    deliverer.poll_due().await.unwrap();
    assert_eq!(busy.hits.load(Ordering::SeqCst), 1, "not due yet");

    // The retry time passes.
    stored.next_attempt_at = Some(time::OffsetDateTime::now_utc() - time::Duration::seconds(1));
    h.spool.update(&stored).await.unwrap();
    deliverer.poll_due().await.unwrap();
    assert_eq!(busy.hits.load(Ordering::SeqCst), 2);
    assert_eq!(h.spool.load(&env.id).await.unwrap().attempts, 2);
    let untouched = h.spool.load(&unscanned.id).await.unwrap();
    assert_eq!(untouched.state, SpoolState::Incoming);
    assert!(
        untouched.rcpt_status.is_empty(),
        "unscanned mail was delivered"
    );
}

/// Panics for one domain, otherwise answers from the map.
struct PanicDns(MapDns);

#[async_trait]
impl DnsLookup for PanicDns {
    async fn lookup_ips(&self, name: &str) -> Result<Vec<IpAddr>, String> {
        self.0.lookup_ips(name).await
    }

    async fn lookup_mx(&self, name: &str) -> Result<Vec<(u16, String)>, String> {
        self.0.lookup_mx(name).await
    }

    async fn resolve_mx(&self, name: &str) -> Result<Answer<Vec<(u16, String)>>, LookupError> {
        assert_ne!(name, "boom.test", "injected failure");
        self.0.resolve_mx(name).await
    }
}

#[tokio::test]
async fn one_bad_message_does_not_stop_the_pass() {
    let h = harness().await;
    let weird = sink(Script::rcpt(|_| "250\u{e9} ok\r\n".as_bytes().to_vec())).await;
    let mut good = sink(Script::ok()).await;
    let mut cfg = h.cfg.clone();
    route(&mut cfg, "weird.test", weird.addr);
    route(&mut cfg, "example.test", good.addr);
    let boom = queue(&h.spool, envelope("a@outside.test", &["x@boom.test"])).await;
    let odd = queue(&h.spool, envelope("a@outside.test", &["x@weird.test"])).await;
    let fine = queue(&h.spool, envelope("a@outside.test", &["x@example.test"])).await;
    let deliverer = Deliverer::new(
        Arc::clone(&h.spool),
        Arc::new(cfg),
        Arc::new(PanicDns(MapDns::new())),
    );
    deliverer.poll_due().await.unwrap();
    assert!(good.sessions.recv().await.is_some());
    assert_eq!(
        h.spool.load(&fine.id).await.unwrap().state,
        SpoolState::Done
    );
    let odd = h.spool.load(&odd.id).await.unwrap();
    assert_eq!(odd.state, SpoolState::Deferred);
    assert!(status(&odd, "x@weird.test").detail.contains("bad reply"));
    assert_eq!(
        h.spool.load(&boom.id).await.unwrap().state,
        SpoolState::Incoming
    );
}

#[tokio::test(start_paused = true)]
async fn silent_host_times_out() {
    let h = harness().await;
    let tarpit = sink(Script {
        greeting: None,
        ..Script::ok()
    })
    .await;
    let mut cfg = h.cfg.clone();
    route(&mut cfg, "example.test", tarpit.addr);
    let env = queue(&h.spool, envelope("a@outside.test", &["b@example.test"])).await;
    let deliverer = Deliverer::new(Arc::clone(&h.spool), Arc::new(cfg), Arc::new(MapDns::new()));
    let outcome = deliverer.deliver(&env.id).await.unwrap();
    assert!(
        matches!(&outcome, DeliveryOutcome::TempFail(detail) if detail.contains("timed out")),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn oversized_reply_is_refused() {
    let h = harness().await;
    let mut huge = b"220 ".to_vec();
    huge.extend(std::iter::repeat_n(b'a', 1 << 20));
    let flood = sink(Script {
        greeting: Some(huge),
        ..Script::ok()
    })
    .await;
    let mut cfg = h.cfg.clone();
    route(&mut cfg, "example.test", flood.addr);
    let env = queue(&h.spool, envelope("a@outside.test", &["b@example.test"])).await;
    let deliverer = Deliverer::new(Arc::clone(&h.spool), Arc::new(cfg), Arc::new(MapDns::new()));
    let outcome = deliverer.deliver(&env.id).await.unwrap();
    assert!(
        matches!(&outcome, DeliveryOutcome::TempFail(detail) if detail.contains("too long")),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn recipients_are_judged_one_by_one() {
    let h = harness().await;
    let later = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&later);
    let mut mx = sink(Script::rcpt(move |rcpt| match rcpt {
        "gone@example.test" => b"550 5.1.1 no such user\r\n".to_vec(),
        "busy@example.test" if !flag.load(Ordering::SeqCst) => b"450 4.2.0 busy\r\n".to_vec(),
        _ => b"250 2.1.5 ok\r\n".to_vec(),
    }))
    .await;
    let mut cfg = h.cfg.clone();
    route(&mut cfg, "example.test", mx.addr);
    let env = queue(
        &h.spool,
        envelope(
            "sender@outside.test",
            &["ok@example.test", "gone@example.test", "busy@example.test"],
        ),
    )
    .await;
    let deliverer = Deliverer::new(Arc::clone(&h.spool), Arc::new(cfg), Arc::new(MapDns::new()));

    let outcome = deliverer.deliver(&env.id).await.unwrap();
    assert!(
        matches!(outcome, DeliveryOutcome::TempFail(_)),
        "{outcome:?}"
    );
    let first = mx.sessions.recv().await.unwrap();
    assert!(
        first.commands.iter().any(|cmd| cmd.starts_with("DATA")),
        "DATA must follow one accepted RCPT: {first:?}"
    );
    let stored = h.spool.load(&env.id).await.unwrap();
    assert_eq!(stored.state, SpoolState::Deferred);
    assert_eq!(status(&stored, "ok@example.test").status, "delivered");
    assert_eq!(status(&stored, "gone@example.test").status, "bounced");
    assert_eq!(status(&stored, "busy@example.test").status, "temp");

    let bounces = dsns(&h.spool).await;
    assert_eq!(bounces.len(), 1, "perm recipient bounced at once");
    let (dsn_env, dsn) = &bounces[0];
    assert_eq!(dsn_env.rcpt_to, vec!["sender@outside.test".to_string()]);
    assert!(dsn.contains("multipart/report"), "{dsn}");
    assert!(dsn.contains("delivery-status"), "{dsn}");
    assert!(
        dsn.contains("Final-Recipient: rfc822; gone@example.test"),
        "{dsn}"
    );
    assert!(dsn.contains("Status: 5.1.1"), "{dsn}");
    assert!(!dsn.contains("Final-Recipient: rfc822; busy@"), "{dsn}");
    assert!(!dsn.contains("Final-Recipient: rfc822; ok@"), "{dsn}");

    later.store(true, Ordering::SeqCst);
    let outcome = deliverer.deliver(&env.id).await.unwrap();
    assert_eq!(outcome, DeliveryOutcome::Delivered);
    let second = mx.sessions.recv().await.unwrap();
    let rcpts: Vec<_> = second
        .commands
        .iter()
        .filter(|cmd| cmd.starts_with("RCPT"))
        .collect();
    assert_eq!(rcpts.len(), 1, "only the deferred recipient is retried");
    assert!(rcpts[0].contains("busy@example.test"));
    assert_eq!(h.spool.load(&env.id).await.unwrap().state, SpoolState::Done);
    assert_eq!(dsns(&h.spool).await.len(), 1, "no second DSN");
}

#[tokio::test]
async fn expired_message_bounces_every_pending_recipient() {
    let h = harness().await;
    let mx = sink(Script::ok()).await;
    let mut cfg = h.cfg.clone();
    route(&mut cfg, "example.test", mx.addr);
    let mut env = envelope("sender@outside.test", &["late@example.test"]);
    env.received_at -= time::Duration::days(6);
    env.rcpt_status.push(RcptStatus {
        address: "late@example.test".into(),
        status: "temp".into(),
        detail: "450 busy".into(),
    });
    let env = queue(&h.spool, env).await;
    let deliverer = Deliverer::new(Arc::clone(&h.spool), Arc::new(cfg), Arc::new(MapDns::new()));
    let outcome = deliverer.deliver(&env.id).await.unwrap();
    assert!(
        matches!(outcome, DeliveryOutcome::PermFail(_)),
        "{outcome:?}"
    );
    assert_eq!(mx.hits.load(Ordering::SeqCst), 0);
    let bounces = dsns(&h.spool).await;
    assert_eq!(bounces.len(), 1);
    let dsn = &bounces[0].1;
    assert!(
        dsn.contains("Final-Recipient: rfc822; late@example.test"),
        "{dsn}"
    );
    assert!(dsn.contains("Status: 5.4.7"), "{dsn}");
    assert!(dsn.contains("450 busy"), "{dsn}");
}

/// Deliver `body` to a server that answers EHLO with `offers`. What it was
/// sent, and the status of each recipient.
async fn relayed(
    offers: &str,
    rcpts: &[&str],
    body: &str,
) -> (Option<Session>, Vec<(String, String)>) {
    let h = harness().await;
    let mut lines: Vec<&str> = vec!["sink"];
    lines.extend(offers.split(','));
    let last = lines.len() - 1;
    let ehlo = lines.iter().enumerate().map(|(n, line)| {
        let mark = if n == last { ' ' } else { '-' };
        format!("250{mark}{line}\r\n")
    });
    let mut mx = sink(Script {
        ehlo: ehlo.collect::<String>().into_bytes(),
        ..Script::ok()
    })
    .await;
    let mut cfg = h.cfg.clone();
    route(&mut cfg, "example.test", mx.addr);
    let env = envelope("a@outside.test", rcpts);
    let raw = std::io::Cursor::new(body.as_bytes().to_vec());
    h.spool.accept(env.clone(), raw).await.unwrap();
    let deliverer = Deliverer::new(Arc::clone(&h.spool), Arc::new(cfg), Arc::new(MapDns::new()));
    deliverer.deliver(&env.id).await.unwrap();
    let after = h.spool.load(&env.id).await.unwrap();
    let statuses = after.rcpt_status.into_iter();
    let session = tokio::time::timeout(Duration::from_secs(10), mx.sessions.recv()).await;
    let statuses = statuses.map(|s| (s.status, s.detail)).collect();
    (session.unwrap(), statuses)
}

fn mail_command(session: &Session) -> Option<&str> {
    let found = session.commands.iter().find(|c| c.starts_with("MAIL"));
    found.map(|command| command.trim_end())
}

#[tokio::test]
async fn the_next_server_is_told_what_it_needs_to_know() {
    let all = "SIZE 100000,8BITMIME,SMTPUTF8";
    let plain = "Subject: hi\r\n\r\nplain\r\n";
    let (session, _) = relayed(all, &["b@example.test"], plain).await;
    let session = session.unwrap();
    let size = session.data.len();
    let expected = format!("MAIL FROM:<a@outside.test> SIZE={size}");
    assert_eq!(mail_command(&session), Some(expected.as_str()));

    let body = "Subject: hi\r\n\r\ncaf\u{e9}\r\n";
    let (session, _) = relayed(all, &["b@example.test"], body).await;
    let command = session.as_ref().and_then(mail_command).unwrap();
    assert!(command.ends_with(" BODY=8BITMIME"), "{command}");

    for (rcpt, subject) in [
        ("jos\u{e9}@example.test", "hi"),
        ("b@example.test", "caf\u{e9}"),
    ] {
        let body = format!("Subject: {subject}\r\n\r\nplain\r\n");
        let (session, status) = relayed(all, &[rcpt], &body).await;
        let command = session.as_ref().and_then(mail_command).unwrap();
        assert!(command.ends_with(" SMTPUTF8"), "{command}");
        assert_eq!(status[0].0, "delivered");
    }

    // A server that offers nothing is told nothing.
    let (session, status) = relayed("HELP", &["b@example.test"], body).await;
    let command = session.as_ref().and_then(mail_command);
    assert_eq!(command, Some("MAIL FROM:<a@outside.test>"));
    assert_eq!(status[0].0, "delivered");
}

#[tokio::test]
async fn mail_the_next_server_cannot_take_is_not_sent_to_it() {
    let body = format!("Subject: big\r\n\r\n{}\r\n", "x".repeat(900));
    let (session, status) = relayed("SIZE 500", &["b@example.test"], &body).await;
    assert_eq!(mail_command(&session.unwrap()), None);
    assert_eq!(status[0].0, "bounced");
    assert!(status[0].1.contains("5.3.4"), "{status:?}");
    // No number and 0 both mean that there is no limit.
    for offers in ["SIZE", "SIZE 0"] {
        let (_, status) = relayed(offers, &["b@example.test"], &body).await;
        assert_eq!(status[0].0, "delivered", "{offers}");
    }

    // Only the recipient that needs the extension fails without it.
    let rcpts = ["jos\u{e9}@example.test", "b@example.test"];
    let (session, status) = relayed("8BITMIME", &rcpts, "Subject: x\r\n\r\nx\r\n").await;
    let commands = session.unwrap().commands;
    let asked = commands.iter().filter(|c| c.starts_with("RCPT")).count();
    assert_eq!(asked, 1, "{commands:?}");
    assert_eq!(status[0].0, "bounced");
    assert!(status[0].1.contains("5.6.7"), "{status:?}");
    assert_eq!(status[1].0, "delivered");
}

/// The gateway was off for a week: what it had accepted is tried before it is
/// given up.
#[tokio::test]
async fn old_mail_that_was_never_tried_gets_one_attempt() {
    let h = harness().await;
    let up = sink(Script::ok()).await;
    let busy = sink(Script::rcpt(|_| b"450 4.2.0 busy\r\n".to_vec())).await;
    let mut cfg = h.cfg.clone();
    route(&mut cfg, "example.test", up.addr);
    route(&mut cfg, "busy.test", busy.addr);
    let mut env = envelope("sender@outside.test", &["a@example.test", "b@busy.test"]);
    env.received_at -= time::Duration::days(7);
    let env = queue(&h.spool, env).await;
    let deliverer = Deliverer::new(Arc::clone(&h.spool), Arc::new(cfg), Arc::new(MapDns::new()));
    deliverer.deliver(&env.id).await.unwrap();
    let status = |env: &Envelope, rcpt: &str| {
        let found = env.rcpt_status.iter().find(|s| s.address == rcpt);
        found.unwrap().status.clone()
    };
    let after = h.spool.load(&env.id).await.unwrap();
    assert_eq!(status(&after, "a@example.test"), "delivered");
    assert_eq!(status(&after, "b@busy.test"), "temp");
    assert_eq!(dsns(&h.spool).await.len(), 0);

    // The one that failed is given up on the next pass, with the reason.
    deliverer.deliver(&env.id).await.unwrap();
    let after = h.spool.load(&env.id).await.unwrap();
    assert_eq!(status(&after, "b@busy.test"), "bounced");
    assert_eq!(busy.hits.load(Ordering::SeqCst), 1, "not tried again");
    let bounces = dsns(&h.spool).await;
    assert_eq!(bounces.len(), 1);
    assert!(bounces[0].1.contains("450 4.2.0 busy"), "{}", bounces[0].1);
}

#[tokio::test]
async fn dsn_is_not_duplicated_after_a_crash() {
    let h = harness().await;
    let mx = sink(Script::rcpt(|_| b"550 5.1.1 no such user\r\n".to_vec())).await;
    let mut cfg = h.cfg.clone();
    route(&mut cfg, "example.test", mx.addr);
    let env = queue(
        &h.spool,
        envelope("sender@outside.test", &["gone@example.test"]),
    )
    .await;
    let deliverer = Deliverer::new(Arc::clone(&h.spool), Arc::new(cfg), Arc::new(MapDns::new()));
    deliverer.deliver(&env.id).await.unwrap();
    assert_eq!(dsns(&h.spool).await.len(), 1);
    // A crash after the DSN was spooled but before the bounce was recorded.
    let mut stored = h.spool.load(&env.id).await.unwrap();
    stored.rcpt_status[0].status = "perm".into();
    h.spool.update(&stored).await.unwrap();
    deliverer.deliver(&env.id).await.unwrap();
    assert_eq!(dsns(&h.spool).await.len(), 1);
}

#[tokio::test]
async fn control_bytes_in_a_recipient_never_reach_the_wire() {
    let h = harness().await;
    let mut mx = sink(Script::ok()).await;
    let mut cfg = h.cfg.clone();
    route(&mut cfg, "example.test", mx.addr);
    let evil = "evil\r\nRSET\r\nRCPT TO:<x@y.test>@example.test";
    let env = queue(
        &h.spool,
        envelope("sender@outside.test", &["ok@example.test", evil]),
    )
    .await;
    let deliverer = Deliverer::new(Arc::clone(&h.spool), Arc::new(cfg), Arc::new(MapDns::new()));
    deliverer.deliver(&env.id).await.unwrap();
    let session = mx.sessions.recv().await.unwrap();
    assert!(
        !session.commands.iter().any(|cmd| cmd.starts_with("RSET")),
        "{session:?}"
    );
    let rcpts = session
        .commands
        .iter()
        .filter(|cmd| cmd.starts_with("RCPT"))
        .count();
    assert_eq!(rcpts, 1, "{session:?}");
    let stored = h.spool.load(&env.id).await.unwrap();
    assert!(status(&stored, evil).detail.contains("5.1.3"));
    let dsn = &dsns(&h.spool).await[0].1;
    assert!(!dsn.contains("\r\nRSET"), "{dsn}");
}

#[tokio::test]
async fn message_ends_with_a_single_terminator() {
    let h = harness().await;
    let mut mx = sink(Script::ok()).await;
    let mut cfg = h.cfg.clone();
    route(&mut cfg, "example.test", mx.addr);
    let env = queue(&h.spool, envelope("a@outside.test", &["b@example.test"])).await;
    let deliverer = Deliverer::new(Arc::clone(&h.spool), Arc::new(cfg), Arc::new(MapDns::new()));
    deliverer.deliver(&env.id).await.unwrap();
    let data = mx.sessions.recv().await.unwrap().data;
    assert!(data.ends_with(b"\r\n\r\nhello\r\n"), "{data:?}");
    assert!(data.starts_with(b"Received: "));
}

#[tokio::test]
async fn nxdomain_and_null_mx_bounce() {
    let h = harness().await;
    let mut dns = MapDns::new();
    dns.nxdomain.insert("gone.test".into());
    dns.mx.insert("null.test".into(), vec![(0, ".".into())]);
    let deliverer = Deliverer::new(Arc::clone(&h.spool), Arc::new(h.cfg.clone()), Arc::new(dns));
    let gone = queue(&h.spool, envelope("a@outside.test", &["x@gone.test"])).await;
    let outcome = deliverer.deliver(&gone.id).await.unwrap();
    assert!(
        matches!(&outcome, DeliveryOutcome::PermFail(detail) if detail.starts_with("5.1.2")),
        "{outcome:?}"
    );
    let null = queue(&h.spool, envelope("a@outside.test", &["x@null.test"])).await;
    let outcome = deliverer.deliver(&null.id).await.unwrap();
    assert!(
        matches!(&outcome, DeliveryOutcome::PermFail(detail) if detail.starts_with("5.1.10")),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn mx_pointing_inward_is_refused_unless_allowed() {
    let h = harness().await;
    let mx = sink(Script::ok()).await;
    let mut dns = MapDns::new();
    dns.mx
        .insert("example.test".into(), vec![(10, "mx.example.test".into())]);
    dns.ips.insert("mx.example.test".into(), vec![mx.addr.ip()]);
    let dns = Arc::new(dns);
    let env = queue(&h.spool, envelope("a@outside.test", &["b@example.test"])).await;
    let mut deliverer = Deliverer::new(
        Arc::clone(&h.spool),
        Arc::new(h.cfg.clone()),
        Arc::clone(&dns),
    );
    deliverer.mx_port = mx.addr.port();
    let outcome = deliverer.deliver(&env.id).await.unwrap();
    assert!(
        matches!(outcome, DeliveryOutcome::TempFail(_)),
        "{outcome:?}"
    );
    assert_eq!(mx.hits.load(Ordering::SeqCst), 0);

    let mut cfg = h.cfg.clone();
    cfg.delivery.allow_private_mx = true;
    let mut deliverer = Deliverer::new(Arc::clone(&h.spool), Arc::new(cfg), dns);
    deliverer.mx_port = mx.addr.port();
    let outcome = deliverer.deliver(&env.id).await.unwrap();
    assert_eq!(outcome, DeliveryOutcome::Delivered);
}

/// Two MX hosts on the same port: 127.0.0.1 (preference 10) and ::1 (20).
async fn two_mx(first: Script, second: Script) -> (Sink, Sink, MapDns) {
    let one = sink(first).await;
    let two = sink_at(&format!("[::1]:{}", one.addr.port()), second).await;
    let mut dns = MapDns::new();
    dns.mx.insert(
        "example.test".into(),
        vec![
            (10, "mx1.example.test".into()),
            (20, "mx2.example.test".into()),
        ],
    );
    dns.ips
        .insert("mx1.example.test".into(), vec![one.addr.ip()]);
    dns.ips
        .insert("mx2.example.test".into(), vec![two.addr.ip()]);
    (one, two, dns)
}

fn mx_deliverer(h: &Harness, dns: MapDns, port: u16) -> Deliverer<MapDns> {
    let mut cfg = h.cfg.clone();
    cfg.delivery.allow_private_mx = true;
    let mut deliverer = Deliverer::new(Arc::clone(&h.spool), Arc::new(cfg), Arc::new(dns));
    deliverer.mx_port = port;
    deliverer
}

fn greeting(reply: &[u8]) -> Script {
    Script {
        greeting: Some(reply.to_vec()),
        ..Script::ok()
    }
}

#[tokio::test]
async fn a_4xx_on_the_first_mx_tries_the_next() {
    let h = harness().await;
    let (busy, mut good, dns) = two_mx(
        Script::rcpt(|_| b"451 4.3.0 try later\r\n".to_vec()),
        Script::ok(),
    )
    .await;
    let deliverer = mx_deliverer(&h, dns, busy.addr.port());
    let env = queue(&h.spool, envelope("a@outside.test", &["b@example.test"])).await;
    let outcome = deliverer.deliver(&env.id).await.unwrap();
    assert_eq!(outcome, DeliveryOutcome::Delivered);
    assert_eq!(busy.hits.load(Ordering::SeqCst), 1);
    let data = good.sessions.recv().await.unwrap().data;
    assert!(data.ends_with(b"hello\r\n"));
}

#[tokio::test]
async fn permanent_only_when_every_host_failed_permanently() {
    let h = harness().await;
    let (one, _two, dns) = two_mx(
        greeting(b"554 5.7.1 go away\r\n"),
        greeting(b"421 4.3.2 busy\r\n"),
    )
    .await;
    let deliverer = mx_deliverer(&h, dns, one.addr.port());
    let env = queue(&h.spool, envelope("a@outside.test", &["b@example.test"])).await;
    let outcome = deliverer.deliver(&env.id).await.unwrap();
    assert!(
        matches!(outcome, DeliveryOutcome::TempFail(_)),
        "{outcome:?}"
    );

    let (one, _two, dns) = two_mx(
        greeting(b"554 5.7.1 go away\r\n"),
        greeting(b"554 5.7.1 no\r\n"),
    )
    .await;
    let deliverer = mx_deliverer(&h, dns, one.addr.port());
    let env = queue(&h.spool, envelope("a@outside.test", &["b@example.test"])).await;
    let outcome = deliverer.deliver(&env.id).await.unwrap();
    assert!(
        matches!(outcome, DeliveryOutcome::PermFail(_)),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn failures_bounce_only_to_trusted_senders() {
    let h = harness().await;
    let mx = sink(Script::rcpt(|_| b"550 5.1.1 no such user\r\n".to_vec())).await;
    let mut cfg = h.cfg.clone();
    route(&mut cfg, "example.test", mx.addr);
    let deliverer = Deliverer::new(Arc::clone(&h.spool), Arc::new(cfg), Arc::new(MapDns::new()));

    // Unauthenticated inbound mail: no DSN, the failure is only logged.
    let mut inbound = envelope("forged@outside.test", &["gone@example.test"]);
    inbound.direction = currawong_core::Direction::Inbound;
    let inbound = queue(&h.spool, inbound).await;
    deliverer.deliver(&inbound.id).await.unwrap();
    assert!(dsns(&h.spool).await.is_empty());
    let stored = h.spool.load(&inbound.id).await.unwrap();
    assert_eq!(status(&stored, "gone@example.test").status, "bounced");
    assert_eq!(stored.state, SpoolState::Done);

    // The same mail, but SPF passed for the sender: bounced.
    let mut verified = envelope("real@outside.test", &["gone@example.test"]);
    verified.direction = currawong_core::Direction::Inbound;
    verified.prepend_headers =
        vec!["Authentication-Results: gw.test; spf=pass smtp.mailfrom=outside.test\r\n".into()];
    let verified = queue(&h.spool, verified).await;
    deliverer.deliver(&verified.id).await.unwrap();
    assert_eq!(dsns(&h.spool).await.len(), 1);

    // Automatic mail is never bounced, even from our own users.
    let auto = envelope("robot@outside.test", &["gone@example.test"]);
    let body = b"Auto-Submitted: auto-replied\r\nSubject: x\r\n\r\nx\r\n".to_vec();
    h.spool
        .accept(auto.clone(), std::io::Cursor::new(body))
        .await
        .unwrap();
    deliverer.deliver(&auto.id).await.unwrap();
    assert_eq!(dsns(&h.spool).await.len(), 1);
}

#[tokio::test]
async fn dsns_to_one_sender_are_rate_limited() {
    let h = harness().await;
    let mx = sink(Script::rcpt(|_| b"550 5.1.1 no such user\r\n".to_vec())).await;
    let mut cfg = h.cfg.clone();
    route(&mut cfg, "example.test", mx.addr);
    let deliverer = Deliverer::new(Arc::clone(&h.spool), Arc::new(cfg), Arc::new(MapDns::new()));
    for _ in 0..12 {
        let env = queue(
            &h.spool,
            envelope("loud@outside.test", &["gone@example.test"]),
        )
        .await;
        deliverer.deliver(&env.id).await.unwrap();
    }
    assert_eq!(dsns(&h.spool).await.len(), 10);
}

#[tokio::test]
async fn a_failing_message_backs_off() {
    let h = harness().await;
    let boom = queue(&h.spool, envelope("a@outside.test", &["x@boom.test"])).await;
    let deliverer = Deliverer::new(
        Arc::clone(&h.spool),
        Arc::new(h.cfg.clone()),
        Arc::new(PanicDns(MapDns::new())),
    );
    deliverer.poll_due().await.unwrap();
    let stored = h.spool.load(&boom.id).await.unwrap();
    assert_eq!(stored.attempts, 1);
    assert!(stored.next_attempt_at.unwrap() > time::OffsetDateTime::now_utc());
}

#[tokio::test]
async fn clear_text_delivery_is_noted_in_received() {
    let h = harness().await;
    let mut mx = sink(Script::ok()).await;
    let mut cfg = h.cfg.clone();
    route(&mut cfg, "example.test", mx.addr);
    let env = queue(&h.spool, envelope("a@outside.test", &["b@example.test"])).await;
    let deliverer = Deliverer::new(Arc::clone(&h.spool), Arc::new(cfg), Arc::new(MapDns::new()));
    deliverer.deliver(&env.id).await.unwrap();
    let data = String::from_utf8(mx.sessions.recv().await.unwrap().data).unwrap();
    let received = data.split("\r\n\r\n").next().unwrap();
    assert!(received.contains("(relayed onward without TLS)"), "{data}");
}

#[tokio::test]
async fn bad_recipient_domains_never_reach_dns() {
    let h = harness().await;
    let deliverer = Deliverer::new(
        Arc::clone(&h.spool),
        Arc::new(h.cfg.clone()),
        Arc::new(PanicDns(MapDns::new())),
    );
    let env = queue(&h.spool, envelope("a@outside.test", &["x@[127.0.0.1]"])).await;
    let outcome = deliverer.deliver(&env.id).await.unwrap();
    assert!(
        matches!(&outcome, DeliveryOutcome::PermFail(d) if d.starts_with("5.1.2")),
        "{outcome:?}"
    );
}

#[derive(Default)]
struct Results(std::sync::Mutex<Vec<(String, String)>>);

impl DeliveryObserver for Results {
    fn delivery(&self, _: &Envelope, recipient: &str, status: &str, _: &str) {
        let mut seen = self.0.lock().unwrap();
        seen.push((recipient.into(), status.into()));
    }
}

#[tokio::test]
async fn the_observer_hears_each_result_once() {
    let h = harness().await;
    let sink = sink(Script::rcpt(|rcpt| match rcpt {
        "gone@example.test" => b"550 5.1.1 no such user\r\n".to_vec(),
        "busy@example.test" => b"450 4.2.0 busy\r\n".to_vec(),
        _ => b"250 2.1.5 ok\r\n".to_vec(),
    }))
    .await;
    let mut cfg = h.cfg.clone();
    route(&mut cfg, "example.test", sink.addr);
    let env = queue(
        &h.spool,
        envelope(
            "a@outside.test",
            &["ok@example.test", "gone@example.test", "busy@example.test"],
        ),
    )
    .await;
    let results = Arc::new(Results::default());
    let deliverer = Deliverer::new(Arc::clone(&h.spool), Arc::new(cfg), Arc::new(MapDns::new()))
        .with_observer(results.clone());
    deliverer.deliver(&env.id).await.unwrap();
    // The retry repeats only what is still pending, and tells nobody twice.
    deliverer.deliver(&env.id).await.unwrap();
    let mut seen = results.0.lock().unwrap().clone();
    seen.sort();
    let expected = [
        ("busy@example.test", "temp"),
        ("gone@example.test", "bounced"),
        // Reported when the refusal is saved, then again once bounced.
        ("gone@example.test", "perm"),
        ("ok@example.test", "delivered"),
    ];
    assert_eq!(
        seen,
        expected.map(|(rcpt, status)| (rcpt.to_string(), status.to_string()))
    );
}

/// A tenant's mail server that takes connections and says nothing holds up
/// that tenant's mail, and nobody else's.
#[tokio::test]
async fn a_silent_mail_server_holds_up_only_its_own_tenant() {
    let h = harness().await;
    let silent = sink(Script {
        greeting: None,
        ..Script::ok()
    })
    .await;
    let healthy = sink(Script::ok()).await;
    let mut cfg = h.cfg.clone();
    cfg.delivery.max_concurrent = 4;
    for (id, domain, addr) in [
        ("slow", "slow.test", silent.addr),
        ("fine", "example.test", healthy.addr),
    ] {
        route(&mut cfg, domain, addr);
        cfg.relay
            .tenants
            .push(currawong_core::config::TenantConfig {
                id: id.into(),
                domains: vec![domain.into()],
                ..Default::default()
            });
    }
    for _ in 0..10 {
        queue(&h.spool, envelope("a@outside.test", &["x@slow.test"])).await;
    }
    let deliverer = Arc::new(Deliverer::new(
        Arc::clone(&h.spool),
        Arc::new(cfg),
        Arc::new(MapDns::new()),
    ));
    let started = tokio::time::Instant::now();
    deliverer.start_due().await.unwrap();
    // Waiting for the silent server would take its five minute timeout.
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "it does not wait"
    );
    // Mail that arrives while the silent server is being waited for.
    for round in 1..=3 {
        for _ in 0..5 {
            queue(&h.spool, envelope("a@outside.test", &["b@example.test"])).await;
        }
        deliverer.start_due().await.unwrap();
        let wanted = round * 5;
        let all = async {
            while healthy.hits.load(Ordering::SeqCst) < wanted {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let arrived = tokio::time::timeout(Duration::from_secs(10), all).await;
        assert!(arrived.is_ok(), "round {round}");
    }
    // Half of the four places at most, and no message twice.
    assert!(silent.hits.load(Ordering::SeqCst) <= 2);
    assert_eq!(healthy.hits.load(Ordering::SeqCst), 15);
}

/// Exchange comes back after patching. New mail shows that it does, and the
/// mail that waited goes with it, not an hour later. A full mailbox is no
/// reason to try again.
#[tokio::test]
async fn waiting_mail_follows_once_a_server_is_back() {
    let mut h = harness().await;
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = free.local_addr().unwrap();
    drop(free);
    route(&mut h.cfg, "agency.test", addr);
    let deliverer = Deliverer::new(
        Arc::clone(&h.spool),
        Arc::new(h.cfg.clone()),
        Arc::new(MapDns::new()),
    );
    let deliverer = Arc::new(deliverer);
    let state = async |env: &Envelope| h.spool.load(&env.id).await.unwrap();
    let until = async |env: &Envelope, state_wanted: SpoolState, attempts: u32| {
        for _ in 0..600 {
            let now = state(env).await;
            if now.state == state_wanted && now.attempts >= attempts {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{:?}", state(env).await);
    };
    let mut waiting = Vec::new();
    for name in ["a@agency.test", "b@agency.test", "full@agency.test"] {
        waiting.push(queue(&h.spool, envelope("x@outside.test", &[name])).await);
    }
    deliverer.start_due().await.unwrap();
    for env in &waiting {
        until(env, SpoolState::Deferred, 1).await;
        let next = state(env).await.next_attempt_at.unwrap();
        assert!(next > time::OffsetDateTime::now_utc() + time::Duration::minutes(4));
    }

    let mut back = sink_at(
        &addr.to_string(),
        Script::rcpt(|rcpt| match rcpt {
            "full@agency.test" => b"452 4.2.2 mailbox full\r\n".to_vec(),
            _ => b"250 2.1.5 ok\r\n".to_vec(),
        }),
    )
    .await;
    let first = queue(&h.spool, envelope("x@outside.test", &["new@agency.test"])).await;
    deliverer.start_now(first.id.clone()).await;
    for env in [&first, &waiting[0], &waiting[1]] {
        until(env, SpoolState::Done, 0).await;
    }
    until(&waiting[2], SpoolState::Deferred, 2).await;
    // The server answers for that one, so another delivery does not wake it.
    let second = queue(&h.spool, envelope("x@outside.test", &["new@agency.test"])).await;
    deliverer.start_now(second.id.clone()).await;
    until(&second, SpoolState::Done, 0).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(state(&waiting[2]).await.attempts, 2);
    let mut tried = 0;
    while let Ok(session) = back.sessions.try_recv() {
        tried += session.commands.iter().any(|line| line.contains("full@")) as usize;
    }
    assert_eq!(tried, 1);
}

/// Sixteen large messages in memory at once could end the gateway. A few go at
/// a time, and small mail does not wait for them.
#[tokio::test]
async fn large_mail_takes_turns_and_small_mail_does_not_wait_for_it() {
    let mut h = harness().await;
    let silent = sink(Script {
        greeting: None,
        ..Script::ok()
    })
    .await;
    let healthy = sink(Script::ok()).await;
    // Room for eight of these, and for four messages of twice the size.
    h.cfg.limits.max_message_bytes = 1024 * 1024;
    h.cfg.delivery.max_per_destination = 16;
    route(&mut h.cfg, "slow.test", silent.addr);
    route(&mut h.cfg, "example.test", healthy.addr);
    let large = [b"Subject: large\r\n\r\n".to_vec(), vec![b'x'; 2_000_000]].concat();
    for _ in 0..10 {
        let env = envelope("a@outside.test", &["x@slow.test"]);
        h.spool
            .accept(env, std::io::Cursor::new(large.clone()))
            .await
            .unwrap();
    }
    let deliverer = Arc::new(Deliverer::new(
        Arc::clone(&h.spool),
        Arc::new(h.cfg.clone()),
        Arc::new(MapDns::new()),
    ));
    deliverer.start_due().await.unwrap();
    let small = queue(&h.spool, envelope("a@outside.test", &["b@example.test"])).await;
    deliverer.start_now(small.id.clone()).await;
    let arrived = async {
        while healthy.hits.load(Ordering::SeqCst) < 1 || silent.hits.load(Ordering::SeqCst) < 4 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), arrived)
        .await
        .expect("small mail goes, and four large ones");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(silent.hits.load(Ordering::SeqCst), 4);
}
