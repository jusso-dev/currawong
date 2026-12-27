//! #48 and #50 at the SMTP edge: the routing loop guard, mail a hybrid
//! organisation's own servers pass on, and the journal address. Sessions run
//! over `tokio::io::duplex`, so the peer address is whatever a test says.
use currawong_core::{
    config::{Config, DomainRoute, ExchangeVersion, ListenerRole, MailboxPlatform, TenantConfig},
    Direction,
};
use currawong_integrations::export::{self, BusOptions, Event, EventBus, EventKind, ExportError};
use currawong_smtp::{
    checks::CheckStack, delivery::outbound_bytes, relay::Relay, run_session,
    session::SessionContext, session::JOURNAL_PIPELINE, stream::BoxIo,
};
use currawong_spool::{Envelope, Spool, SpoolState};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader},
    sync::mpsc,
    time::timeout,
};

const GATEWAY: &str = "gw.currawong.test";
const EXCHANGE: [u8; 4] = [192, 0, 2, 25];
const GLOBEX: [u8; 4] = [198, 51, 100, 25];
const STRANGER: [u8; 4] = [203, 0, 113, 9];
const JOURNAL: &str = "journal-agency@ingest.currawong.test";

struct Harness {
    cfg: Config,
    spool: Arc<Spool>,
    relay: Arc<Relay>,
    _dir: tempfile::TempDir,
}

/// `agency` has `EXCHANGE` as its server and `globex` has `GLOBEX`.
async fn harness(edit: impl FnOnce(&mut Config)) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.spool.dir = dir.path().join("spool");
    cfg.gateway.hostname = GATEWAY.into();
    cfg.domains.accept = vec!["agency.test".into(), "globex.test".into()];
    let tenant = |id: &str, ip: [u8; 4]| TenantConfig {
        id: id.into(),
        domains: vec![format!("{id}.test")],
        trusted_cidrs: vec![format!("{}/32", std::net::Ipv4Addr::from(ip))],
        ..TenantConfig::default()
    };
    cfg.relay.tenants = vec![tenant("agency", EXCHANGE), tenant("globex", GLOBEX)];
    edit(&mut cfg);
    let spool = Arc::new(Spool::open(&cfg.spool.dir).await.unwrap());
    let relay = Relay::open(&dir.path().join("relay.sqlite"), &cfg.relay.tenants).unwrap();
    Harness {
        cfg,
        spool,
        relay: Arc::new(relay),
        _dir: dir,
    }
}

fn hybrid(cfg: &mut Config) {
    cfg.domains.routes = vec![DomainRoute {
        domain: "agency.test".into(),
        next_hop: "agency-test.mail.protection.outlook.com".into(),
        platform: Some(MailboxPlatform::ExchangeOnPrem {
            version: ExchangeVersion::Ex2019,
            mailbox_hosts: vec!["exch01.agency.test".into()],
            tls_cert_name: "mail.agency.test".into(),
            ca_file: None,
            client_cert: None,
            client_key: None,
            exchange_edge: None,
            tls_pins: Vec::new(),
        }),
    }];
}

fn journalled(cfg: &mut Config) {
    cfg.relay.tenants[0].journal_address = Some(JOURNAL.into());
}

struct Peer {
    ip: [u8; 4],
    tls: bool,
}

const fn over_tls(ip: [u8; 4]) -> Peer {
    Peer { ip, tls: true }
}

const fn plain(ip: [u8; 4]) -> Peer {
    Peer { ip, tls: false }
}

impl Harness {
    /// Send each command and return its reply. `DATA` is followed by the
    /// message, and its reply is the one after the final dot.
    async fn talk(&self, peer: Peer, commands: &[&str], message: &[u8]) -> Vec<String> {
        let ctx = Arc::new(SessionContext {
            cfg: Arc::new(self.cfg.clone()),
            spool: Arc::clone(&self.spool),
            tls: None,
            checks: Arc::new(CheckStack::disabled()),
            relay: Arc::clone(&self.relay),
            role: ListenerRole::Inbound,
        });
        let (client, server) = tokio::io::duplex(4 << 20);
        let from = SocketAddr::from((peer.ip, 41_000));
        let tls = peer.tls.then(|| ("TLSv1_3".into(), "TLS13_AES".into()));
        tokio::spawn(async move {
            let shutdown = tokio_util::sync::CancellationToken::new();
            run_session(BoxIo::new(server), from, ctx, shutdown, tls).await;
        });
        let (read, mut write) = tokio::io::split(client);
        let mut read = BufReader::new(read);
        reply(&mut read).await;
        write.write_all(b"EHLO host.test\r\n").await.unwrap();
        reply(&mut read).await;
        let mut replies = Vec::new();
        for command in commands {
            write
                .write_all(format!("{command}\r\n").as_bytes())
                .await
                .unwrap();
            let mut answer = reply(&mut read).await;
            if *command == "DATA" && answer.starts_with("354") {
                write.write_all(message).await.unwrap();
                write.write_all(b".\r\n").await.unwrap();
                answer = reply(&mut read).await;
            }
            replies.push(answer);
        }
        replies
    }

    async fn last(&self, peer: Peer, commands: &[&str], message: &[u8]) -> String {
        self.talk(peer, commands, message).await.pop().unwrap()
    }

    /// The one message in the spool, moved out of the way.
    async fn take(&self) -> (Envelope, Vec<u8>) {
        let mut all = self.spool.list(SpoolState::Incoming).await.unwrap();
        assert_eq!(all.len(), 1);
        let env = all.remove(0);
        let body = self.spool.read_body(&env.id).await.unwrap();
        self.spool
            .transition(&env.id, SpoolState::Done)
            .await
            .unwrap();
        (env, body)
    }
}

async fn reply<R: AsyncRead + Unpin>(read: &mut BufReader<R>) -> String {
    let mut all = String::new();
    loop {
        let mut line = String::new();
        let n = timeout(Duration::from_secs(10), read.read_line(&mut line))
            .await
            .expect("a reply")
            .unwrap_or(0);
        all.push_str(&line);
        if n == 0 || line.as_bytes().get(3) != Some(&b'-') {
            return all;
        }
    }
}

const RAW: &[u8] = b"From: a@outside.test\r\nTo: sam@agency.test\r\nSubject: hi\r\n\r\nhello\r\n";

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

/// Exchange sends its bounces and out-of-office replies from the null sender,
/// mostly to people outside.
#[tokio::test]
async fn a_tenants_own_server_sends_bounces_and_automatic_replies_out() {
    let h = harness(|_| {}).await;
    let commands = ["MAIL FROM:<>", "RCPT TO:<a@outside.test>", "DATA"];
    let answer = h.last(plain(EXCHANGE), &commands, RAW).await;
    assert!(answer.starts_with("250"), "{answer}");
    let (env, _) = h.take().await;
    assert_eq!(env.mail_from, "");
    assert_eq!(env.tenant_id.as_deref(), Some("agency"));
    assert_eq!(env.direction, Direction::Outbound);
    let replies = h.talk(plain(STRANGER), &commands[..2], RAW).await;
    assert!(replies[1].starts_with("550 5.7.1 Relaying"), "{replies:?}");
}

/// Exchange cannot place the recipient and sends the message back each time.
/// Its own `Received` field names the gateway too, and must not count.
#[tokio::test]
async fn loop_is_rejected_on_the_fourth_pass_with_an_event() {
    let overflow = tempfile::tempdir().unwrap();
    let (tx, mut events) = mpsc::unbounded_channel();
    let options = BusOptions {
        queue_capacity: 16,
        batch_size: 1,
        overflow_dir: overflow.path().into(),
        overflow_max_files: 16,
        retry_initial: Duration::from_millis(10),
        retry_max: Duration::from_millis(10),
    };
    let bus = EventBus::start(vec![Arc::new(Capture(tx))], &options).unwrap();
    export::install(bus).ok().expect("the only bus here");

    let h = harness(hybrid).await;
    let commands = [
        "MAIL FROM:<a@outside.test>",
        "RCPT TO:<sam@agency.test>",
        "DATA",
    ];
    let mut wire = RAW.to_vec();
    for pass in 1..=3 {
        let ip = if pass == 1 { STRANGER } else { EXCHANGE };
        let answer = h.last(plain(ip), &commands, &wire).await;
        assert!(answer.starts_with("250"), "pass {pass}: {answer}");
        let (env, body) = h.take().await;
        wire = format!(
            "Received: from {GATEWAY} (203.0.113.10) by EXCH01.agency.test\r\n (192.0.2.25) \
             with Microsoft SMTP Server id 15.2; Wed, 14 Oct 2026 01:00:00 +0000\r\n"
        )
        .into_bytes();
        wire.extend(outbound_bytes(&env, &body, GATEWAY));
    }
    let answer = h.last(plain(EXCHANGE), &commands, &wire).await;
    assert_eq!(answer, "554 5.4.6 Routing loop detected\r\n");
    assert!(h.spool.list(SpoolState::Incoming).await.unwrap().is_empty());
    // Nothing half written is left either.
    let left = std::fs::read_dir(h.cfg.spool.dir.join("incoming")).unwrap();
    assert_eq!(left.count(), 0);

    // The bus is process-wide: another test's loop is not from Exchange.
    let from_exchange = |event: &Event| matches!(&event.kind, EventKind::RoutingLoop { remote_ip, .. } if remote_ip == "192.0.2.25");
    let event = timeout(Duration::from_secs(10), async {
        loop {
            let event = events.recv().await.unwrap();
            if from_exchange(&event) {
                return event;
            }
        }
    })
    .await
    .expect("a routing loop event");
    assert_eq!(event.tenant_id.as_deref(), Some("agency"));
    let EventKind::RoutingLoop {
        mail_from,
        rcpt_to,
        remote_ip,
        own_hops,
        total_hops,
    } = event.kind
    else {
        panic!("{event:?}");
    };
    assert_eq!(mail_from, "a@outside.test");
    assert_eq!(rcpt_to, ["sam@agency.test"]);
    assert_eq!(remote_ip, "192.0.2.25");
    assert_eq!((own_hops, total_hops), (3, 6));
}

#[tokio::test]
async fn loop_guard_refuses_more_than_fifty_hops_and_the_session_goes_on() {
    let h = harness(|_| {}).await;
    let hops = |n: usize| {
        let mut raw = "Received: from a.test by b.test; Wed, 14 Oct 2026 01:00:00 +0000\r\n"
            .repeat(n)
            .into_bytes();
        // No blank line and no body: the last field still counts.
        raw.extend_from_slice(b"Subject: hi\r\nReceived: from b.test by c.test; now\r\n");
        raw
    };
    let send = [
        "MAIL FROM:<a@outside.test>",
        "RCPT TO:<sam@agency.test>",
        "DATA",
        "NOOP",
    ];
    let replies = h.talk(plain(STRANGER), &send, &hops(50)).await;
    assert!(replies[2].starts_with("554 5.4.6"), "{replies:?}");
    assert!(replies[3].starts_with("250"), "{replies:?}");
    let replies = h.talk(plain(STRANGER), &send, &hops(49)).await;
    assert!(replies[2].starts_with("250"), "{replies:?}");
}

/// Exchange passes a stranger's mail between the halves of a hybrid
/// organisation. That is not the tenant's outbound mail, and must not become
/// a way to relay.
#[tokio::test]
async fn hybrid_servers_pass_on_foreign_mail_to_their_own_domains_only() {
    let from = "MAIL FROM:<a@outside.test>";
    let h = harness(hybrid).await;
    let answer = h
        .last(
            plain(EXCHANGE),
            &[from, "RCPT TO:<sam@agency.test>", "DATA"],
            RAW,
        )
        .await;
    assert!(answer.starts_with("250"), "{answer}");
    let (env, _) = h.take().await;
    assert_eq!((env.tenant_id, env.direction), (None, Direction::Inbound));
    for (rcpt, want) in [
        ("RCPT TO:<x@elsewhere.test>", "550 5.7.1 Relaying denied"),
        ("RCPT TO:<x@globex.test>", "550 5.7.1 sender domain"),
    ] {
        let answer = h.last(plain(EXCHANGE), &[from, rcpt], RAW).await;
        assert!(answer.starts_with(want), "{rcpt}: {answer}");
    }
    // The tenant's own mail is still outbound.
    let own = [
        "MAIL FROM:<sam@agency.test>",
        "RCPT TO:<x@elsewhere.test>",
        "DATA",
    ];
    assert!(h.last(plain(EXCHANGE), &own, RAW).await.starts_with("250"));
    let (env, _) = h.take().await;
    assert_eq!(env.direction, Direction::Outbound);
    assert_eq!(env.tenant_id.as_deref(), Some("agency"));
    // Without a hybrid route the sender is refused straight away, as before.
    let h = harness(|_| {}).await;
    let answer = h.last(plain(EXCHANGE), &[from], RAW).await;
    assert!(answer.starts_with("550 5.7.1 sender domain"), "{answer}");
}

#[tokio::test]
async fn journal_mail_is_taken_from_the_tenants_exchange_over_tls() {
    let h = harness(journalled).await;
    for from in ["<>", "<admin@agency.test>", "<ndr@elsewhere.test>"] {
        let answer = h
            .last(
                over_tls(EXCHANGE),
                &[
                    &format!("MAIL FROM:{from}"),
                    "RCPT TO:<Journal-Agency@ingest.currawong.test>",
                    "DATA",
                ],
                RAW,
            )
            .await;
        assert!(answer.starts_with("250"), "{from}: {answer}");
        let (env, _) = h.take().await;
        assert_eq!(env.pipeline, JOURNAL_PIPELINE);
        assert_eq!(env.tenant_id.as_deref(), Some("agency"));
        assert_eq!(env.direction, Direction::Inbound);
    }
}

#[tokio::test]
async fn journal_mail_from_anywhere_else_or_without_tls_is_refused() {
    let h = harness(journalled).await;
    h.relay
        .upsert_credential("agency", "app@agency.test", "s3cret-pass")
        .unwrap();
    let journal = format!("RCPT TO:<{JOURNAL}>");
    for (peer, want) in [
        (over_tls(STRANGER), "550 5.7.1"),
        // Another tenant's Exchange.
        (over_tls(GLOBEX), "550 5.7.1"),
        (plain(EXCHANGE), "530 5.7.0"),
        (plain(STRANGER), "550 5.7.1"),
    ] {
        let ip = peer.ip;
        let replies = h.talk(peer, &["MAIL FROM:<>", &journal, "DATA"], RAW).await;
        assert!(replies[1].starts_with(want), "{ip:?}: {replies:?}");
        assert!(replies[2].starts_with("503"), "{ip:?}: {replies:?}");
    }
    // A login is not the tenant's Exchange server.
    use base64::Engine;
    let token = base64::engine::general_purpose::STANDARD.encode("\0app@agency.test\0s3cret-pass");
    let replies = h
        .talk(
            over_tls(STRANGER),
            &[
                &format!("AUTH PLAIN {token}"),
                "MAIL FROM:<app@agency.test>",
                &journal,
            ],
            RAW,
        )
        .await;
    assert!(replies[0].starts_with("235"), "{replies:?}");
    assert!(replies[2].starts_with("550 5.7.1"), "{replies:?}");
    assert!(h.spool.list(SpoolState::Incoming).await.unwrap().is_empty());
}

/// A shared transaction would give one envelope two fates.
#[tokio::test]
async fn journal_mail_does_not_share_a_transaction() {
    let h = harness(journalled).await;
    let journal = format!("RCPT TO:<{JOURNAL}>");
    let mailbox = "RCPT TO:<sam@agency.test>";
    let from = "MAIL FROM:<admin@agency.test>";
    for (first, second) in [(journal.as_str(), mailbox), (mailbox, journal.as_str())] {
        let replies = h
            .talk(
                over_tls(EXCHANGE),
                &[from, first, second, "RSET", from, second],
                RAW,
            )
            .await;
        assert!(replies[1].starts_with("250"), "{replies:?}");
        assert!(replies[2].starts_with("452 4.5.3"), "{replies:?}");
        // On its own it is accepted, so nothing is lost.
        assert!(replies[5].starts_with("250"), "{replies:?}");
    }
    // Journalling lets any sender through to the journal address, and only there.
    let replies = h
        .talk(
            over_tls(EXCHANGE),
            &["MAIL FROM:<ndr@elsewhere.test>", mailbox],
            RAW,
        )
        .await;
    assert!(replies[1].starts_with("550 5.7.1"), "{replies:?}");
}
