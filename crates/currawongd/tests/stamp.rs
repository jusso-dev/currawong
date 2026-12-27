//! #48: mail Exchange hands back is not scanned twice, and a scan stamp is
//! not a way past the scanner or past outbound policy. Each test sends a
//! message through the daemon's pipeline, does to the delivered copy what the
//! case is about, and sends it through again under a policy that holds
//! everything it looks at.
use currawong_auth::{generate, AuthChecker, KeyStore};
use currawong_core::{
    config::{Config, TenantConfig, TenantMode},
    telemetry, Direction,
};
use currawong_policy::{default_pack, Action, Condition, Policy, PolicySet, Scope};
use currawong_quarantine::QuarantineStore;
use currawong_smtp::delivery::outbound_bytes;
use currawong_spool::{Envelope, Spool, SpoolState};
use currawong_store::{MessageQuery, State};
use currawongd::{classify_pending, url_protection, Pipeline};
use std::{io::Cursor, sync::Arc};
use time::OffsetDateTime;
use tokio::sync::{Mutex, MutexGuard};

const GATEWAY: &str = "gw.currawong.test";
const INTERNET: &str = "198.51.100.7";
const EXCHANGE: &str = "192.0.2.25";
const GLOBEX: &str = "192.0.2.99";
const STAMP: &str = "X-Currawong-Scan";
const RAW: &str = "From: a@outside.test\r\nTo: sam@agency.test\r\nSubject: order\r\n\
    Date: Wed, 14 Oct 2026 01:00:00 +0000\r\nMessage-ID: <48@outside.test>\r\n\r\n\
    Please see https://shop.outside.test/48 for the order.\r\n";

/// The skip counter is process-wide, so one test at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

struct Gateway {
    cfg: Config,
    pipeline: Pipeline,
    spool: Spool,
    held: QuarantineStore,
    state: State,
    dir: tempfile::TempDir,
    _turn: MutexGuard<'static, ()>,
}

fn tenant(id: &str, server: &str) -> TenantConfig {
    TenantConfig {
        id: id.into(),
        domains: vec![format!("{id}.test")],
        trusted_cidrs: vec![format!("{server}/32")],
        ..TenantConfig::default()
    }
}

fn hold(id: &str, conditions: Vec<Condition>) -> PolicySet {
    let mut set = default_pack().clone();
    set.policies.push(Policy {
        id: id.into(),
        tenant_id: None,
        scope: Scope::Global,
        priority: 1,
        enabled: true,
        dry_run: false,
        mandatory: false,
        override_floor: Vec::new(),
        conditions,
        actions: vec![Action::Quarantine("review".into())],
    });
    set
}

async fn gateway(edit: impl FnOnce(&mut Config)) -> Gateway {
    let turn = ONE_AT_A_TIME.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.spool.dir = dir.path().join("spool");
    cfg.gateway.hostname = GATEWAY.into();
    cfg.auth.authserv_id = GATEWAY.into();
    cfg.scanner.enabled = false;
    cfg.classify.enabled = false;
    cfg.dkim.database = dir.path().join("dkim.sqlite");
    cfg.dkim.kek_path = dir.path().join("dkim.kek");
    cfg.url_rewrite.base_url = "https://links.currawong.test".into();
    cfg.url_rewrite.key_file = dir.path().join("url.key");
    cfg.url_rewrite.click_log = dir.path().join("clicks.jsonl");
    std::fs::write(&cfg.url_rewrite.key_file, [0x48u8; 32]).unwrap();
    cfg.domains.accept = vec!["agency.test".into(), "globex.test".into()];
    cfg.relay.tenants = vec![tenant("agency", EXCHANGE), tenant("globex", GLOBEX)];
    edit(&mut cfg);
    let state = State::in_memory().unwrap();
    let auth = AuthChecker::offline(GATEWAY).unwrap();
    let mut pipeline = Pipeline::new(Arc::new(cfg.clone()), auth).with_state(state.clone());
    if cfg.url_rewrite.enabled {
        pipeline = pipeline.with_url_rewriter(url_protection(&cfg).unwrap().0);
    }
    Gateway {
        spool: Spool::open(&cfg.spool.dir).await.unwrap(),
        held: QuarantineStore::open(dir.path().join("held")).unwrap(),
        cfg,
        pipeline,
        state,
        dir,
        _turn: turn,
    }
}

struct Pass {
    env: Envelope,
    /// What the next hop receives.
    wire: String,
}

impl Pass {
    fn stamps(&self) -> Vec<&str> {
        self.wire
            .split("\r\n\r\n")
            .next()
            .unwrap()
            .lines()
            .filter(|line| line.to_ascii_lowercase().starts_with("x-currawong-scan"))
            .collect()
    }
}

impl Gateway {
    /// One message as the session would spool it: a tenant's own sender from
    /// a trusted address is outbound mail, anything else is inbound.
    async fn send(&mut self, ip: &str, from: &str, to: &[&str], raw: &str) -> Pass {
        let owned = [(EXCHANGE, "agency"), (GLOBEX, "globex")]
            .into_iter()
            .find(|(server, id)| *server == ip && from.ends_with(&format!("@{id}.test")));
        let env = Envelope {
            id: Envelope::new_id(),
            tenant_id: owned.map(|(_, id)| id.to_string()),
            authenticated_as: None,
            mail_from: from.into(),
            rcpt_to: to.iter().map(|r| r.to_string()).collect(),
            received_at: OffsetDateTime::now_utc(),
            remote_ip: ip.parse().unwrap(),
            helo: "client.test".into(),
            attempts: 0,
            next_attempt_at: None,
            state: SpoolState::Incoming,
            direction: if owned.is_some() {
                Direction::Outbound
            } else {
                Direction::Inbound
            },
            tls_version: None,
            tls_cipher: None,
            rcpt_status: Vec::new(),
            prepend_headers: Vec::new(),
            dsn_sent: false,
            tls: Default::default(),
            pipeline: "pending".into(),
        };
        self.spool
            .accept(env.clone(), Cursor::new(raw.as_bytes().to_vec()))
            .await
            .unwrap();
        classify_pending(&self.spool, &self.pipeline, &self.held)
            .await
            .unwrap();
        self.pass(&env.id).await
    }

    async fn pass(&self, id: &currawong_core::MessageId) -> Pass {
        let env = self.spool.load(id).await.unwrap();
        let body = self.spool.read_body(id).await.unwrap();
        Pass {
            wire: String::from_utf8(outbound_bytes(&env, &body, GATEWAY)).unwrap(),
            env,
        }
    }

    /// First pass: a message from the internet, delivered to Exchange.
    async fn deliver(&mut self, to: &[&str], raw: &str) -> Pass {
        let first = self.send(INTERNET, "a@outside.test", to, raw).await;
        assert_eq!(first.env.pipeline, "deliver");
        first
    }

    fn hold_everything(&mut self) {
        self.pipeline.set_policies(hold("hold-all", Vec::new()));
    }
}

/// What Exchange does to a message it relays.
fn through_exchange(wire: &str) -> String {
    let refolded = wire.replacen("Subject: order", "Subject:\r\n order", 1);
    assert_ne!(refolded, wire);
    format!(
        "Received: from {GATEWAY} (203.0.113.10) by EXCH01.agency.test (192.0.2.25) with \
         Microsoft SMTP Server id 15.2; now\r\nX-MS-Exchange-Organization-SCL: -1\r\n{refolded}\r\n"
    )
}

fn skipped() -> u64 {
    let body = telemetry::metrics_body();
    let line = body
        .lines()
        .find(|line| line.starts_with("currawong_scan_skipped_total"))
        .expect("the counter is listed from start-up");
    line.rsplit(' ').next().unwrap().parse().unwrap()
}

#[tokio::test]
async fn stamp_from_a_trusted_relay_skips_the_scan_and_keeps_the_verdict() {
    let mut gw = gateway(|_| {}).await;
    let first = gw.deliver(&["sam@agency.test"], RAW).await;
    let stamp = first.stamps()[0].to_string();
    assert!(stamp.starts_with(&format!("{STAMP}: {GATEWAY};{};", first.env.id)));
    let before = skipped();
    gw.hold_everything();
    let mut wire = first.wire;
    // Twice round: relaying neither uses the stamp up nor renews it.
    for round in 1..=2 {
        let raw = through_exchange(&wire);
        let next = gw
            .send(EXCHANGE, "a@outside.test", &["Sam@Agency.test"], &raw)
            .await;
        assert_eq!(next.env.pipeline, "deliver", "round {round}");
        assert_eq!(next.stamps(), [stamp.as_str()], "round {round}");
        assert_eq!(skipped(), before + round);
        let query = MessageQuery {
            id: Some(next.env.id.to_string()),
            ..MessageQuery::default()
        };
        let rows = gw
            .state
            .messages
            .list(&currawong_store::Scope::tenant("agency"), &query)
            .unwrap();
        assert_eq!(rows[0].verdict, "deliver");
        // Refolding is only done once.
        wire = next
            .wire
            .replacen("Subject:\r\n order", "Subject: order", 1);
    }
}

/// The issue's test: a forged stamp is taken off and the message is scanned.
#[tokio::test]
async fn forged_stamp_is_removed_and_the_message_is_scanned() {
    let mut gw = gateway(|_| {}).await;
    let before = skipped();
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let forged = format!(
        "{STAMP}: {GATEWAY};01ARZ3NDEKTSV4RRFFQ69G5FAV;{now};{}\r\n",
        "ab".repeat(32)
    );
    let raw = format!("{forged}x-currawong-scan : junk\r\n{RAW}");
    let clean = gw
        .send(EXCHANGE, "a@outside.test", &["sam@agency.test"], &raw)
        .await;
    assert_eq!(clean.env.pipeline, "deliver");
    let stamps = clean.stamps();
    assert_eq!(stamps.len(), 1, "{stamps:?}");
    assert!(stamps[0].contains(clean.env.id.as_str()) && !stamps[0].contains("abab"));

    gw.hold_everything();
    let held = gw
        .send(EXCHANGE, "a@outside.test", &["sam@agency.test"], &raw)
        .await;
    assert_eq!(held.env.pipeline, "quarantine");
    let body = gw.spool.read_body(&held.env.id).await.unwrap();
    assert_eq!(String::from_utf8(body).unwrap(), RAW);
    assert_eq!(skipped(), before);
}

/// Every way a genuine stamp must not count.
#[tokio::test]
async fn genuine_stamp_does_not_cover_anything_else() {
    let mut gw = gateway(|_| {}).await;
    let first = gw
        .deliver(&["sam@agency.test", "kim@agency.test"], RAW)
        .await;
    let stamp = first.stamps()[0].to_string();
    let before = skipped();
    gw.hold_everything();
    let relayed = through_exchange(&first.wire);
    let moved = format!(
        "{stamp}\r\n{}",
        RAW.replace("order.", "order, see attached.")
    );
    let sam = ["sam@agency.test"];
    for (why, ip, from, to, raw) in [
        (
            "another message",
            EXCHANGE,
            "a@outside.test",
            &sam[..],
            &moved,
        ),
        (
            "not a trusted relay",
            INTERNET,
            "a@outside.test",
            &sam,
            &relayed,
        ),
        (
            "another tenant's relay",
            GLOBEX,
            "a@outside.test",
            &sam,
            &relayed,
        ),
        (
            "a recipient the first scan did not have",
            EXCHANGE,
            "a@outside.test",
            &["lee@agency.test"],
            &relayed,
        ),
        (
            "one such recipient among others",
            EXCHANGE,
            "a@outside.test",
            &["sam@agency.test", "lee@agency.test"],
            &relayed,
        ),
        (
            "another tenant's mailbox",
            EXCHANGE,
            "sam@agency.test",
            &["x@globex.test"],
            &relayed,
        ),
        (
            "mail leaving the organisation",
            EXCHANGE,
            "sam@agency.test",
            &["x@partner.test"],
            &relayed,
        ),
    ] {
        let next = gw.send(ip, from, to, raw).await;
        assert_eq!(next.env.pipeline, "quarantine", "{why}");
        assert!(next.stamps().is_empty(), "{why}");
    }
    assert_eq!(skipped(), before);

    // Something found out since: the sandbox, or an administrator.
    gw.state
        .messages
        .set_verdict(first.env.id.as_str(), "quarantine", "sandbox: malicious")
        .unwrap();
    let next = gw.send(EXCHANGE, "a@outside.test", &sam, &relayed).await;
    assert_eq!(next.env.pipeline, "quarantine");
    assert_eq!(skipped(), before);
}

/// Scanned on the way in with DLP off for inbound mail, then sent out again.
/// Outbound DLP and signing have never run on it, so they run now.
#[tokio::test]
async fn stamp_never_skips_outbound_dlp_or_signing() {
    let mut gw = gateway(|_| {}).await;
    gw.pipeline.set_policies(hold(
        "dlp-out",
        vec![
            Condition::Direction(currawong_policy::Flow::Outbound),
            Condition::Count {
                name: "dlp.tfn".into(),
                at_least: 1,
            },
        ],
    ));
    let keys = KeyStore::open(&gw.cfg.dkim.database, &gw.cfg.dkim.kek_path).unwrap();
    let mut key = generate("agency", "agency.test", "s1", "ed25519").unwrap();
    key.active = true;
    keys.insert(&key).unwrap();
    let Gateway { pipeline, .. } = &mut gw;
    pipeline.keys = Some(Arc::new(keys));

    // The ATO's published sample TFN.
    let secret = RAW
        .replace("From: a@outside.test", "From: sam@agency.test")
        .replace("Please see", "TFN: 123 456 782. Please see");
    let first = gw.deliver(&["sam@agency.test"], &secret).await;
    let raw = through_exchange(&first.wire);
    let out = gw
        .send(EXCHANGE, "sam@agency.test", &["x@partner.test"], &raw)
        .await;
    assert_eq!(out.env.pipeline, "quarantine");
    let reason = gw.held.reason(out.env.id.as_str()).unwrap();
    assert!(reason.contains("dlp-out"), "{reason}");

    let plain = RAW.replace("From: a@outside.test", "From: sam@agency.test");
    let first = gw.deliver(&["sam@agency.test"], &plain).await;
    let raw = through_exchange(&first.wire);
    let out = gw
        .send(EXCHANGE, "sam@agency.test", &["x@partner.test"], &raw)
        .await;
    assert_eq!(out.env.pipeline, "deliver");
    assert!(out.wire.contains("DKIM-Signature:"), "{}", out.wire);
    // Nobody outside gets a stamp.
    assert!(out.stamps().is_empty());
}

/// The stamp covers the bytes that leave, and links are rewritten once.
#[tokio::test]
async fn stamp_covers_rewritten_links() {
    let mut gw = gateway(|cfg| cfg.url_rewrite.enabled = true).await;
    let first = gw.deliver(&["sam@agency.test"], RAW).await;
    assert!(!first.wire.contains("shop.outside.test"), "{}", first.wire);
    gw.hold_everything();
    let raw = through_exchange(&first.wire);
    let next = gw
        .send(EXCHANGE, "a@outside.test", &["sam@agency.test"], &raw)
        .await;
    assert_eq!(next.env.pipeline, "deliver");
    let links = |wire: &str| wire.matches("https://links.currawong.test/u/").count();
    assert_eq!((links(&first.wire), links(&next.wire)), (1, 1));
}

/// Recipients with different policies get copies, each with its own stamp.
#[tokio::test]
async fn split_copies_are_stamped_for_their_own_recipients() {
    let mut gw = gateway(|_| {}).await;
    let mut tag = hold(
        "tag-kim",
        vec![Condition::Recipient("kim@agency.test".into())],
    );
    tag.policies.last_mut().unwrap().actions = vec![Action::AddHeader {
        name: "X-Team".into(),
        value: "projects".into(),
    }];
    gw.pipeline.set_policies(tag);
    let first = gw
        .deliver(&["sam@agency.test", "kim@agency.test"], RAW)
        .await;
    let copy = gw
        .spool
        .list(SpoolState::Incoming)
        .await
        .unwrap()
        .into_iter()
        .find(|env| env.id != first.env.id)
        .expect("a copy for the other recipient");
    let copy = gw.pass(&copy.id).await;
    gw.hold_everything();
    let before = skipped();
    for pass in [&first, &copy] {
        let to = pass.env.rcpt_to[0].clone();
        let raw = through_exchange(&pass.wire);
        let next = gw.send(EXCHANGE, "a@outside.test", &[&to], &raw).await;
        assert_eq!(next.env.pipeline, "deliver", "{to}");
    }
    assert_eq!(skipped(), before + 2);
    // Sam's copy does not vouch for Kim, whose policy is another one.
    let (sam, kim) = match first.env.rcpt_to[0].as_str() {
        "sam@agency.test" => (&first, "kim@agency.test"),
        _ => (&copy, "kim@agency.test"),
    };
    let raw = through_exchange(&sam.wire);
    let next = gw.send(EXCHANGE, "a@outside.test", &[kim], &raw).await;
    assert_eq!(next.env.pipeline, "quarantine");
}

/// Mail a second pass has to look at does not get a stamp in the first place.
#[tokio::test]
async fn only_mail_delivered_to_the_tenant_on_its_merits_is_stamped() {
    type Edit = fn(&mut Config);
    let cases: [(&str, Edit); 2] = [
        ("monitor mode", |cfg| {
            cfg.relay.tenants[0].mode = TenantMode::Monitor
        }),
        ("no server to send it back", |cfg| {
            cfg.relay.tenants[0].trusted_cidrs.clear()
        }),
    ];
    for (why, edit) in cases {
        let mut gw = gateway(edit).await;
        let first = gw.deliver(&["sam@agency.test"], RAW).await;
        assert!(first.stamps().is_empty(), "{why}");
    }
    // Policy asked for verified TLS, which the next pass would not know.
    let mut gw = gateway(|_| {}).await;
    let mut tls = hold("tls", Vec::new());
    tls.policies.last_mut().unwrap().actions = vec![Action::RequireTls];
    gw.pipeline.set_policies(tls);
    let first = gw.deliver(&["sam@agency.test"], RAW).await;
    assert!(first.stamps().is_empty());
    assert!(gw.dir.path().exists());
}
