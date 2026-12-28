//! #50: monitor mode. Journal reports are scanned and recorded and go no
//! further; mail that comes through the gateway for a monitored tenant is
//! delivered as it came, whatever the verdict.
use currawong_auth::{seed_txt, AuthChecker, DmarcEventStore};
use currawong_core::{
    config::{Config, TenantConfig, TenantMode},
    telemetry, Direction,
};
use currawong_integrations::export::{self, BusOptions, Event, EventBus, EventKind, ExportError};
use currawong_policy::{default_pack, Action, Condition, Policy, PolicySet, Scope};
use currawong_quarantine::{ListQuery, Principal, QuarantineStore};
use currawong_spool::{Envelope, Spool, SpoolState};
use currawong_store::{trial_report, MessageQuery, MessageRow, State};
use currawongd::{classify_pending, purge_journal_copies, url_protection, Pipeline};
use std::{
    io::Cursor,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const GATEWAY: &str = "gw.currawong.test";
const EXCHANGE: &str = "192.0.2.25";
const JOURNAL: &str = "journal-agency@ingest.currawong.example";

/// Every event this process emits. The bus is process-wide and its worker
/// needs a runtime that outlives each test's.
fn events() -> &'static Mutex<Vec<Event>> {
    static SEEN: Mutex<Vec<Event>> = Mutex::new(Vec::new());
    static STARTED: OnceLock<()> = OnceLock::new();
    struct Capture;
    #[async_trait::async_trait]
    impl export::Exporter for Capture {
        fn name(&self) -> &'static str {
            "capture"
        }
        async fn send(&self, batch: &[Event]) -> Result<(), ExportError> {
            SEEN.lock().unwrap().extend_from_slice(batch);
            Ok(())
        }
    }
    STARTED.get_or_init(|| {
        let (ready, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let overflow = tempfile::tempdir().unwrap();
                let options = BusOptions {
                    queue_capacity: 1024,
                    batch_size: 1,
                    overflow_dir: overflow.path().into(),
                    overflow_max_files: 1024,
                    retry_initial: Duration::from_millis(10),
                    retry_max: Duration::from_millis(10),
                };
                let bus = EventBus::start(vec![Arc::new(Capture)], &options).unwrap();
                export::install(bus).ok().unwrap();
                ready.send(()).unwrap();
                std::future::pending::<()>().await;
            });
        });
        wait.recv().unwrap();
    });
    &SEEN
}

/// The verdict events for one message, once there are `count` of them.
async fn verdicts(id: &str, count: usize) -> Vec<Event> {
    for _ in 0..500 {
        let found: Vec<Event> = events()
            .lock()
            .unwrap()
            .iter()
            .filter(|e| matches!(&e.kind, EventKind::MessageVerdict { message_id, .. } if message_id == id))
            .cloned()
            .collect();
        if found.len() >= count {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no {count} events for {id}");
}

/// Minimal clamd that finds the EICAR test file.
async fn fake_clamd() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
                loop {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.starts_with(b"zINSTREAM\0") && buf.ends_with(&[0, 0, 0, 0]) {
                        let sample = currawong_scan::eicar();
                        let reply: &[u8] = if buf.windows(sample.len()).any(|w| w == sample) {
                            b"stream: Eicar-Test-Signature FOUND\0"
                        } else {
                            b"stream: OK\0"
                        };
                        let _ = sock.write_all(reply).await;
                        break;
                    }
                }
            });
        }
    });
    format!("tcp:{addr}")
}

struct Gateway {
    pipeline: Pipeline,
    spool: Spool,
    held: QuarantineStore,
    state: State,
    _dir: tempfile::TempDir,
}

/// `agency` is monitored; `globex` is not. No scanner unless a test asks.
async fn gateway(edit: impl FnOnce(&mut Config, &std::path::Path)) -> Gateway {
    events();
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.spool.dir = dir.path().join("spool");
    cfg.gateway.hostname = GATEWAY.into();
    cfg.auth.authserv_id = GATEWAY.into();
    cfg.scanner.enabled = false;
    cfg.scanner.clamd.address.clear();
    cfg.scanner.clamd.required = false;
    cfg.scanner.worker_binary = currawong_scan::pool::worker_binary_from_exe();
    cfg.classify.enabled = false;
    cfg.domains.accept = vec!["agency.example".into(), "globex.example".into()];
    cfg.relay.tenants = vec![
        TenantConfig {
            id: "agency".into(),
            domains: vec!["agency.example".into()],
            trusted_cidrs: vec![format!("{EXCHANGE}/32")],
            mode: TenantMode::Monitor,
            journal_address: Some(JOURNAL.into()),
        },
        TenantConfig {
            id: "globex".into(),
            domains: vec!["globex.example".into()],
            ..TenantConfig::default()
        },
    ];
    edit(&mut cfg, dir.path());
    let state = State::in_memory().unwrap();
    let auth = AuthChecker::offline(GATEWAY).unwrap();
    let mut pipeline = Pipeline::new(Arc::new(cfg.clone()), auth).with_state(state.clone());
    if cfg.url_rewrite.enabled {
        pipeline = pipeline.with_url_rewriter(url_protection(&cfg).unwrap().0);
    }
    Gateway {
        spool: Spool::open(&cfg.spool.dir).await.unwrap(),
        held: QuarantineStore::open(dir.path().join("held")).unwrap(),
        pipeline,
        state,
        _dir: dir,
    }
}

fn policy(id: &str, conditions: Vec<Condition>, actions: Vec<Action>) -> PolicySet {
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
        actions,
    });
    set
}

fn envelope(to: &[&str]) -> Envelope {
    Envelope {
        id: Envelope::new_id(),
        tenant_id: None,
        authenticated_as: None,
        mail_from: "a@outside.example".into(),
        rcpt_to: to.iter().map(|r| r.to_string()).collect(),
        received_at: OffsetDateTime::now_utc(),
        remote_ip: "203.0.113.8".parse().unwrap(),
        helo: "client.example".into(),
        attempts: 0,
        next_attempt_at: None,
        state: SpoolState::Incoming,
        direction: Direction::Inbound,
        tls_version: Some("TLSv1_3".into()),
        tls_cipher: None,
        rcpt_status: Vec::new(),
        prepend_headers: Vec::new(),
        dsn_sent: false,
        tls: Default::default(),
        pipeline: "pending".into(),
    }
}

/// The envelope the session makes for a journal report.
fn journal() -> Envelope {
    Envelope {
        tenant_id: Some("agency".into()),
        mail_from: "admin@agency.example".into(),
        remote_ip: EXCHANGE.parse().unwrap(),
        pipeline: "journal".into(),
        ..envelope(&[JOURNAL])
    }
}

fn report(people: &str, original: &[u8]) -> Vec<u8> {
    let mut raw = format!(
        "From: Microsoft Exchange <x@agency.example>\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"j\"\r\n\r\n--j\r\n\
         Content-Type: text/plain\r\n\r\n{people}\r\n--j\r\nContent-Type: message/rfc822\r\n\r\n"
    )
    .into_bytes();
    raw.extend_from_slice(original);
    raw.extend_from_slice(b"\r\n--j--\r\n");
    raw
}

const PLAIN: &[u8] = b"From: a@outside.example\r\nTo: sam@agency.example\r\nSubject: hello\r\n\
    Message-ID: <50@outside.example>\r\n\r\nSee https://shop.outside.example/50 today.\r\n";

fn infected() -> Vec<u8> {
    let mut raw = PLAIN.to_vec();
    raw.extend_from_slice(currawong_scan::eicar());
    raw.extend_from_slice(b"\r\n");
    raw
}

impl Gateway {
    async fn send(&mut self, env: Envelope, raw: &[u8]) -> Envelope {
        let id = env.id.clone();
        self.spool
            .accept(env, Cursor::new(raw.to_vec()))
            .await
            .unwrap();
        self.run().await;
        self.spool.load(&id).await.unwrap()
    }

    async fn run(&mut self) {
        classify_pending(&self.spool, &self.pipeline, &self.held)
            .await
            .unwrap();
    }

    /// Everything in the spool, by state.
    async fn all(&self) -> Vec<Envelope> {
        let mut out = Vec::new();
        for state in [
            SpoolState::Incoming,
            SpoolState::Active,
            SpoolState::Deferred,
            SpoolState::Done,
        ] {
            out.extend(self.spool.list(state).await.unwrap());
        }
        out
    }

    fn held(&self) -> usize {
        let admin = Principal::platform("root");
        let page = self.held.list(&admin, &ListQuery::default()).unwrap();
        page.items.len()
    }

    fn rows(&self) -> Vec<MessageRow> {
        let mut rows = self
            .state
            .messages
            .list(&currawong_store::Scope::All, &MessageQuery::default())
            .unwrap();
        rows.sort_by(|a, b| a.recipient.cmp(&b.recipient));
        rows
    }
}

fn scanning(clamd: String) -> impl FnOnce(&mut Config, &std::path::Path) {
    move |cfg, _| {
        cfg.scanner.enabled = true;
        cfg.scanner.clamd.address = clamd;
    }
}

/// The issue's second criterion, with real malware detection.
#[tokio::test]
async fn journal_mail_is_recorded_and_exported_and_goes_nowhere() {
    let clamd = fake_clamd().await;
    let mut gw = gateway(scanning(clamd)).await;
    let people =
        "Sender: a@outside.example\r\nSubject: hello\r\nMessage-Id: <50@outside.example>\r\n\
         To: sam@agency.example\r\nBcc: audit@agency.example\r\n";
    let env = gw.send(journal(), &report(people, &infected())).await;
    assert_eq!(env.state, SpoolState::Done);
    assert_eq!(env.pipeline, "journal_recorded");
    // Nothing else was spooled: no copy, no bounce, nothing held or deliverable.
    let all = gw.all().await;
    assert_eq!(all.len(), 1, "{all:?}");
    assert!(!all.iter().any(currawongd::ready_to_deliver));
    assert_eq!(gw.held(), 0);

    let rows = gw.rows();
    let seen: Vec<_> = rows
        .iter()
        .map(|r| (r.recipient.as_str(), r.verdict.as_str(), r.monitor))
        .collect();
    assert_eq!(
        seen,
        [
            ("audit@agency.example", "quarantine", true),
            ("sam@agency.example", "quarantine", true)
        ]
    );
    assert_eq!(rows[0].mail_from, "a@outside.example");
    assert_eq!(rows[0].subject, "hello");
    assert_eq!(rows[0].internet_message_id, "<50@outside.example>");
    assert_eq!(rows[0].tenant_id.as_deref(), Some("agency"));

    let sent = verdicts(env.id.as_str(), 1).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].tenant_id.as_deref(), Some("agency"));
    let EventKind::MessageVerdict {
        mail_from,
        rcpt_to,
        verdict,
        reason,
        monitor,
        direction,
        ..
    } = &sent[0].kind
    else {
        panic!("{sent:?}");
    };
    assert!(monitor);
    assert_eq!(
        (verdict.as_str(), direction.as_str()),
        ("quarantine", "inbound")
    );
    assert_eq!(reason.as_deref(), Some("malware"));
    assert_eq!(mail_from, "a@outside.example");
    assert_eq!(rcpt_to, &["sam@agency.example", "audit@agency.example"]);
}

/// Ordinary mail for a monitored tenant must not vanish, change or bounce.
#[tokio::test]
async fn monitored_tenant_gets_its_mail_unchanged_whatever_the_verdict() {
    let clamd = fake_clamd().await;
    let mut gw = gateway(|cfg, dir| {
        scanning(clamd)(cfg, dir);
        cfg.url_rewrite.enabled = true;
        cfg.url_rewrite.base_url = "https://links.currawong.test".into();
        cfg.url_rewrite.key_file = dir.join("url.key");
        cfg.url_rewrite.click_log = dir.join("clicks.jsonl");
        std::fs::write(&cfg.url_rewrite.key_file, [0x50u8; 32]).unwrap();
    })
    .await;
    let add = Action::AddHeader {
        name: "X-Policy".into(),
        value: "seen".into(),
    };
    let malware = infected();
    for (raw, actions, would_be) in [
        (malware.as_slice(), vec![], "quarantine"),
        (PLAIN, vec![Action::Reject { code: 550 }], "reject"),
        (PLAIN, vec![Action::Discard], "discard"),
        (PLAIN, vec![Action::Defer], "defer"),
        (PLAIN, vec![Action::EncryptPortal, add.clone()], "deliver"),
        (
            PLAIN,
            vec![Action::Redirect("x@agency.example".into())],
            "deliver",
        ),
        (PLAIN, vec![Action::RequireTls], "deliver"),
    ] {
        gw.pipeline.set_policies(policy("p", Vec::new(), actions));
        let env = gw.send(envelope(&["sam@agency.example"]), raw).await;
        assert!(currawongd::ready_to_deliver(&env), "{would_be}: {env:?}");
        assert_eq!(env.rcpt_to, ["sam@agency.example"], "{would_be}");
        assert_eq!(env.tls, Default::default(), "{would_be}");
        let body = gw.spool.read_body(&env.id).await.unwrap();
        assert_eq!(body, raw, "{would_be}: the body was changed");
        // Our trace header is all that is added.
        assert_eq!(env.prepend_headers.len(), 1, "{:?}", env.prepend_headers);
        assert!(env.prepend_headers[0].starts_with("Authentication-Results:"));
        let row = gw.rows().into_iter().find(|r| r.id == env.id.as_str());
        let row = row.expect("a log row");
        assert_eq!((row.verdict.as_str(), row.monitor), (would_be, true));
        let sent = verdicts(env.id.as_str(), 1).await;
        assert!(
            matches!(&sent[0].kind, EventKind::MessageVerdict { verdict, monitor: true, .. } if verdict == would_be)
        );
    }
    assert_eq!(gw.held(), 0);
    assert!(gw.all().await.iter().all(|env| !env.mail_from.is_empty()));
}

/// A SIEM can find marked mail, watched or not, without reading it.
#[tokio::test]
async fn verdict_events_carry_the_protective_marking() {
    let mut gw = gateway(|_, _| {}).await;
    let plain = String::from_utf8(PLAIN.to_vec()).unwrap();
    let header = format!("X-Protective-Marking: VER=2018.6, NS=gov.au, SEC=PROTECTED\r\n{plain}");
    for (raw, want) in [(header, Some("PROTECTED")), (plain, None)] {
        for to in ["sam@agency.example", "pat@globex.example"] {
            let env = gw.send(envelope(&[to]), raw.as_bytes()).await;
            let sent = verdicts(env.id.as_str(), 1).await;
            assert!(
                matches!(&sent[0].kind, EventKind::MessageVerdict { classification, .. } if classification.as_deref() == want),
                "{to}: {sent:?}"
            );
        }
    }
}

/// Tried policies change nothing, and what they would have done is written down
/// for each recipient, once, also when recipients go separate ways.
#[tokio::test]
async fn a_policy_in_a_dry_run_leaves_a_record_of_its_matches() {
    let mut gw = gateway(|_, _| {}).await;
    let mut set = policy(
        "tried",
        Vec::new(),
        vec![Action::Quarantine("review".into())],
    );
    for policy in set.policies.iter_mut().filter(|p| p.id == "tried") {
        policy.dry_run = true;
    }
    // Runs only after another has decided, and so would change nothing.
    let late = Policy {
        id: "late".into(),
        priority: 90,
        ..set
            .policies
            .iter()
            .find(|p| p.id == "tried")
            .unwrap()
            .clone()
    };
    let decides = Policy {
        id: "decides".into(),
        priority: 80,
        dry_run: false,
        actions: vec![Action::Deliver],
        ..late.clone()
    };
    let trial = |policy: &Policy| currawong_store::Trial {
        owner: None,
        policy: policy.id.clone(),
        version: policy.version(),
    };
    let tried = trial(set.policies.iter().find(|p| p.id == "tried").unwrap());
    let too_late = trial(&late);
    set.policies.extend([late, decides]);
    gw.pipeline.set_policies(set);
    // One of the two is only watched, so the message is split.
    let to = ["sam@agency.example", "pat@globex.example"];
    let env = gw.send(envelope(&to), PLAIN).await;
    assert!(currawongd::ready_to_deliver(&env), "{env:?}");
    assert_eq!(gw.held(), 0);
    let trials = &gw.state.trials;
    let count = trials.count(&tried).unwrap().unwrap();
    assert_eq!(count.matches, 2);
    assert_eq!(trials.count(&too_late).unwrap(), None);
    let rows = trials
        .examples(&currawong_store::Scope::All, &tried, 10)
        .unwrap();
    let mut seen: Vec<&str> = rows.iter().map(|row| row.recipient.as_str()).collect();
    seen.sort_unstable();
    assert_eq!(seen, ["pat@globex.example", "sam@agency.example"]);
    assert!(rows.iter().all(|row| row.verdict == "deliver"), "{rows:?}");
}

/// One message, one tenant watching and one enforcing.
#[tokio::test]
async fn enforced_recipients_of_the_same_message_are_still_protected() {
    let mut gw = gateway(|cfg, dir| {
        cfg.url_rewrite.enabled = true;
        cfg.url_rewrite.base_url = "https://links.currawong.test".into();
        cfg.url_rewrite.key_file = dir.join("url.key");
        cfg.url_rewrite.click_log = dir.join("clicks.jsonl");
        std::fs::write(&cfg.url_rewrite.key_file, [0x50u8; 32]).unwrap();
    })
    .await;
    let to = ["sam@agency.example", "pat@globex.example"];
    gw.send(envelope(&to), PLAIN).await;
    for env in gw.all().await {
        let body = String::from_utf8(gw.spool.read_body(&env.id).await.unwrap()).unwrap();
        let rewritten = body.contains("https://links.currawong.test/u/");
        assert_eq!(env.pipeline, "deliver");
        assert_eq!(rewritten, env.rcpt_to == ["pat@globex.example"], "{env:?}");
    }
    gw.pipeline.set_policies(policy(
        "p",
        Vec::new(),
        vec![Action::Quarantine("review".into())],
    ));
    let id = gw.send(envelope(&to), PLAIN).await.id;
    let mut outcomes: Vec<_> = gw
        .rows()
        .into_iter()
        .filter(|row| row.verdict == "quarantine")
        .map(|row| (row.recipient, row.monitor))
        .collect();
    outcomes.sort();
    assert_eq!(
        outcomes,
        [
            ("pat@globex.example".to_string(), false),
            ("sam@agency.example".to_string(), true)
        ]
    );
    assert_eq!(gw.held(), 1);
    assert_eq!(gw.spool.load(&id).await.unwrap().pipeline, "deliver");
}

/// A scanner outage must not hold up monitored mail. A journal copy can
/// wait for a real verdict, but not for ever.
#[tokio::test]
async fn scanner_outage_delays_journal_copies_and_not_mail() {
    let mut gw = gateway(|cfg, dir| {
        cfg.scanner.enabled = true;
        cfg.scanner.worker_binary = Some(dir.join("no-such-worker"));
        cfg.scanner.max_scan_deferrals = 1;
    })
    .await;
    let env = gw.send(envelope(&["sam@agency.example"]), PLAIN).await;
    assert!(currawongd::ready_to_deliver(&env));

    let people = "Sender: a@outside.example\r\nTo: sam@agency.example\r\n";
    let env = gw.send(journal(), &report(people, PLAIN)).await;
    assert_eq!((env.state, env.attempts), (SpoolState::Deferred, 1));
    assert!(env.next_attempt_at.unwrap() > OffsetDateTime::now_utc());
    let journalled = |gw: &Gateway| {
        gw.rows()
            .into_iter()
            .find(|row| row.id == env.id.as_str())
            .map(|row| row.verdict)
    };
    assert_eq!(journalled(&gw), None);
    let mut due = env.clone();
    due.next_attempt_at = Some(OffsetDateTime::now_utc() - time::Duration::seconds(1));
    gw.spool.update(&due).await.unwrap();
    gw.run().await;
    let done = gw.spool.load(&env.id).await.unwrap();
    assert_eq!(
        (done.state, done.pipeline.as_str()),
        (SpoolState::Done, "journal_recorded")
    );
    assert_eq!(journalled(&gw).as_deref(), Some("defer"));
    assert_eq!(gw.held(), 0);
}

#[tokio::test]
async fn unreadable_journal_report_is_kept_and_shown_and_never_bounced() {
    let counted = || {
        let body = telemetry::metrics_body();
        let line = body
            .lines()
            .find(|line| line.starts_with("currawong_journal_unreadable_total"))
            .unwrap();
        line.rsplit(' ').next().unwrap().parse::<u64>().unwrap()
    };
    let mut gw = gateway(|_, _| {}).await;
    let before = counted();
    let env = gw.send(journal(), PLAIN).await;
    assert_eq!(
        (env.state, env.pipeline.as_str()),
        (SpoolState::Done, "journal_unreadable")
    );
    assert_eq!(gw.spool.read_body(&env.id).await.unwrap(), PLAIN);
    assert_eq!(gw.all().await.len(), 1);
    // Process-wide, and another test sends an unreadable report too.
    assert!(counted() > before);
    let rows = gw.rows();
    assert_eq!(rows[0].verdict, "unreadable");
    assert!(
        rows[0].reason.contains("no attached message"),
        "{}",
        rows[0].reason
    );
    let sent = verdicts(env.id.as_str(), 1).await;
    assert!(
        matches!(&sent[0].kind, EventKind::MessageVerdict { verdict, monitor: true, .. } if verdict == "unreadable")
    );
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let scope = currawong_store::Scope::tenant("agency");
    let trial = trial_report(&gw.state, &scope, now - 60, now + 60).unwrap();
    assert_eq!((trial.messages, trial.unreadable), (0, 1));
}

/// The committed fixture: the sending host is read from Exchange's own trace
/// field, so SPF is checked as it would be in front of Exchange.
#[tokio::test]
async fn journal_sender_checks_use_the_host_exchange_took_the_mail_from() {
    let raw = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/journal/report.eml"),
    )
    .unwrap()
    .replace("\r\n", "\n")
    .replace('\n', "\r\n");
    for (spf, would_be) in [
        ("v=spf1 ip4:93.184.216.34 -all", "deliver"),
        ("v=spf1 ip4:192.0.2.25 -all", "quarantine"),
    ] {
        let mut gw = gateway(|_, _| {}).await;
        let cache = gw.pipeline.auth.cache();
        seed_txt(cache, "supplier.example", spf).unwrap();
        seed_txt(
            cache,
            "_dmarc.supplier.example",
            "v=DMARC1; p=reject; rua=mailto:agg@supplier.example",
        )
        .unwrap();
        let mut reports = Config::default().auth.dmarc_reports;
        reports.database = gw._dir.path().join("dmarc.sqlite");
        let store = DmarcEventStore::open(&reports).unwrap();
        gw.pipeline.dmarc_events = Some(store.clone());
        let env = gw.send(journal(), raw.as_bytes()).await;
        assert_eq!(env.pipeline, "journal_recorded");
        let rows = gw.rows();
        assert_eq!(rows.len(), 5);
        assert!(
            rows.iter().all(|r| r.verdict == would_be),
            "{spf}: {rows:?}"
        );
        assert!(rows.iter().all(|r| r.direction == "inbound"));
        // The MX in front of Exchange reports to the domain owner, not us.
        let tomorrow = OffsetDateTime::now_utc().unix_timestamp() as u64 + 2 * 86_400;
        assert!(store.pending_days(tomorrow).unwrap().is_empty());
        // Mail that did come here is ours to report.
        let direct = Envelope {
            mail_from: "accounts@supplier.example".into(),
            ..envelope(&["pat@globex.example"])
        };
        let raw = b"From: accounts@supplier.example\r\nSubject: hi\r\n\r\nhello\r\n";
        gw.send(direct, raw).await;
        assert_eq!(store.pending_days(tomorrow).unwrap().len(), 1);
    }
}

/// Direction decides which policies would have run.
#[tokio::test]
async fn journal_direction_follows_the_sender_and_exchanges_own_word() {
    let mut gw = gateway(|_, _| {}).await;
    gw.pipeline.set_policies(policy(
        "dlp-out",
        vec![
            Condition::Direction(currawong_policy::Flow::Outbound),
            Condition::Count {
                name: "dlp.tfn".into(),
                at_least: 1,
            },
        ],
        vec![Action::Quarantine("dlp".into())],
    ));
    // The ATO's published sample TFN.
    let original = |extra: &str| {
        format!(
            "{extra}From: sam@agency.example\r\nSubject: staff\r\nMessage-ID: <x@agency.example>\r\n\r\n\
             TFN: 123 456 782\r\n"
        )
        .into_bytes()
    };
    let people =
        "Sender: sam@agency.example\r\nTo: x@partner.example\r\nCc: kim@agency.example\r\n";
    gw.send(journal(), &report(people, &original(""))).await;
    let rows = gw.rows();
    let seen: Vec<_> = rows
        .iter()
        .map(|r| {
            (
                r.recipient.as_str(),
                r.direction.as_str(),
                r.verdict.as_str(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            ("kim@agency.example", "outbound", "deliver"),
            ("x@partner.example", "outbound", "quarantine")
        ]
    );
    // A copy of outbound mail does not show that the outbound connector works.
    let flow = gw.state.messages.last_flow("agency", Direction::Outbound);
    assert_eq!(flow.unwrap(), None);
    // A stranger using the agency's name is inbound mail.
    let mut gw = gateway(|_, _| {}).await;
    let forged = original("X-MS-Exchange-Organization-AuthAs: Anonymous\r\n");
    let people = "Sender: sam@agency.example\r\nTo: kim@agency.example\r\n";
    gw.send(journal(), &report(people, &forged)).await;
    assert_eq!(gw.rows()[0].direction, "inbound");
}

/// Bcc and all, a journal is its own tenant's data.
#[tokio::test]
async fn journal_is_recorded_for_its_own_tenant_only() {
    let mut gw = gateway(|_, _| {}).await;
    let people =
        "Sender: sam@agency.example\r\nTo: pat@globex.example\r\nBcc: kim@agency.example\r\n";
    let env = gw.send(journal(), &report(people, PLAIN)).await;
    let rows = gw.rows();
    assert_eq!(rows.len(), 2);
    assert!(rows
        .iter()
        .all(|r| r.tenant_id.as_deref() == Some("agency")));
    let count = verdicts(env.id.as_str(), 1).await;
    assert!(count
        .iter()
        .all(|e| e.tenant_id.as_deref() == Some("agency")));
}

#[tokio::test]
async fn journal_copies_are_purged_when_old_and_other_mail_is_not() {
    let mut gw = gateway(|_, _| {}).await;
    let people = "Sender: a@outside.example\r\nTo: sam@agency.example\r\n";
    let old = OffsetDateTime::now_utc() - time::Duration::days(31);
    let mut stale = journal();
    stale.received_at = old;
    let stale = gw.send(stale, &report(people, PLAIN)).await;
    let mut broken = journal();
    broken.received_at = old;
    let broken = gw.send(broken, PLAIN).await;
    let fresh = gw.send(journal(), &report(people, PLAIN)).await;
    let mut other = envelope(&["pat@globex.example"]);
    other.received_at = old;
    let other = gw.send(other, PLAIN).await;
    gw.spool
        .transition(&other.id, SpoolState::Done)
        .await
        .unwrap();
    let cutoff = OffsetDateTime::now_utc() - time::Duration::days(30);
    assert_eq!(purge_journal_copies(&gw.spool, cutoff).await.unwrap(), 2);
    for (env, kept) in [
        (&stale, false),
        (&broken, false),
        (&fresh, true),
        (&other, true),
    ] {
        assert_eq!(gw.spool.load(&env.id).await.is_ok(), kept, "{env:?}");
    }
    let left: Vec<_> = std::fs::read_dir(gw.spool.root().join("done"))
        .unwrap()
        .collect();
    assert_eq!(left.len(), 4);
}
