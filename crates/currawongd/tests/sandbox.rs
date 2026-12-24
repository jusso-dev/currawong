//! Attachments through the pipeline to a sandbox and back (#28). The sandbox
//! is a script; its HTTP client is tested in `currawong-scan`.
use currawong_auth::AuthChecker;
use currawong_core::{
    config::{Config, EventPayload, SandboxMode, SandboxNoResult, SyslogSinkConfig},
    residency::ResidencyGuard,
    Direction, MessageId,
};
use currawong_integrations::{
    mailbox::Router,
    remediation::{Options, Remediator},
};
use currawong_policy::{default_pack, Action, Condition, Policy, PolicySet, Scope};
use currawong_quarantine::{Item, LinkAction, ListQuery, Principal, QuarantineStore, Role};
use currawong_scan::sandbox::{Detonator, Sample, Sandbox, SandboxError, SandboxVerdict, TaskId};
use currawong_spool::{Envelope, Spool, SpoolState};
use currawong_store::{MessageQuery, MessageRow, State};
use currawongd::{classify_pending, detonator, start_events, Pipeline};
use std::{
    collections::VecDeque,
    io::Cursor,
    sync::{Arc, Mutex},
    time::Duration,
};
use time::OffsetDateTime;
use tokio::{io::AsyncReadExt, net::TcpListener};

const ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

/// Still running unless the script says otherwise.
#[derive(Default)]
struct Script {
    samples: Mutex<Vec<Sample>>,
    /// `Some(malicious)` for a finished analysis.
    answers: Mutex<VecDeque<Option<bool>>>,
}

#[async_trait::async_trait]
impl Sandbox for Script {
    async fn submit(&self, sample: Sample) -> Result<TaskId, SandboxError> {
        self.samples.lock().unwrap().push(sample);
        Ok(TaskId("1".into()))
    }

    async fn result(&self, _task: &TaskId) -> Result<Option<SandboxVerdict>, SandboxError> {
        let answer = self.answers.lock().unwrap().pop_front().flatten();
        Ok(answer.map(|malicious| SandboxVerdict {
            malicious,
            score: 9.0,
            detail: "Emotet".into(),
        }))
    }
}

struct Rig {
    dir: tempfile::TempDir,
    spool: Spool,
    pipeline: Pipeline,
    quarantine: QuarantineStore,
    state: State,
    script: Arc<Script>,
    sandbox: Arc<Detonator>,
}

/// The engine the daemon reports late verdicts to, with no mailbox platform.
fn remediator(state: &State) -> Arc<Remediator> {
    let options = Options::from_config(&Default::default(), 90);
    let router = Arc::new(Router::new(state.recipients.clone()));
    Remediator::new(state.clone(), router, options).unwrap()
}

async fn rig(edit: impl FnOnce(&mut Config), policies: PolicySet) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.spool.dir = dir.path().join("spool");
    cfg.scanner.clamd.address.clear();
    cfg.scanner.clamd.required = false;
    cfg.scanner.worker_binary = Some(
        currawong_scan::pool::worker_binary_from_exe()
            .expect("parser worker binary: run cargo build -p currawong-parser-worker"),
    );
    cfg.sandbox.enabled = true;
    // Due again on the next pass.
    cfg.sandbox.poll_secs = 0;
    edit(&mut cfg);
    let spool = Spool::open(&cfg.spool.dir).await.unwrap();
    let state = State::in_memory().unwrap();
    let script = Arc::new(Script::default());
    let sink = remediator(&state);
    let sandbox = detonator(&cfg, &state, script.clone(), sink).unwrap();
    let auth = AuthChecker::offline("currawong.example.test").unwrap();
    let pipeline = Pipeline::new(Arc::new(cfg), auth)
        .with_policies(policies)
        .with_state(state.clone())
        .with_sandbox(sandbox.clone());
    let quarantine = QuarantineStore::open(dir.path().join("held")).unwrap();
    Rig {
        dir,
        spool,
        pipeline,
        quarantine,
        state,
        script,
        sandbox,
    }
}

impl Rig {
    async fn accept(&self, rcpts: &[&str], attempts: u32) {
        let env = Envelope {
            id: MessageId(ID.into()),
            tenant_id: None,
            authenticated_as: None,
            mail_from: "a@outside.test".into(),
            rcpt_to: rcpts.iter().map(|r| r.to_string()).collect(),
            received_at: OffsetDateTime::now_utc(),
            remote_ip: "203.0.113.8".parse().unwrap(),
            helo: "client.outside.test".into(),
            attempts,
            next_attempt_at: None,
            state: SpoolState::Incoming,
            direction: Direction::Inbound,
            tls_version: None,
            tls_cipher: None,
            rcpt_status: Vec::new(),
            prepend_headers: Vec::new(),
            dsn_sent: false,
            tls: Default::default(),
            pipeline: "pending".into(),
        };
        self.spool
            .accept(env, Cursor::new(message()))
            .await
            .unwrap();
    }

    async fn classify(&mut self) -> Envelope {
        classify_pending(&self.spool, &mut self.pipeline, &self.quarantine)
            .await
            .unwrap();
        self.spool.load(&MessageId(ID.into())).await.unwrap()
    }

    async fn poll(&self, answers: &[Option<bool>]) {
        self.script.answers.lock().unwrap().extend(answers);
        self.sandbox.run_pass().await.unwrap();
    }

    fn rows(&self) -> Vec<MessageRow> {
        self.state
            .messages
            .list(&currawong_store::Scope::All, &MessageQuery::default())
            .unwrap()
    }

    fn held(&self) -> Vec<Item> {
        self.quarantine
            .list(&admin(), &ListQuery::default())
            .unwrap()
            .items
    }

    fn samples(&self) -> usize {
        self.script.samples.lock().unwrap().len()
    }
}

fn admin() -> Principal {
    Principal {
        actor: "root".into(),
        role: Role::PlatformAdmin,
        tenant_id: None,
    }
}

/// A plain PDF the default policies deliver.
const PDF: &[u8] = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n";

fn message() -> Vec<u8> {
    let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, PDF);
    format!(
        "From: a@outside.test\r\nTo: b@example.test\r\nSubject: statement\r\n\
         MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
         --b\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n\
         --b\r\nContent-Type: application/pdf; name=\"statement.pdf\"\r\n\
         Content-Disposition: attachment; filename=\"statement.pdf\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{encoded}\r\n--b--\r\n"
    )
    .into_bytes()
}

fn policy(id: &str, actions: Vec<Action>, conditions: Vec<Condition>) -> Policy {
    Policy {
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
    }
}

fn with(policy: Policy) -> PolicySet {
    let mut set = default_pack().clone();
    set.policies.push(policy);
    set
}

const TO: &[&str] = &["b@example.test"];

#[tokio::test]
async fn sandbox_malicious_after_two_polls_quarantines_held_mail() {
    let mut rig = rig(|_| {}, default_pack().clone()).await;
    // Already deferred as often as a failing scan may be: waiting for the
    // sandbox does not count.
    let deferrals = rig.pipeline.cfg.scanner.max_scan_deferrals;
    rig.accept(TO, deferrals).await;
    let first = rig.classify().await;
    assert_eq!(first.pipeline, "scan_defer");
    assert_eq!(first.attempts, deferrals);
    let row = &rig.rows()[0];
    assert_eq!(
        (row.verdict.as_str(), row.reason.as_str()),
        ("defer", "sandbox_pending")
    );

    rig.poll(&[None]).await;
    assert_eq!(rig.samples(), 1);
    // Not scanned again while nothing has changed.
    let second = rig.classify().await;
    assert_eq!(second.next_attempt_at, first.next_attempt_at);

    rig.poll(&[Some(true)]).await;
    assert_eq!(rig.classify().await.pipeline, "quarantine");
    let held = rig.held();
    assert_eq!((held.len(), held[0].queue.as_str()), (1, "malware"));
    assert_eq!(rig.samples(), 1);
}

#[tokio::test]
async fn sandbox_clean_result_releases_held_mail() {
    let mut rig = rig(|_| {}, default_pack().clone()).await;
    rig.accept(TO, 0).await;
    rig.classify().await;
    rig.poll(&[Some(false)]).await;
    assert_eq!(rig.classify().await.pipeline, "deliver");
}

#[tokio::test]
async fn sandbox_timeout_quarantines_unless_told_to_deliver() {
    for (action, pipeline) in [
        (SandboxNoResult::Quarantine, "quarantine"),
        (SandboxNoResult::Deliver, "deliver"),
    ] {
        let edit = |cfg: &mut Config| {
            cfg.sandbox.max_wait_secs = 0;
            cfg.sandbox.on_no_result = action;
        };
        let mut rig = rig(edit, default_pack().clone()).await;
        rig.accept(TO, 0).await;
        assert_eq!(rig.classify().await.pipeline, pipeline);
        if action == SandboxNoResult::Quarantine {
            assert_eq!(rig.held()[0].queue, "scan-failed");
        }
    }
}

/// Only the floor's own wait is exempt from the deferral cap.
#[tokio::test]
async fn sandbox_exemption_cannot_be_borrowed_by_a_policy_name() {
    let policies = with(policy("sandbox_pending", vec![Action::Defer], Vec::new()));
    let mut rig = rig(|cfg| cfg.sandbox.mode = SandboxMode::Async, policies).await;
    let deferrals = rig.pipeline.cfg.scanner.max_scan_deferrals;
    rig.accept(TO, deferrals).await;
    assert_eq!(rig.classify().await.pipeline, "quarantine");
}

#[tokio::test]
async fn sandbox_is_not_sent_known_malware() {
    let rules = tempfile::tempdir().unwrap();
    std::fs::write(
        rules.path().join("m.yar"),
        "rule Marker : malware { strings: $a = \"%PDF-1.4\" condition: $a }",
    )
    .unwrap();
    let dir = rules.path().to_path_buf();
    let mut rig = rig(
        |cfg| cfg.scanner.yara.rules_dir = dir,
        default_pack().clone(),
    )
    .await;
    rig.accept(TO, 0).await;
    assert_eq!(rig.classify().await.pipeline, "quarantine");
    rig.poll(&[]).await;
    assert_eq!(rig.samples(), 0);
}

/// Reads octet-counted syslog frames until `count` verdict changes arrive.
async fn verdict_changes(listener: TcpListener, count: usize) -> Vec<serde_json::Value> {
    let (mut tcp, _) = listener.accept().await.unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut found = Vec::new();
    while found.len() < count {
        let n = tcp.read(&mut chunk).await.unwrap();
        assert!(n > 0, "syslog connection closed early");
        buf.extend_from_slice(&chunk[..n]);
        while let Some(space) = buf.iter().position(|b| *b == b' ') {
            let len: usize = std::str::from_utf8(&buf[..space]).unwrap().parse().unwrap();
            if buf.len() < space + 1 + len {
                break;
            }
            let frame: Vec<u8> = buf.drain(..space + 1 + len).skip(space + 1).collect();
            let line = String::from_utf8(frame).unwrap();
            let event: serde_json::Value =
                serde_json::from_str(line.splitn(8, ' ').nth(7).unwrap()).unwrap();
            if event["type"] == "verdict_changed" {
                found.push(event);
            }
        }
    }
    found
}

/// `async`: delivered at once, and every copy is reported when the result is
/// malicious: both halves of a split message and a later release.
#[tokio::test]
async fn sandbox_async_result_changes_the_verdict_of_every_delivered_copy() {
    let split = policy(
        "tag-one",
        vec![Action::AddHeader {
            name: "X-Test".into(),
            value: "1".into(),
        }],
        vec![Condition::Recipient("one@example.test".into())],
    );
    let hold = policy(
        "hold-three",
        vec![Action::Quarantine("spam".into())],
        vec![Condition::Recipient("three@example.test".into())],
    );
    let mut policies = with(split);
    policies.policies.push(hold);
    let mut rig = rig(|cfg| cfg.sandbox.mode = SandboxMode::Async, policies).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut events = Config::default();
    events.spool.dir = rig.dir.path().join("events");
    events.events.syslog = Some(SyslogSinkConfig {
        address: listener.local_addr().unwrap().to_string(),
        tls: false,
        ca_file: None,
        payload: EventPayload::Json,
    });
    let guard = Arc::new(ResidencyGuard::from_config(&events.residency).unwrap());
    start_events(&events, guard).unwrap();
    let receiver = tokio::spawn(verdict_changes(listener, 3));

    rig.accept(
        &["one@example.test", "two@example.test", "three@example.test"],
        0,
    )
    .await;
    rig.classify().await;
    let verdicts = |rig: &Rig| {
        let mut out: Vec<(String, String)> = rig
            .rows()
            .into_iter()
            .map(|row| (row.recipient, row.verdict))
            .collect();
        out.sort();
        out
    };
    let pair = |r: &str, v: &str| (r.to_string(), v.to_string());
    assert_eq!(
        verdicts(&rig),
        [
            pair("one@example.test", "deliver"),
            pair("three@example.test", "quarantine"),
            pair("two@example.test", "deliver"),
        ]
    );

    rig.poll(&[Some(true)]).await;
    assert!(rig.rows().iter().all(|row| row.verdict == "quarantine"));
    let changed: Vec<_> = rig
        .rows()
        .into_iter()
        .filter(|row| row.reason.contains("sandbox"))
        .collect();
    assert_eq!(changed.len(), 2, "{changed:?}");

    // The held copy was never reported. Released, it is delivered mail with
    // a malicious attachment like the others.
    let item = rig.held()[0].id.clone();
    let release = rig
        .quarantine
        .act(
            &rig.spool,
            &admin(),
            &item,
            LinkAction::Release,
            None,
            OffsetDateTime::now_utc(),
        )
        .await
        .unwrap()
        .expect("released");
    rig.classify().await;
    rig.poll(&[]).await;
    let released: Vec<_> = rig
        .rows()
        .into_iter()
        .filter(|row| row.id == release.as_str())
        .collect();
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].verdict, "quarantine");

    let seen = tokio::time::timeout(Duration::from_secs(10), receiver)
        .await
        .expect("events within 10 seconds")
        .unwrap();
    for event in &seen {
        assert_eq!(event["changed_by"], "sandbox");
        assert_eq!(event["from"], "deliver");
        assert_eq!(event["to"], "quarantine");
    }
    assert_eq!(seen[2]["message_id"], release.as_str());
}
