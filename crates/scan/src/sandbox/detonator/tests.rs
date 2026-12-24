use super::*;
use crate::sandbox::SandboxVerdict;
use currawong_core::{Direction, MessageId};
use currawong_store::NewMessage;
use std::{collections::VecDeque, sync::Mutex};

type Answer = Result<Option<SandboxVerdict>, SandboxError>;

/// Answers from a script. An empty script means "still running".
#[derive(Default)]
struct Script {
    submitted: Mutex<Vec<Sample>>,
    refusals: Mutex<VecDeque<SandboxError>>,
    answers: Mutex<VecDeque<Answer>>,
}

#[async_trait::async_trait]
impl Sandbox for Script {
    async fn submit(&self, sample: Sample) -> Result<TaskId, SandboxError> {
        if let Some(err) = self.refusals.lock().unwrap().pop_front() {
            return Err(err);
        }
        let mut submitted = self.submitted.lock().unwrap();
        submitted.push(sample);
        Ok(TaskId(submitted.len().to_string()))
    }

    async fn result(&self, _task: &TaskId) -> Answer {
        self.answers.lock().unwrap().pop_front().unwrap_or(Ok(None))
    }
}

#[derive(Default)]
struct Changes(Mutex<Vec<VerdictChange>>);

#[async_trait::async_trait]
impl VerdictSink for Changes {
    async fn verdict_changed(&self, change: VerdictChange) {
        self.0.lock().unwrap().push(change);
    }
}

struct Rig {
    dir: tempfile::TempDir,
    state: State,
    sandbox: Arc<Script>,
    changes: Arc<Changes>,
    cfg: SandboxConfig,
    detonator: Arc<Detonator>,
}

const M1: &str = "01ARZ3NDEKTSV4RRFFQ69G5FA1";
const M2: &str = "01ARZ3NDEKTSV4RRFFQ69G5FA2";

fn rig(edit: impl FnOnce(&mut SandboxConfig)) -> Rig {
    let mut cfg = SandboxConfig {
        enabled: true,
        ..SandboxConfig::default()
    };
    edit(&mut cfg);
    let dir = tempfile::tempdir().unwrap();
    let state = State::in_memory().unwrap();
    let (sandbox, changes) = (Arc::new(Script::default()), Arc::new(Changes::default()));
    let detonator = build(&dir, &cfg, &state, &sandbox, &changes);
    Rig {
        dir,
        state,
        sandbox,
        changes,
        cfg,
        detonator,
    }
}

fn build(
    dir: &tempfile::TempDir,
    cfg: &SandboxConfig,
    state: &State,
    sandbox: &Arc<Script>,
    changes: &Arc<Changes>,
) -> Arc<Detonator> {
    let (sandbox, sink) = (sandbox.clone(), changes.clone());
    Arc::new(Detonator::new(cfg.clone(), dir.path().join("queue"), sandbox, state, sink).unwrap())
}

impl Rig {
    /// A document as the parser worker leaves it on disk.
    fn doc(&self, text: &str) -> PartInfo {
        let bytes = format!("%PDF-1.7 {text}");
        let sha256 = currawong_parser::filetype::sha256(bytes.as_bytes());
        let path = self.dir.path().join(&sha256);
        std::fs::write(&path, &bytes).unwrap();
        PartInfo {
            content_type: "application/pdf".into(),
            filename: Some("invoice.pdf".into()),
            size: bytes.len() as u64,
            sha256,
            flags: Vec::new(),
            path: Some(path.to_string_lossy().into_owned()),
        }
    }

    fn answer(&self, answers: impl IntoIterator<Item = Answer>) {
        self.sandbox.answers.lock().unwrap().extend(answers);
    }

    fn submissions(&self) -> usize {
        self.sandbox.submitted.lock().unwrap().len()
    }

    fn log(&self, id: &str, verdict: &str, recipients: &[&str]) {
        let recipients: Vec<String> = recipients.iter().map(|r| r.to_string()).collect();
        self.state
            .messages
            .record(&NewMessage {
                id: &MessageId(id.into()),
                tenant_id: None,
                direction: Direction::Inbound,
                mail_from: "a@outside.test",
                recipients: &recipients,
                subject: "",
                internet_message_id: "",
                verdict,
                reason: "",
                monitor: false,
                score: None,
                received_at: 0,
            })
            .unwrap();
    }

    fn queued_files(&self) -> usize {
        std::fs::read_dir(self.dir.path().join("queue"))
            .unwrap()
            .count()
    }
}

fn malicious() -> Answer {
    Ok(Some(SandboxVerdict {
        malicious: true,
        score: 10.0,
        detail: "Emotet".into(),
    }))
}

fn clean() -> Answer {
    Ok(Some(SandboxVerdict {
        malicious: false,
        score: 0.4,
        detail: "malscore 0.4".into(),
    }))
}

fn pending(out: &Detonation) -> bool {
    out.result.is_none() && out.flags == [SANDBOX_PENDING]
}

fn malware() -> Option<EngineResult> {
    Some(EngineResult::Malware {
        signature: "Emotet".into(),
    })
}

fn failed_closed(out: &Detonation) -> bool {
    matches!(
        out.result,
        Some(EngineResult::Failed {
            unreachable: false,
            ..
        })
    )
}

#[tokio::test]
async fn sandbox_holds_until_the_second_poll_says_malicious() {
    let rig = rig(|_| {});
    let parts = [rig.doc("a")];
    rig.answer([Ok(None), malicious()]);
    let out = rig.detonator.check_at(M1, &parts, 100).await;
    assert!(pending(&out), "{out:?}");
    assert!(rig.detonator.waiting_at(M1, 101).await);

    rig.detonator.run_pass_at(110).await.unwrap();
    assert!(rig.detonator.waiting_at(M1, 111).await);
    rig.detonator.run_pass_at(120).await.unwrap();
    assert!(!rig.detonator.waiting_at(M1, 121).await);

    let out = rig.detonator.check_at(M1, &parts, 121).await;
    assert_eq!(out.result, malware());
    let sent = rig.sandbox.submitted.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].name, "invoice.pdf");
    assert_eq!(sent[0].bytes, b"%PDF-1.7 a");
    assert_eq!(rig.queued_files(), 0);
    // It was never delivered, so there is nothing to take back.
    assert!(rig.changes.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn sandbox_does_not_resubmit_a_cached_hash() {
    let rig = rig(|_| {});
    let parts = [rig.doc("a")];
    // Seen twice while queued, once while running, once when finished.
    rig.detonator.check_at(M1, &parts, 0).await;
    rig.detonator.check_at(M2, &parts, 0).await;
    rig.detonator.run_pass_at(1).await.unwrap();
    assert!(pending(&rig.detonator.check_at(M2, &parts, 2).await));
    rig.answer([clean()]);
    rig.detonator.run_pass_at(3).await.unwrap();
    for id in [M1, M2] {
        let out = rig.detonator.check_at(id, &parts, 4).await;
        assert_eq!(out.result, Some(EngineResult::Clean), "{out:?}");
        assert!(out.flags.is_empty());
    }
    rig.detonator.run_pass_at(5).await.unwrap();
    assert_eq!(rig.submissions(), 1);

    // A clean result is reused for `cache_hours`, then asked for again.
    let later = 4 + 169 * 3600;
    rig.detonator.run_pass_at(later).await.unwrap();
    assert!(pending(&rig.detonator.check_at(M1, &parts, later).await));
    rig.detonator.run_pass_at(later + 1).await.unwrap();
    assert_eq!(rig.submissions(), 2);
}

#[tokio::test]
async fn sandbox_wait_is_bounded_and_the_outcome_is_configurable() {
    for (action, held) in [
        (SandboxNoResult::Quarantine, true),
        (SandboxNoResult::Deliver, false),
    ] {
        let rig = rig(|cfg| {
            cfg.max_wait_secs = 60;
            cfg.on_no_result = action;
        });
        let parts = [rig.doc("a")];
        assert!(pending(&rig.detonator.check_at(M1, &parts, 0).await));
        assert!(pending(&rig.detonator.check_at(M1, &parts, 59).await));
        assert!(!rig.detonator.waiting_at(M1, 60).await);
        let out = rig.detonator.check_at(M1, &parts, 60).await;
        assert_eq!(out.flags, [NO_RESULT], "{out:?}");
        assert_eq!(failed_closed(&out), held, "{out:?}");
        assert!(held || out.result.is_none());
    }
}

/// Down: nothing passes, nothing is lost, and the file goes in once it is up.
#[tokio::test]
async fn sandbox_outage_keeps_the_file_and_holds_the_message() {
    let rig = rig(|_| {});
    let parts = [rig.doc("a"), rig.doc("b")];
    rig.detonator.check_at(M1, &parts, 0).await;
    let refused = || SandboxError::Unavailable("connection refused".into());
    rig.sandbox
        .refusals
        .lock()
        .unwrap()
        .extend([refused(), refused()]);
    for now in [1, 2] {
        rig.detonator.run_pass_at(now).await.unwrap();
        assert!(rig.detonator.down.load(Ordering::Relaxed));
        assert!(pending(&rig.detonator.check_at(M1, &parts, now).await));
    }
    // One submission per pass while it is down, not one per file.
    assert!(rig.sandbox.refusals.lock().unwrap().is_empty());
    assert_eq!((rig.submissions(), rig.queued_files()), (0, 2));

    rig.answer([clean(), clean()]);
    rig.detonator.run_pass_at(3).await.unwrap();
    assert!(!rig.detonator.down.load(Ordering::Relaxed));
    let out = rig.detonator.check_at(M1, &parts, 4).await;
    assert_eq!(out.result, Some(EngineResult::Clean), "{out:?}");
}

#[tokio::test]
async fn sandbox_rate_limit_on_submissions_still_collects_results() {
    let rig = rig(|_| {});
    rig.detonator.check_at(M1, &[rig.doc("a")], 0).await;
    rig.detonator.run_pass_at(1).await.unwrap();
    rig.detonator.check_at(M2, &[rig.doc("b")], 2).await;
    rig.sandbox
        .refusals
        .lock()
        .unwrap()
        .push_back(SandboxError::Busy);
    rig.answer([clean()]);
    rig.detonator.run_pass_at(3).await.unwrap();
    assert!(!rig.detonator.down.load(Ordering::Relaxed));
    assert!(!rig.detonator.waiting_at(M1, 4).await);
    assert!(rig.detonator.waiting_at(M2, 4).await);
}

/// The sandbox answers 500 to one file for ever. Others must still get
/// through, in both directions.
#[tokio::test]
async fn sandbox_choking_on_one_file_does_not_block_the_rest() {
    let rig = rig(|_| {});
    rig.detonator.check_at(M1, &[rig.doc("a")], 0).await;
    rig.detonator.run_pass_at(1).await.unwrap();
    rig.detonator.check_at(M2, &[rig.doc("bad")], 2).await;
    let choke = || SandboxError::Unavailable("answered 500".into());
    rig.sandbox.refusals.lock().unwrap().push_back(choke());
    rig.answer([clean()]);
    rig.detonator.run_pass_at(3).await.unwrap();
    assert!(!rig.detonator.waiting_at(M1, 4).await);
    // A later file goes ahead of the one that was already tried.
    rig.detonator.check_at("M3", &[rig.doc("c")], 5).await;
    rig.detonator.run_pass_at(6).await.unwrap();
    assert_eq!(
        rig.sandbox.submitted.lock().unwrap()[1].bytes,
        b"%PDF-1.7 c"
    );
}

#[tokio::test]
async fn sandbox_queue_drops_samples_nothing_refers_to() {
    let rig = rig(|_| {});
    let part = rig.doc("a");
    rig.detonator
        .check_at(M1, std::slice::from_ref(&part), 0)
        .await;
    let orphan = rig.dir.path().join("queue/orphan.sample");
    let file = std::fs::File::create(&orphan).unwrap();
    let old = std::time::SystemTime::now() - Duration::from_secs(2 * 86_400);
    file.set_modified(old).unwrap();
    let down = SandboxError::Unavailable("down".into());
    rig.sandbox.refusals.lock().unwrap().push_back(down);
    rig.detonator.run_pass_at(1).await.unwrap();
    assert!(!orphan.exists());
    assert!(rig.detonator.sample_path(&part.sha256).exists());
}

#[tokio::test]
async fn sandbox_failure_to_analyse_is_not_a_clean_result() {
    let rig = rig(|_| {});
    let parts = [rig.doc("a")];
    rig.detonator.check_at(M1, &parts, 0).await;
    rig.answer([Err(SandboxError::Failed("failed_analysis".into()))]);
    rig.detonator.run_pass_at(1).await.unwrap();
    let out = rig.detonator.check_at(M1, &parts, 2).await;
    assert!(failed_closed(&out), "{out:?}");
}

/// Eleven attachments with the malicious one last must not get past `hold`.
#[tokio::test]
async fn sandbox_attachments_over_the_message_limit_fail_closed() {
    let rig = rig(|cfg| cfg.max_files_per_message = 1);
    let parts = [rig.doc("a"), rig.doc("b")];
    rig.detonator.check_at(M1, &parts, 0).await;
    rig.answer([clean()]);
    rig.detonator.run_pass_at(1).await.unwrap();
    let out = rig.detonator.check_at(M1, &parts, 2).await;
    assert!(failed_closed(&out), "{out:?}");
}

#[tokio::test]
async fn sandbox_full_queue_holds_and_retries() {
    let rig = rig(|cfg| cfg.max_queue_bytes = 12);
    let (first, second) = ([rig.doc("a")], [rig.doc("b")]);
    rig.detonator.check_at(M1, &first, 0).await;
    assert!(pending(&rig.detonator.check_at(M2, &second, 0).await));
    // Not merely waiting: the file still has to be queued by another scan.
    assert!(!rig.detonator.waiting_at(M2, 1).await);
    rig.detonator.run_pass_at(1).await.unwrap();
    assert!(pending(&rig.detonator.check_at(M2, &second, 2).await));
    assert!(rig.detonator.waiting_at(M2, 3).await);
}

/// Pending work is in the database, so a new process finishes it.
#[tokio::test]
async fn sandbox_async_result_recalls_every_message_after_a_restart() {
    let mut rig = rig(|cfg| cfg.mode = SandboxMode::Async);
    let parts = [rig.doc("a")];
    for id in [M1, M2] {
        let out = rig.detonator.check_at(id, &parts, 0).await;
        assert!(out.result.is_none() && out.flags.is_empty(), "{out:?}");
        assert!(!rig.detonator.waiting_at(id, 1).await);
    }
    rig.detonator.run_pass_at(1).await.unwrap();
    // M1 also left as a copy for other recipients.
    rig.detonator.copied(M1, "COPY").await;
    rig.log(M1, "deliver", &["a@example.test"]);
    rig.log("COPY", "deliver", &["b@example.test"]);

    rig.detonator = build(&rig.dir, &rig.cfg, &rig.state, &rig.sandbox, &rig.changes);
    rig.answer([malicious()]);
    rig.detonator.run_pass_at(2).await.unwrap();
    let changed = |rig: &Rig| -> Vec<String> {
        let changes = rig.changes.0.lock().unwrap();
        changes.iter().map(|c| c.message_id.clone()).collect()
    };
    assert_eq!(changed(&rig), [M1, "COPY"]);
    {
        let changes = rig.changes.0.lock().unwrap();
        assert_eq!(changes[0].to, "quarantine");
        assert_eq!(changes[0].changed_by, "sandbox");
        assert!(changes[0].reason.contains("Emotet"));
    }
    // M2's verdict was not in the log yet: it is reported once it is.
    rig.log(M2, "deliver", &["c@example.test"]);
    rig.detonator.run_pass_at(3).await.unwrap();
    assert_eq!(changed(&rig), [M1, "COPY", M2]);
    assert_eq!(rig.submissions(), 1);
    // Later mail with the same file is malware straight away.
    let out = rig.detonator.check_at("M3", &parts, 4).await;
    assert_eq!(out.result, malware());
}

/// The next hop was down when the result came in, so one copy is delivered
/// after the report.
#[tokio::test]
async fn sandbox_reports_again_for_a_copy_delivered_later() {
    let rig = rig(|cfg| cfg.mode = SandboxMode::Async);
    rig.detonator.check_at(M1, &[rig.doc("a")], now()).await;
    let (first, second) = ("a@example.test", "b@example.test");
    rig.log(M1, "deliver", &[first, second]);
    let log = &rig.state.messages;
    log.delivery(M1, first, "delivered", "250").unwrap();
    log.delivery(M1, second, "temp", "4.4.1").unwrap();
    rig.answer([malicious()]);
    // Delivery times come from the clock, so this test uses it too.
    let start = now() + 1;
    rig.detonator.run_pass_at(start).await.unwrap();
    rig.detonator.run_pass_at(start).await.unwrap();
    assert_eq!(rig.changes.0.lock().unwrap().len(), 1);

    tokio::time::sleep(Duration::from_millis(2100)).await;
    log.delivery(M1, second, "delivered", "250").unwrap();
    for later in [5, 6, 7] {
        rig.detonator.run_pass_at(start + later).await.unwrap();
    }
    let changes = rig.changes.0.lock().unwrap();
    assert_eq!(changes.len(), 2, "{changes:?}");
    assert!(changes[0].recipients.is_empty());
    assert_eq!(changes[1].recipients, [second]);
}

/// Held for another reason, then released before the result came in.
#[tokio::test]
async fn sandbox_covers_mail_released_from_quarantine() {
    let rig = rig(|cfg| cfg.mode = SandboxMode::Async);
    rig.detonator.check_at(M1, &[rig.doc("a")], 0).await;
    rig.log(M1, "quarantine", &["a@example.test"]);
    rig.answer([malicious()]);
    rig.detonator.run_pass_at(1).await.unwrap();
    assert!(rig.changes.0.lock().unwrap().is_empty());
    rig.detonator.copied(M1, "RELEASE").await;
    rig.log("RELEASE", "deliver", &["a@example.test"]);
    rig.detonator.run_pass_at(2).await.unwrap();
    let changes = rig.changes.0.lock().unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].message_id, "RELEASE");
}

#[tokio::test]
async fn sandbox_damaged_sample_is_queued_again_by_the_held_message() {
    let rig = rig(|_| {});
    let parts = [rig.doc("a")];
    rig.detonator.check_at(M1, &parts, 0).await;
    std::fs::write(rig.detonator.sample_path(&parts[0].sha256), b"torn").unwrap();
    rig.detonator.run_pass_at(1).await.unwrap();
    assert_eq!(rig.submissions(), 0);
    assert!(!rig.detonator.waiting_at(M1, 2).await);
    assert!(pending(&rig.detonator.check_at(M1, &parts, 2).await));
    rig.detonator.run_pass_at(3).await.unwrap();
    assert_eq!(rig.submissions(), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn sandbox_queue_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let rig = rig(|_| {});
    let part = rig.doc("a");
    rig.detonator
        .check_at(M1, std::slice::from_ref(&part), 0)
        .await;
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&rig.detonator.dir), 0o700);
    assert_eq!(mode(&rig.detonator.sample_path(&part.sha256)), 0o600);
}

/// Our own records failing must not read as "nothing to wait for".
#[tokio::test]
async fn sandbox_database_failure_defers_held_mail() {
    let rig = rig(|_| {});
    rig.state
        .db
        .with(|conn| Ok(conn.execute_batch("DROP TABLE sandbox_cache")?))
        .unwrap();
    let out = rig.detonator.check_at(M1, &[rig.doc("a")], 0).await;
    assert!(out.required, "{out:?}");
    assert!(matches!(
        out.result,
        Some(EngineResult::Failed {
            unreachable: true,
            ..
        })
    ));
}
