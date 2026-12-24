//! The language model's second opinion on suspected BEC reaches the policy
//! decision (#32). The model is a script; its HTTP client is tested in
//! `currawong-scan`.
use currawong_auth::AuthChecker;
use currawong_core::{config::Config, BecReason, Direction, MessageId, ScanReport, Verdict};
use currawong_scan::llm::{
    Classifier, ClassifierError, ClassifierInput, ClassifierVerdict, Label, Reviewer,
};
use currawong_spool::{Envelope, SpoolState};
use currawongd::{attach_llm, check_config, Pipeline};
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;

type Sent = Arc<Mutex<Vec<String>>>;

struct Script {
    answer: Result<ClassifierVerdict, ClassifierError>,
    sent: Sent,
}

#[async_trait::async_trait]
impl Classifier for Script {
    async fn classify(
        &self,
        input: &ClassifierInput,
    ) -> Result<ClassifierVerdict, ClassifierError> {
        let sent = serde_json::to_string(input).unwrap();
        self.sent.lock().unwrap().push(sent);
        self.answer.clone()
    }
}

fn answer(label: Label) -> Result<ClassifierVerdict, ClassifierError> {
    Ok(ClassifierVerdict {
        label,
        confidence: 0.9,
        rationale: "Changed payment details from a new address.".into(),
    })
}

/// Two payment change phrases and no bank details: suspicious (0.4), but
/// below the default pack's 0.6.
const SUSPICIOUS: &str = "Our bank details have changed. Please use the new bank details.\r\n\
     My TFN is 123 456 782 and my card is 4111-1111-1111-1111.\r\n";

async fn run(
    body: &str,
    direction: Direction,
    answer: Option<Result<ClassifierVerdict, ClassifierError>>,
) -> (ScanReport, Verdict, Vec<String>) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.spool.dir = dir.path().join("spool");
    cfg.scanner.enabled = false;
    cfg.llm.enabled = true;
    let sent = Sent::default();
    let auth = AuthChecker::offline("currawong.example.test").unwrap();
    let llm = cfg.llm.clone();
    let mut pipeline = Pipeline::new(Arc::new(cfg), auth);
    if let Some(answer) = answer {
        let script = Script {
            answer,
            sent: sent.clone(),
        };
        pipeline = pipeline.with_llm(Reviewer::new(llm, Box::new(script)));
    }
    let env = Envelope {
        id: MessageId("01ARZ3NDEKTSV4RRFFQ69G5FAV".into()),
        tenant_id: None,
        authenticated_as: None,
        mail_from: "accounts@supplier.test".into(),
        rcpt_to: vec!["ap@example.test".into()],
        received_at: OffsetDateTime::now_utc(),
        remote_ip: "203.0.113.8".parse().unwrap(),
        helo: "client.supplier.test".into(),
        attempts: 0,
        next_attempt_at: None,
        state: SpoolState::Incoming,
        direction,
        tls_version: None,
        tls_cipher: None,
        rcpt_status: Vec::new(),
        prepend_headers: Vec::new(),
        dsn_sent: false,
        tls: Default::default(),
        pipeline: "pending".into(),
    };
    let raw = format!(
        "From: Accounts <accounts@supplier.test>\r\nTo: ap@example.test\r\n\
         Subject: Payment\r\n\r\n{body}"
    );
    let (report, verdict) = pipeline.evaluate(&env, raw.as_bytes(), None).await;
    let sent = sent.lock().unwrap().clone();
    (report, verdict, sent)
}

#[tokio::test]
async fn llm_bec_answer_raises_the_score_policy_sees() {
    let (report, verdict, _) = run(SUSPICIOUS, Direction::Inbound, None).await;
    let before = report.bec.unwrap().score;
    assert!((0.3..0.6).contains(&before), "{before}");
    assert_eq!(verdict, Verdict::Deliver);

    let (report, verdict, sent) =
        run(SUSPICIOUS, Direction::Inbound, Some(answer(Label::Bec))).await;
    let bec = report.bec.unwrap();
    assert!((bec.score - before - 0.3).abs() < 1e-9, "{}", bec.score);
    assert!(bec.reasons.contains(&BecReason::LanguageModel));
    assert!(matches!(verdict, Verdict::Quarantine { reason } if reason == "bec-quarantine"));
    assert_eq!(sent.len(), 1);
    assert!(sent[0].contains("accounts@supplier.test"), "{}", sent[0]);
    assert!(sent[0].contains("bank details have changed"), "{}", sent[0]);
    assert!(!sent[0].chars().any(|c| c.is_ascii_digit()), "{}", sent[0]);
}

/// The model cannot release mail, and its failure changes nothing.
#[tokio::test]
async fn llm_cannot_lower_a_score_or_hold_up_mail() {
    let certain = "Our bank details have changed. New BSB: 000-000, account number 00000000.\r\n";
    let (report, verdict, _) =
        run(certain, Direction::Inbound, Some(answer(Label::Legitimate))).await;
    assert!(report.bec.unwrap().score >= 0.6);
    assert!(matches!(verdict, Verdict::Quarantine { .. }), "{verdict:?}");

    let down = Err(ClassifierError::Request("timed out".into()));
    let (report, verdict, sent) = run(SUSPICIOUS, Direction::Inbound, Some(down)).await;
    assert_eq!((verdict, sent.len()), (Verdict::Deliver, 1));
    assert!(report.notes.iter().any(|n| n.contains("timed out")));
}

#[tokio::test]
async fn llm_only_sees_suspicious_inbound_mail() {
    let bec = || Some(answer(Label::Bec));
    let (_, _, sent) = run("Lunch on Friday?\r\n", Direction::Inbound, bec()).await;
    assert!(sent.is_empty(), "{sent:?}");
    let (_, _, sent) = run(SUSPICIOUS, Direction::Outbound, bec()).await;
    assert!(sent.is_empty(), "{sent:?}");
}

const BASE: &str = r#"
[spool]
dir = "/var/spool/currawong"
[scanner.clamd]
required = false
[[listeners]]
name = "in"
bind = "127.0.0.1:2525"
mode = "plain"
role = "inbound"
"#;

#[test]
fn llm_and_sandbox_are_checked_by_check_config() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c.toml");
    let check = |extra: &str| {
        std::fs::write(&path, format!("{BASE}{extra}")).unwrap();
        check_config(&path)
    };
    let cfg = check("").unwrap();
    assert!(!cfg.llm.enabled && !cfg.sandbox.enabled);
    for (extra, needle) in [
        ("[llm]\nenabled = true\nmodel = \"m\"\n", "llm.url"),
        (
            "[llm]\nenabled = true\nmodel = \"m\"\nurl = \"https://api.example.com/v1\"\n",
            "Australia",
        ),
        (
            "[sandbox]\nenabled = true\nurl = \"https://cape.example.com\"\n",
            "Australia",
        ),
        (
            "[sandbox]\nenabled = true\nurl = \"https://10.0.0.5\"\ntoken_file = \"/no/such\"\n",
            "/no/such",
        ),
        (
            "[llm]\nenabled = true\nmodel = \"m\"\nurl = \"https://10.0.0.5/v1\"\napi_key_file = \"/no/such\"\n",
            "/no/such",
        ),
    ] {
        let err = check(extra).unwrap_err();
        assert!(err.contains(needle), "{extra}: {err}");
    }
    check("[llm]\nenabled = true\nmodel = \"m\"\nurl = \"https://10.0.0.5/v1\"\n").unwrap();
    check("[sandbox]\nenabled = true\nurl = \"https://10.0.0.5\"\nmode = \"async\"\n").unwrap();
}

#[tokio::test]
async fn llm_is_not_attached_unless_it_is_enabled() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.spool.dir = dir.path().join("spool");
    cfg.scanner.enabled = false;
    let guard = currawong_core::ResidencyGuard::from_config(&cfg.residency).unwrap();
    let auth = AuthChecker::offline("currawong.example.test").unwrap();
    let pipeline = Pipeline::new(Arc::new(cfg.clone()), auth);
    let pipeline = attach_llm(pipeline, &cfg, &Arc::new(guard)).unwrap();
    assert!(pipeline.llm.is_none());
}
