use super::*;
use currawong_core::{AuthMethodResult, AuthResults, BecReport, MessageId};

struct Mock(Result<ClassifierVerdict, ClassifierError>);

#[async_trait]
impl Classifier for Mock {
    async fn classify(
        &self,
        _input: &ClassifierInput,
    ) -> Result<ClassifierVerdict, ClassifierError> {
        self.0.clone()
    }
}

fn verdict(label: Label, confidence: f64) -> Result<ClassifierVerdict, ClassifierError> {
    Ok(ClassifierVerdict {
        label,
        confidence,
        rationale: "New bank details\r\nfrom a new address, TFN 123 456 782.".into(),
    })
}

fn report(score: f64) -> ScanReport {
    let mut report = ScanReport::new(MessageId("01ARZ3NDEKTSV4RRFFQ69G5FAV".into()));
    report.bec = Some(BecReport {
        score,
        reasons: vec![BecReason::PaymentChange],
        explanation: vec!["asks to change payment details".into()],
    });
    report
}

fn reviewer(answer: Result<ClassifierVerdict, ClassifierError>) -> Reviewer {
    let cfg = LlmConfig {
        enabled: true,
        ..LlmConfig::default()
    };
    Reviewer::new(cfg, Box::new(Mock(answer)))
}

async fn reviewed(
    score: f64,
    answer: Result<ClassifierVerdict, ClassifierError>,
) -> (BecReport, String) {
    let mut report = report(score);
    let input = ClassifierInput::redacted(&Extract::default(), &report);
    reviewer(answer).review(&input, &mut report).await;
    assert_eq!(report.notes.len(), 1);
    (report.bec.unwrap(), report.notes.remove(0))
}

#[tokio::test]
async fn llm_bec_at_0_9_raises_the_score_by_the_configured_weight() {
    let (bec, note) = reviewed(0.4, verdict(Label::Bec, 0.9)).await;
    assert!((bec.score - 0.7).abs() < 1e-9, "{}", bec.score);
    assert_eq!(
        bec.reasons,
        [BecReason::PaymentChange, BecReason::LanguageModel]
    );
    // The model's words go in the note only, cleaned and redacted.
    assert!(!bec.explanation[1].contains("bank details"));
    assert!(
        note.contains("raised by 0.30: New bank details from"),
        "{note}"
    );
    assert!(!note.contains("782"), "{note}");
    let (bec, _) = reviewed(0.9, verdict(Label::Bec, 0.9)).await;
    assert_eq!(bec.score, 1.0);
}

/// Whatever the model says, the score never goes down.
#[tokio::test]
async fn llm_other_answers_and_failures_leave_the_score_alone() {
    for answer in [
        verdict(Label::Legitimate, 1.0),
        verdict(Label::Spam, 0.99),
        verdict(Label::Phishing, 0.99),
        verdict(Label::Bec, 0.5),
        Err(ClassifierError::Request("timed out".into())),
        Err(ClassifierError::Status(500)),
        Err(ClassifierError::Refused),
        Err(ClassifierError::Answer("empty".into())),
    ] {
        let (bec, note) = reviewed(0.4, answer.clone()).await;
        assert_eq!(bec, report(0.4).bec.unwrap(), "{answer:?}");
        assert!(note.contains("BEC score unchanged"), "{note}");
    }
}

#[test]
fn llm_is_asked_only_when_the_answer_could_matter() {
    let reviewer = reviewer(Err(ClassifierError::Refused));
    assert!(reviewer.wants(&report(0.3)));
    assert!(!reviewer.wants(&report(0.29)));
    assert!(!reviewer.wants(&report(1.0)));
    // Outbound mail has no BEC score.
    let mut outbound = report(0.5);
    outbound.bec = None;
    assert!(!reviewer.wants(&outbound));
    let settled: [fn(&mut ScanReport); 3] = [
        |r| r.malware = true,
        |r| r.defer = true,
        |r| r.flags.push(SANDBOX_PENDING.into()),
    ];
    for settle in settled {
        let mut report = report(0.5);
        settle(&mut report);
        assert!(!reviewer.wants(&report));
    }
}

#[test]
fn llm_input_is_redacted_before_it_is_cut() {
    let method = |result: &str| AuthMethodResult {
        result: result.into(),
        detail: "client-ip=203.0.113.9".into(),
    };
    let mut report = report(0.5);
    report.auth = Some(AuthResults {
        spf: method("fail"),
        dkim: vec![method("none"), method("pass")],
        dmarc: method("fail"),
        arc: method("none"),
        dmarc_policy: String::new(),
        dmarc_domain: String::new(),
        header: String::new(),
    });
    // The card number starts inside the first 2,000 characters.
    let body = format!("{}4111 1111 1111 1111 and more", "é ".repeat(995));
    let input = ClassifierInput::redacted(
        &Extract {
            from: "Pay 4111-1111-1111-1111 <a@outside.test>",
            reply_to: "123456782@outside.test",
            subject: "TFN 123 456 782",
            body: &body,
            cut: false,
        },
        &report,
    );
    let sent = serde_json::to_string(&input).unwrap();
    assert!(!sent.chars().any(|c| c.is_ascii_digit()), "{sent}");
    assert_eq!(input.body.chars().count(), MAX_BODY_CHARS);
    assert_eq!(input.authentication, "spf=fail dkim=pass dmarc=fail");
    assert_eq!(input.signals, ["payment_change"]);
    // A message cut inside a number leaves too few digits to recognise.
    let cut = Extract {
        body: "Please pay card 4111 11",
        cut: true,
        ..Extract::default()
    };
    assert_eq!(
        ClassifierInput::redacted(&cut, &report).body,
        "Please pay card"
    );
}
