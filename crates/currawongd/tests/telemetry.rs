use currawong_auth::AuthChecker;
use currawong_core::{
    config::{Config, LogConfig},
    telemetry::{metrics_body, subscriber, ReadinessCheck},
    Direction,
};
use currawong_spool::{Envelope, Spool, SpoolState};
use currawongd::{record_spool_depth, Pipeline, SpoolWritable};
use std::{
    io::{self, Cursor, Write},
    sync::{Arc, Mutex},
};
use time::OffsetDateTime;
use tracing_subscriber::fmt::MakeWriter;

#[derive(Clone)]
struct MemWriter(Arc<Mutex<Vec<u8>>>);

impl Write for MemWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for MemWriter {
    type Writer = MemWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn envelope(id: &str) -> Envelope {
    Envelope {
        id: currawong_core::MessageId(id.into()),
        tenant_id: None,
        authenticated_as: None,
        mail_from: "user@example.test".into(),
        rcpt_to: vec!["dest@example.test".into()],
        received_at: OffsetDateTime::now_utc(),
        remote_ip: "203.0.113.8".parse().unwrap(),
        helo: "client.example.test".into(),
        attempts: 0,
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
    }
}

const MESSAGE: &[u8] =
    b"From: user@example.test\r\nTo: dest@example.test\r\nSubject: hi\r\n\r\nhello\r\n";

#[tokio::test]
async fn evaluation_logs_carry_the_message_id_span_and_scan_time_is_recorded() {
    let _ = metrics_body();
    let buf = MemWriter(Arc::new(Mutex::new(Vec::new())));
    let log = LogConfig {
        format: "json".into(),
        level: "info".into(),
    };
    let _default = tracing::subscriber::set_default(subscriber(&log, None, buf.clone()));
    let mut cfg = Config::default();
    cfg.scanner.clamd.address.clear();
    cfg.scanner.worker_binary = None;
    let auth = AuthChecker::offline("currawong.example.test").unwrap();
    let pipeline = Pipeline::new(Arc::new(cfg), auth);
    let env = envelope("01ARZ3NDEKTSV4RRFFQ69G5FAV");
    pipeline.evaluate(&env, MESSAGE, None).await;
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    let evaluated = text
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("json line"))
        .find(|value| value["fields"]["message"] == "message evaluated")
        .unwrap_or_else(|| panic!("no evaluation line in:\n{text}"));
    assert_eq!(
        evaluated["span"]["message_id"], "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "{evaluated}"
    );
    let body = metrics_body();
    assert!(
        body.contains("currawong_scan_duration_seconds_count"),
        "{body}"
    );
}

#[tokio::test]
async fn spool_depth_gauge_counts_waiting_messages() {
    let dir = tempfile::tempdir().unwrap();
    let spool = Spool::open(dir.path().join("spool")).await.unwrap();
    for id in ["01ARZ3NDEKTSV4RRFFQ69G5FA1", "01ARZ3NDEKTSV4RRFFQ69G5FA2"] {
        spool
            .accept(envelope(id), Cursor::new(MESSAGE.to_vec()))
            .await
            .unwrap();
    }
    // One of them arrived two hours ago and has moved between states since.
    let old = currawong_core::MessageId("01ARZ3NDEKTSV4RRFFQ69G5FA1".into());
    let path = dir.path().join(format!("spool/incoming/{old}.eml"));
    let then = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
    let file = std::fs::File::options().write(true).open(&path).unwrap();
    file.set_modified(then).unwrap();
    spool.transition(&old, SpoolState::Deferred).await.unwrap();
    std::fs::write(dir.path().join("spool/bad/x.json"), b"{").unwrap();

    let _ = metrics_body();
    assert_eq!(record_spool_depth(&spool).await.unwrap(), 2);
    let gauge = |name: &str| -> f64 {
        let body = metrics_body();
        let line = body.lines().find_map(|line| line.strip_prefix(name));
        line.unwrap_or_else(|| panic!("{name} missing:\n{body}"))
            .trim()
            .parse()
            .unwrap()
    };
    assert_eq!(gauge("currawong_spool_depth "), 2.0);
    assert_eq!(gauge("currawong_spool_bad_files "), 1.0);
    let age = gauge("currawong_spool_oldest_message_age_seconds ");
    assert!((7200.0..7500.0).contains(&age), "{age}");
}

#[tokio::test]
async fn concurrent_spool_probes_do_not_race() {
    let dir = tempfile::tempdir().unwrap();
    let check = Arc::new(SpoolWritable {
        dir: dir.path().to_path_buf(),
        needed: 1,
    });
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..64 {
        let check = Arc::clone(&check);
        set.spawn(async move { check.check().await });
    }
    while let Some(result) = set.join_next().await {
        result.unwrap().unwrap();
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn a_timed_out_spool_probe_leaves_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let check = SpoolWritable {
        dir: dir.path().to_path_buf(),
        needed: 1,
    };
    for _ in 0..32 {
        let _ = tokio::time::timeout(std::time::Duration::ZERO, check.check()).await;
    }
    // Let the blocking jobs finish.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn evaluation_records_verdict_and_auth_metrics_and_never_logs_bodies_or_identifiers() {
    let _ = metrics_body();
    let buf = MemWriter(Arc::new(Mutex::new(Vec::new())));
    let log = LogConfig {
        format: "json".into(),
        level: "debug".into(),
    };
    let _default = tracing::subscriber::set_default(subscriber(&log, None, buf.clone()));
    let mut cfg = Config::default();
    cfg.scanner.enabled = false;
    cfg.scanner.clamd.address.clear();
    cfg.scanner.worker_binary = None;
    cfg.dlp.scan_inbound = true;
    let auth = AuthChecker::offline("currawong.example.test").unwrap();
    let pipeline = Pipeline::new(Arc::new(cfg), auth);
    let mut env = envelope("01ARZ3NDEKTSV4RRFFQ69G5FB1");
    env.direction = Direction::Outbound;
    let raw = b"From: staff@example.test\r\n\
To: external@partner.test\r\n\
Subject: Payroll sheet\r\n\
\r\n\
TOP-SECRET-BODY-PHRASE-987654\r\n\
TFN 123 456 782\r\n\
Medicare 2123 45670 1\r\n\
Card 4111 1111 1111 1111\r\n";
    let (report, _verdict) = pipeline.evaluate(&env, raw, None).await;
    assert!(report.dlp.is_some());

    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    for line in text.lines() {
        let _: serde_json::Value = serde_json::from_str(line).expect("valid json log line");
    }
    for forbidden in [
        "TOP-SECRET-BODY-PHRASE-987654",
        "123 456 782",
        "123456782",
        "2123 45670 1",
        "2123456701",
        "4111 1111 1111 1111",
        "4111111111111111",
    ] {
        assert!(!text.contains(forbidden), "log leaked {forbidden}:\n{text}");
    }

    let body = metrics_body();
    assert!(
        body.contains("currawong_messages_verdict_total"),
        "missing verdict metric:\n{body}"
    );
    assert!(
        body.contains("currawong_auth_results_total"),
        "missing auth metric:\n{body}"
    );
    assert!(
        body.contains("currawong_smtp_active_connections"),
        "missing active connections metric:\n{body}"
    );
}

/// All mail gets a 452 then, so another gateway should have it.
#[tokio::test]
async fn a_full_disk_is_not_ready() {
    let dir = tempfile::tempdir().unwrap();
    let check = |needed| SpoolWritable {
        dir: dir.path().into(),
        needed,
    };
    check(1).check().await.unwrap();
    let err = check(u64::MAX).check().await.unwrap_err();
    assert!(err.contains("bytes free"), "{err}");
}
