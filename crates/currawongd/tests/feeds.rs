//! The real `currawongd` binary with a threat feed: it downloads the feed when
//! it is due, blocks clicks on listed links and reports the feed's metrics.
use currawong_core::config::{Config, FeedConfig, FeedKind};
use currawong_scan::urls::{Claims, UrlSigner};
use currawong_store::State;
use currawongd::ThreatIntel;
use std::{
    net::TcpListener as StdListener,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const WAIT: Duration = Duration::from_secs(60);

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let listener = StdListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

async fn fetch(port: u16, path: &str) -> std::io::Result<String> {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).await?;
    Ok(reply)
}

#[tokio::test]
async fn feeds_are_downloaded_on_schedule_and_block_clicks_in_the_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let feed_url = format!("http://{}/list", listener.local_addr().unwrap());
    let list = Arc::new(Mutex::new("evil.example\n"));
    let served = Arc::clone(&list);
    let app = axum::Router::new().route(
        "/list",
        axum::routing::get(move || async move { *served.lock().unwrap() }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await });

    std::fs::write(path("url.key"), [0x29u8; 32]).unwrap();
    let (smtp, metrics, clicks) = (free_port(), free_port(), free_port());
    let mut cfg = Config::default();
    cfg.metrics.listen = format!("127.0.0.1:{metrics}");
    cfg.spool.dir = path("spool");
    cfg.listeners.truncate(1);
    cfg.listeners[0].bind = format!("127.0.0.1:{smtp}");
    cfg.listeners[0].mode = currawong_core::config::ListenerMode::Plain;
    cfg.tls.cert = None;
    cfg.tls.key = None;
    cfg.scanner.enabled = false;
    cfg.scanner.clamd.required = false;
    cfg.residency.report_dir = path("residency");
    cfg.residency.signing_key_path = None;
    cfg.delivery.tls_database = path("tls.sqlite");
    cfg.checks.greylist_database = path("greylist.sqlite");
    cfg.relay.database = path("relay.sqlite");
    cfg.dkim.database = path("dkim.sqlite");
    cfg.dkim.kek_path = path("dkim.kek");
    cfg.classify.enabled = false;
    cfg.state.database = path("state.sqlite");
    cfg.state.key_path = path("state.key");
    cfg.url_rewrite.enabled = true;
    cfg.url_rewrite.base_url = "https://links.example.test".into();
    cfg.url_rewrite.listen = format!("127.0.0.1:{clicks}");
    cfg.url_rewrite.key_file = path("url.key");
    cfg.url_rewrite.click_log = path("clicks.jsonl");
    cfg.feeds = vec![FeedConfig {
        name: "blocklist".into(),
        kind: FeedKind::Plain,
        url: feed_url,
        ..FeedConfig::default()
    }];

    // An earlier run imported the feed, two intervals ago. It has grown since.
    let state = State::open(&cfg.state).unwrap();
    let intel = ThreatIntel::open(&cfg, &state).await.unwrap().unwrap();
    intel.import("blocklist").await.unwrap().unwrap();
    state
        .db
        .with(|conn| {
            conn.execute(
                "UPDATE feed_status SET last_attempt = last_attempt - 7200",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    drop((intel, state));
    *list.lock().unwrap() = "evil.example\nnew.example\n";

    std::fs::write(path("currawong.toml"), toml::to_string(&cfg).unwrap()).unwrap();
    let log = std::fs::File::create(path("currawongd.log")).unwrap();
    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_currawongd"))
            .arg("--config")
            .arg(path("currawong.toml"))
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + WAIT;
    let token = |url: &str| {
        let now = time::OffsetDateTime::now_utc().unix_timestamp() as u64;
        UrlSigner::from_file(&path("url.key"))
            .unwrap()
            .sign(&Claims {
                u: url.into(),
                m: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
                r: "sam@example.test".into(),
                t: now,
                e: now + 600,
            })
    };
    let listed = format!("/u/{}", token("https://www.evil.example/a"));
    let reply = loop {
        let logs = || std::fs::read_to_string(path("currawongd.log")).unwrap_or_default();
        if let Some(status) = daemon.0.try_wait().unwrap() {
            panic!("currawongd exited with {status}:\n{}", logs());
        }
        if let Ok(reply) = fetch(clicks, &listed).await {
            break reply;
        }
        assert!(Instant::now() < deadline, "no click service:\n{}", logs());
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    let clean = format!("/u/{}", token("https://good.example/a"));
    let reply = fetch(clicks, &clean).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 302"), "{reply}");

    // An overdue feed is downloaded within ten seconds of the start.
    let metrics = loop {
        let metrics = fetch(metrics, "/metrics").await.unwrap();
        if metrics.contains("currawong_feed_indicators{feed=\"blocklist\"} 2") {
            break metrics;
        }
        assert!(Instant::now() < deadline, "not downloaded:\n{metrics}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    for line in [
        "currawong_feed_failures_total{feed=\"blocklist\"} 0",
        "currawong_feed_last_success_timestamp_seconds{feed=\"blocklist\"} 1",
        "currawong_feed_skipped{feed=\"blocklist\",reason=\"malformed\"} 0",
    ] {
        assert!(metrics.contains(line), "{line} not in\n{metrics}");
    }
    let new = format!("/u/{}", token("https://new.example/a"));
    let reply = fetch(clicks, &new).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
}
