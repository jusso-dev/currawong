//! Imports from an in-process HTTPS server.
use super::*;
use crate::export::testutil::{read_request, tls_acceptor, Request};
use currawong_core::{IndicatorKind, IntelTarget, ThreatIntelMatch};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    sync::Mutex,
};
use tokio::{io::AsyncWriteExt, net::TcpListener};
use tokio_rustls::TlsAcceptor;

/// 2026-12-24T00:00:00Z.
const NOW: i64 = 1_798_070_400;
const DAY: i64 = 86_400;

struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

fn ok(body: impl Into<Vec<u8>>) -> Reply {
    Reply {
        status: 200,
        headers: Vec::new(),
        body: body.into(),
    }
}

impl Reply {
    fn header(mut self, name: &'static str, value: &str) -> Self {
        self.headers.push((name, value.into()));
        self
    }
}

type Handler = Box<dyn Fn(&Request) -> Reply + Send>;

struct Server {
    port: u16,
    ca_file: PathBuf,
    requests: Arc<Mutex<Vec<Request>>>,
    handler: Arc<Mutex<Handler>>,
}

impl Server {
    async fn start(dir: &Path, handler: impl Fn(&Request) -> Reply + Send + 'static) -> Self {
        let (acceptor, ca_file) = tls_acceptor(dir);
        Self::with(acceptor, ca_file, handler).await
    }

    async fn with(
        acceptor: TlsAcceptor,
        ca_file: PathBuf,
        handler: impl Fn(&Request) -> Reply + Send + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let handler: Arc<Mutex<Handler>> = Arc::new(Mutex::new(Box::new(handler)));
        let (seen, answer) = (Arc::clone(&requests), Arc::clone(&handler));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    continue;
                };
                let Some(request) = read_request(&mut tls).await else {
                    continue;
                };
                let reply = (answer.lock().unwrap())(&request);
                seen.lock().unwrap().push(request);
                let mut head = format!("HTTP/1.1 {} X\r\nconnection: close\r\n", reply.status);
                if !reply
                    .headers
                    .iter()
                    .any(|(name, _)| *name == "content-length")
                {
                    head.push_str(&format!("content-length: {}\r\n", reply.body.len()));
                }
                for (name, value) in &reply.headers {
                    head.push_str(&format!("{name}: {value}\r\n"));
                }
                head.push_str("\r\n");
                let _ = tls.write_all(head.as_bytes()).await;
                let _ = tls.write_all(&reply.body).await;
                let _ = tls.shutdown().await;
            }
        });
        Self {
            port,
            ca_file,
            requests,
            handler,
        }
    }

    fn answer(&self, handler: impl Fn(&Request) -> Reply + Send + 'static) {
        *self.handler.lock().unwrap() = Box::new(handler);
    }

    /// The request targets seen since the last call.
    fn paths(&self) -> Vec<String> {
        let mut requests = self.requests.lock().unwrap();
        requests.drain(..).map(|request| request.path).collect()
    }

    fn feed(&self, kind: FeedKind, path: &str) -> FeedConfig {
        FeedConfig {
            name: "feed".into(),
            kind,
            url: format!("https://localhost:{}{path}", self.port),
            ca_file: Some(self.ca_file.clone()),
            ..FeedConfig::default()
        }
    }

    fn taxii(&self) -> FeedConfig {
        FeedConfig {
            collection: Some("c1".into()),
            ..self.feed(FeedKind::Taxii, "/api/")
        }
    }
}

struct Setup {
    db: StateDb,
    indicators: Arc<Indicators>,
    importer: Importer,
}

/// One feed over `db`, as after a daemon start.
async fn start(feed: FeedConfig, db: StateDb) -> Setup {
    let mut cfg = Config::default();
    cfg.domains.accept = vec!["agency.example".into()];
    cfg.feeds = vec![feed];
    let (indicators, mut importers) = open(&cfg, db.clone(), NOW).await.unwrap();
    Setup {
        db,
        indicators,
        importer: importers.remove(0),
    }
}

async fn setup(feed: FeedConfig) -> Setup {
    start(feed, StateDb::in_memory().unwrap()).await
}

impl Setup {
    fn blocks(&self, url: &str, now: i64) -> bool {
        !self.indicators.match_url(url, now).is_empty()
    }

    async fn status(&self) -> FeedStatus {
        let store = FeedStore::new(self.db.clone()).unwrap();
        store.statuses(NOW).await.unwrap().remove(0)
    }
}

fn stix(id: &str, pattern: &str, extra: Value) -> Value {
    let mut object = json!({
        "type": "indicator", "spec_version": "2.1", "id": id,
        "created": "2026-12-01T00:00:00.000Z", "modified": "2026-12-01T00:00:00.000Z",
        "pattern": pattern, "pattern_type": "stix", "valid_from": "2026-12-01T00:00:00Z",
    });
    for (key, value) in extra.as_object().unwrap() {
        object[key] = value.clone();
    }
    object
}

fn domain(id: &str, name: &str) -> Value {
    stix(id, &format!("[domain-name:value = '{name}']"), json!({}))
}

fn envelope(objects: Vec<Value>, more: Value) -> Reply {
    let mut body = more;
    if !objects.is_empty() {
        body["objects"] = objects.into();
    }
    ok(body.to_string()).header("content-type", taxii::MEDIA_TYPE)
}

fn secret(dir: &Path, name: &str, text: &str) -> Option<PathBuf> {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    Some(path)
}

/// Issue #43: a TAXII import, then a link that matches it.
#[tokio::test]
async fn feeds_taxii_import_gives_a_threat_intel_match() {
    let dir = tempfile::tempdir().unwrap();
    let hash = "ab".repeat(32);
    let file = format!("[file:hashes.'SHA-256' = '{hash}']");
    let server = Server::start(dir.path(), move |request| {
        // "partner:s3cret"
        if request.header("authorization") != Some("Basic cGFydG5lcjpzM2NyZXQ=") {
            return Reply {
                status: 401,
                ..ok("")
            };
        }
        if request.path.contains("next=p2") {
            let address = "[ipv4-addr:value = '203.0.113.9']";
            return envelope(
                vec![
                    stix("indicator--3", &file, json!({})),
                    stix("indicator--4", address, json!({ "confidence": 95 })),
                ],
                json!({ "more": false }),
            )
            .header(taxii::ADDED_LAST, "2026-12-23T02:00:00.000001Z");
        }
        envelope(
            vec![
                stix(
                    "indicator--1",
                    "[url:value = 'https://phish.example/login']",
                    json!({ "confidence": 85 }),
                ),
                stix(
                    "indicator--2",
                    "[domain-name:value = 'innocent.example' AND file:size = 7]",
                    json!({}),
                ),
            ],
            json!({ "more": true, "next": "p2" }),
        )
        .header(taxii::ADDED_LAST, "2026-12-23T01:00:00.000001Z")
    })
    .await;
    let feed = FeedConfig {
        name: "ctis".into(),
        username: Some("partner".into()),
        password_file: secret(dir.path(), "password", "s3cret\n"),
        ..server.taxii()
    };
    let gateway = setup(feed).await;
    let done = gateway.importer.import(NOW).await.unwrap();
    assert_eq!(done.indicators, 3);
    assert_eq!(done.skipped.unsupported, 1);
    assert_eq!(
        gateway
            .indicators
            .match_url("https://phish.example/login", NOW),
        [ThreatIntelMatch {
            source: "ctis".into(),
            kind: IndicatorKind::Url,
            indicator: "phish.example/login".into(),
            target: IntelTarget::Url,
            confidence: 85,
        }]
    );
    let ip = "203.0.113.9".parse().unwrap();
    assert_eq!(gateway.indicators.match_address(ip, NOW)[0].confidence, 95);
    assert_eq!(gateway.indicators.match_sha256(&hash, NOW).len(), 1);
    assert!(!gateway.blocks("https://innocent.example/", NOW));

    let accept = {
        let requests = server.requests.lock().unwrap();
        requests[0].header("accept").unwrap().to_string()
    };
    assert_eq!(accept, "application/taxii+json;version=2.1");
    assert_eq!(
        server.paths(),
        [
            "/api/collections/c1/objects/?match%5Btype%5D=indicator",
            "/api/collections/c1/objects/?match%5Btype%5D=indicator&next=p2",
        ]
    );

    // The next import asks for what was added since, also after a restart. An
    // empty envelope means nothing new.
    server.answer(|_| envelope(Vec::new(), json!({})));
    let password_file = secret(dir.path(), "password", "s3cret\n");
    let gateway = start(
        FeedConfig {
            name: "ctis".into(),
            username: Some("partner".into()),
            password_file,
            ..server.taxii()
        },
        gateway.db,
    )
    .await;
    assert!(gateway.blocks("https://phish.example/login", NOW));
    let done = gateway.importer.import(NOW + 3600).await.unwrap();
    assert_eq!(done.indicators, 3);
    assert_eq!(
        server.paths(),
        ["/api/collections/c1/objects/?match%5Btype%5D=indicator\
             &added_after=2026-12-23T02%3A00%3A00.000001Z"]
    );
}

/// Issue #43: an indicator stops matching when it expires, with no import in
/// between, and a restart does not bring it back.
#[tokio::test]
async fn feeds_expired_indicators_stop_matching() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path(), |_| {
        envelope(
            vec![
                stix(
                    "indicator--1",
                    "[domain-name:value = 'short.example']",
                    json!({ "valid_until": "2026-12-24T00:01:00Z" }),
                ),
                stix(
                    "indicator--2",
                    "[domain-name:value = 'later.example']",
                    json!({ "valid_from": "2026-12-25T00:00:00Z" }),
                ),
                domain("indicator--3", "default.example"),
            ],
            json!({}),
        )
    })
    .await;
    let feed = FeedConfig {
        lifetime_days: 2,
        ..server.taxii()
    };
    let gateway = setup(feed.clone()).await;
    gateway.importer.import(NOW).await.unwrap();
    let blocked = |now| {
        ["short", "later", "default"]
            .map(|name| gateway.blocks(&format!("http://{name}.example/"), now))
    };
    assert_eq!(blocked(NOW), [true, false, true]);
    assert_eq!(blocked(NOW + 59), [true, false, true]);
    assert_eq!(blocked(NOW + 60), [false, false, true]);
    assert_eq!(blocked(NOW + DAY), [false, true, true]);
    assert_eq!(blocked(NOW + 2 * DAY), [false, true, false]);
    assert_eq!(blocked(NOW + 3 * DAY), [false, false, false]);

    let cfg = Config {
        feeds: vec![feed],
        ..Config::default()
    };
    let (indicators, _) = open(&cfg, gateway.db.clone(), NOW + 60).await.unwrap();
    assert_eq!(indicators.count("feed", NOW + 60), 1);
    assert_eq!(indicators.count("feed", NOW), 1);
}

#[tokio::test]
async fn feeds_taxii_update_replaces_and_revocation_removes() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path(), |_| {
        envelope(
            vec![
                domain("indicator--1", "one.example"),
                domain("indicator--2", "two.example"),
                // Two indicators for one domain: revoking one is not enough.
                domain("indicator--3", "both.example"),
                domain("indicator--4", "both.example"),
            ],
            json!({}),
        )
    })
    .await;
    let gateway = setup(server.taxii()).await;
    assert_eq!(gateway.importer.import(NOW).await.unwrap().indicators, 3);
    let revoked = json!({ "revoked": true, "modified": "2026-12-24T00:00:00Z" });
    server.answer(move |_| {
        envelope(
            vec![
                stix("indicator--1", "[url:value = 'x']", revoked.clone()),
                domain("indicator--2", "moved.example"),
                stix("indicator--3", "[url:value = 'x']", revoked.clone()),
            ],
            json!({}),
        )
    });
    gateway.importer.import(NOW).await.unwrap();
    for (host, blocked) in [
        ("one", false),
        ("two", false),
        ("moved", true),
        ("both", true),
    ] {
        let url = format!("https://{host}.example/");
        assert_eq!(gateway.blocks(&url, NOW), blocked, "{host}");
    }
}

#[tokio::test]
async fn feeds_taxii_pages_without_next_continue_from_the_date_header() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path(), |request| {
        if request.path.contains("added_after=2026-12-20") {
            envelope(vec![domain("indicator--2", "two.example")], json!({}))
                .header(taxii::ADDED_LAST, "2026-12-21T00:00:00Z")
        } else {
            envelope(
                vec![domain("indicator--1", "one.example")],
                json!({ "more": true }),
            )
            .header(taxii::ADDED_LAST, "2026-12-20T00:00:00Z")
        }
    })
    .await;
    let gateway = setup(server.taxii()).await;
    assert_eq!(gateway.importer.import(NOW).await.unwrap().indicators, 2);

    // No way forward is an error, but what did arrive is used, and the next
    // import starts from the same place.
    server.paths();
    server.answer(|_| {
        envelope(
            vec![domain("indicator--3", "three.example")],
            json!({ "more": true }),
        )
    });
    assert!(gateway.importer.import(NOW).await.is_err());
    assert!(gateway.blocks("https://three.example/", NOW));
    server.answer(|_| envelope(Vec::new(), json!({ "more": true, "next": "again" })));
    assert!(gateway.importer.import(NOW).await.is_err());
    let paths = server.paths();
    assert_eq!(paths.len(), 3);
    assert!(
        paths.iter().all(|p| p.contains("added_after=2026-12-21")),
        "{paths:?}"
    );
}

#[tokio::test]
async fn feeds_keep_the_newest_indicators_past_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path(), |_| {
        let objects = (1..=5)
            .map(|n| domain(&format!("indicator--{n}"), &format!("n{n}.example")))
            .collect();
        envelope(objects, json!({}))
    })
    .await;
    let gateway = setup(FeedConfig {
        max_entries: 2,
        ..server.taxii()
    })
    .await;
    let done = gateway.importer.import(NOW).await.unwrap();
    assert_eq!((done.indicators, done.skipped.over_limit), (2, 3));
    assert!(gateway.blocks("https://n5.example/", NOW));
    assert!(!gateway.blocks("https://n1.example/", NOW));
}

/// A TLS acceptor that wants the client certificate `client`.
fn mutual_tls(dir: &Path, client: CertificateDer<'static>) -> (TlsAcceptor, PathBuf) {
    let key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let ca_file = dir.join("mutual-ca.pem");
    std::fs::write(&ca_file, key.cert.pem()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(client).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![key.cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.key_pair.serialize_der())),
        )
        .unwrap();
    (TlsAcceptor::from(Arc::new(config)), ca_file)
}

#[tokio::test]
async fn feeds_send_a_client_certificate_and_a_bearer_token() {
    let dir = tempfile::tempdir().unwrap();
    let client = rcgen::generate_simple_self_signed(vec!["gateway.example".into()]).unwrap();
    let (acceptor, ca_file) = mutual_tls(dir.path(), client.cert.der().clone());
    let server = Server::with(acceptor, ca_file, |request| {
        assert_eq!(request.header("authorization"), Some("Bearer t0ken"));
        ok("evil.example\n")
    })
    .await;
    let feed = FeedConfig {
        token_file: secret(dir.path(), "token", "t0ken\n"),
        client_cert: secret(dir.path(), "client.pem", &client.cert.pem()),
        client_key: secret(dir.path(), "client.key", &client.key_pair.serialize_pem()),
        ..server.feed(FeedKind::Plain, "/list.txt")
    };
    check_files(std::slice::from_ref(&feed)).unwrap();
    assert_eq!(
        setup(feed.clone())
            .await
            .importer
            .import(NOW)
            .await
            .unwrap()
            .indicators,
        1
    );
    let without = FeedConfig {
        client_cert: None,
        client_key: None,
        ..feed.clone()
    };
    let err = setup(without).await.importer.import(NOW).await.unwrap_err();
    assert!(matches!(err, FeedError::Transport(_)), "{err}");

    let broken = FeedConfig {
        client_key: secret(dir.path(), "client.key", "not a key"),
        ..feed
    };
    let err = check_files(&[broken]).unwrap_err();
    assert!(err.contains("client.key"), "{err}");
}

#[tokio::test]
async fn feeds_list_follows_the_publisher() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path(), |_| ok("old.example\nkept.example\n")).await;
    let gateway = setup(server.feed(FeedKind::Plain, "/list")).await;
    gateway.importer.import(NOW).await.unwrap();
    server.answer(|_| ok("kept.example\nnew.example\n"));
    gateway.importer.import(NOW + 3600).await.unwrap();
    assert!(!gateway.blocks("https://old.example/", NOW + 3600));
    assert!(gateway.blocks("https://new.example/", NOW + 3600));
    let first_seen: Vec<(String, i64)> = gateway
        .db
        .with(|conn| {
            let mut stmt =
                conn.prepare("SELECT value, first_seen FROM indicators ORDER BY value")?;
            let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .unwrap();
    assert_eq!(
        first_seen,
        [
            ("kept.example".to_string(), NOW),
            ("new.example".to_string(), NOW + 3600)
        ]
    );
}

#[tokio::test]
async fn feeds_keep_earlier_indicators_when_a_download_fails() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path(), |_| ok("evil.example\n")).await;
    let feed = FeedConfig {
        lifetime_days: 1,
        max_download_bytes: 1024,
        ..server.feed(FeedKind::Plain, "/list")
    };
    let gateway = setup(feed).await;
    gateway.importer.import(NOW).await.unwrap();
    assert_eq!(
        gateway.status().await,
        FeedStatus {
            name: "feed".into(),
            last_attempt: Some(NOW),
            last_success: Some(NOW),
            last_error: None,
            indicators: 1,
        }
    );
    type Answer = (&'static str, fn() -> Reply);
    let answers: [Answer; 7] = [
        ("500", || Reply {
            status: 500,
            ..ok("other.example\n")
        }),
        ("403", || Reply {
            status: 403,
            ..ok("other.example\n")
        }),
        ("nothing usable", || ok("")),
        ("nothing usable", || ok("# no entries today\n")),
        ("web page", || ok("<html>other.example</html>")),
        ("max_download_bytes", || ok("other.example\n".repeat(100))),
        // The connection closes before the promised length.
        ("download failed", || {
            ok("other.example\n").header("content-length", "500")
        }),
    ];
    for (needle, answer) in answers {
        server.answer(move |_| answer());
        let err = gateway.importer.import(NOW + 60).await.unwrap_err();
        assert!(err.to_string().contains(needle), "{needle}: {err}");
        assert!(gateway.blocks("https://evil.example/", NOW + 60));
        assert!(!gateway.blocks("https://other.example/", NOW + 60));
        let status = gateway.status().await;
        assert_eq!(
            (status.last_attempt, status.last_success),
            (Some(NOW + 60), Some(NOW))
        );
        assert!(status.last_error.unwrap().contains(needle));
    }
    // They still expire on time.
    assert!(!gateway.blocks("https://evil.example/", NOW + DAY));
}

#[tokio::test]
async fn feeds_only_trust_the_configured_server() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = Server::start(dir.path(), |_| ok("other.example\n")).await;
    let target = format!("https://localhost:{}/list", elsewhere.port);
    let server = Server::start(dir.path(), move |request| {
        let to = match request.path.as_str() {
            "/moved" => target.clone(),
            "/list" => "/list/".into(),
            _ => return ok("evil.example\n"),
        };
        Reply {
            status: 302,
            ..ok("")
        }
        .header("location", &to)
    })
    .await;
    let token_file = secret(dir.path(), "token", "t0ken");
    let import = |feed: FeedConfig| async move { setup(feed).await.importer.import(NOW).await };

    // Another path on the same server is fine.
    let feed = FeedConfig {
        token_file: token_file.clone(),
        ..server.feed(FeedKind::Plain, "/list")
    };
    assert_eq!(import(feed).await.unwrap().indicators, 1);

    let moved = FeedConfig {
        token_file: token_file.clone(),
        ..server.feed(FeedKind::Plain, "/moved")
    };
    let err = import(moved).await.unwrap_err().to_string();
    assert!(err.contains("redirected to another host"), "{err}");
    assert!(elsewhere.requests.lock().unwrap().is_empty());

    let untrusted = FeedConfig {
        ca_file: None,
        ..server.feed(FeedKind::Plain, "/list/")
    };
    let err = import(untrusted).await.unwrap_err();
    assert!(matches!(err, FeedError::Transport(_)), "{err}");

    // A key in the URL is not in the error, which is logged and stored.
    let keyed = FeedConfig {
        token_file,
        ca_file: None,
        ..server.feed(FeedKind::Plain, "/{token}/list")
    };
    let err = import(keyed).await.unwrap_err().to_string();
    assert!(!err.contains("t0ken"), "{err}");
}

#[tokio::test]
async fn feeds_plain_http_stays_on_the_local_network() {
    let feed = FeedConfig {
        name: "feed".into(),
        kind: FeedKind::Plain,
        // Resolves to loopback, which this gateway does not allow.
        url: "http://localhost:9/list".into(),
        ..FeedConfig::default()
    };
    let mut cfg = Config::default();
    cfg.residency.allowed_cidrs = vec!["10.0.0.0/8".into()];
    cfg.feeds = vec![feed];
    let (_, importers) = open(&cfg, StateDb::in_memory().unwrap(), NOW)
        .await
        .unwrap();
    let err = importers[0].import(NOW).await.unwrap_err().to_string();
    assert!(err.contains("must use https"), "{err}");
}

#[tokio::test]
async fn feeds_restart_applies_the_current_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path(), |_| ok("evil.example\nnew-tenant.example\n")).await;
    let feed = server.feed(FeedKind::Plain, "/list");
    let gateway = setup(feed.clone()).await;
    assert_eq!(gateway.importer.import(NOW).await.unwrap().indicators, 2);

    // A domain taken on since the import is protected at once.
    let mut cfg = Config::default();
    cfg.domains.accept = vec!["new-tenant.example".into()];
    cfg.feeds = vec![feed];
    let (indicators, _) = open(&cfg, gateway.db.clone(), NOW).await.unwrap();
    assert!(indicators
        .match_url("https://new-tenant.example/", NOW)
        .is_empty());
    assert_eq!(indicators.count("feed", NOW), 1);

    // A feed taken out of the configuration is forgotten.
    cfg.feeds[0].name = "renamed".into();
    open(&cfg, gateway.db.clone(), NOW).await.unwrap();
    let store = FeedStore::new(gateway.db.clone()).unwrap();
    assert!(store.statuses(NOW).await.unwrap().is_empty());
    let left: i64 = gateway
        .db
        .with(|conn| Ok(conn.query_row("SELECT COUNT(*) FROM indicators", [], |row| row.get(0))?))
        .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn feeds_next_import_is_counted_from_the_last_attempt() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path(), |_| ok("evil.example\n")).await;
    let gateway = setup(server.feed(FeedKind::Plain, "/list")).await;
    let due = |now| {
        let importer = &gateway.importer;
        async move { importer.next_due(now).await.as_secs() }
    };
    assert!(due(NOW).await <= 10);
    gateway.importer.import(NOW).await.unwrap();
    assert!((3600..=3960).contains(&due(NOW).await));
    assert!((1800..=2160).contains(&due(NOW + 1800).await));
    assert!(due(NOW + 7200).await <= 10);
    // A clock set back does not put it off for longer than an interval.
    assert!(due(NOW - 30 * DAY).await <= 3960);
    server.answer(|_| ok(""));
    gateway.importer.import(NOW).await.unwrap_err();
    assert!((900..=1260).contains(&due(NOW).await));
}
