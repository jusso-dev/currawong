//! In-process HTTPS services standing in for Microsoft, Google and Exchange.
//! Also used by the daemon's own remediation test.
#![allow(dead_code)]
pub mod graph;
pub mod rig;

use currawong_core::{config::ResidencyConfig, ResidencyGuard};
use currawong_integrations::export::{
    self, BusOptions, Event, EventBus, EventKind, ExportError, Exporter,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;

#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    /// Decoded path segments.
    pub path: Vec<String>,
    pub query: BTreeMap<String, String>,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

impl Request {
    pub fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", String::as_str)
    }

    pub fn query(&self, name: &str) -> &str {
        self.query.get(name).map_or("", String::as_str)
    }

    pub fn segments(&self) -> Vec<&str> {
        self.path.iter().map(String::as_str).collect()
    }
}

#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: String,
}

impl Reply {
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    pub fn json(status: u16, body: serde_json::Value) -> Self {
        Self::new(status, body.to_string())
    }

    pub fn with(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }
}

pub struct Server {
    pub port: u16,
    pub ca_file: PathBuf,
    pub requests: Arc<Mutex<Vec<Request>>>,
}

impl Server {
    /// `handler` answers each request. The certificate is for `localhost`.
    pub async fn start(
        dir: &Path,
        handler: impl Fn(&Request) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let ca_file = dir.join(format!("ca-{}.pem", ulid::Ulid::new()));
        std::fs::write(&ca_file, cert.pem()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der())),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests: Arc<Mutex<Vec<Request>>> = Arc::default();
        let (seen, handler) = (Arc::clone(&requests), Arc::new(handler));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, seen, handler) =
                    (acceptor.clone(), Arc::clone(&seen), Arc::clone(&handler));
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut raw = Vec::new();
                    let request = loop {
                        let mut chunk = [0u8; 8192];
                        match tls.read(&mut chunk).await {
                            Ok(n) if n > 0 => raw.extend_from_slice(&chunk[..n]),
                            _ => return,
                        }
                        if let Some(request) = parse(&raw) {
                            break request;
                        }
                    };
                    seen.lock().unwrap().push(request.clone());
                    let reply = handler(&request);
                    let mut head = format!(
                        "HTTP/1.1 {} X\r\ncontent-length: {}\r\nconnection: close\r\n",
                        reply.status,
                        reply.body.len()
                    );
                    for (name, value) in &reply.headers {
                        head.push_str(&format!("{name}: {value}\r\n"));
                    }
                    let bytes = [head.as_bytes(), b"\r\n", reply.body.as_bytes()].concat();
                    let _ = tls.write_all(&bytes).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        Self {
            port,
            ca_file,
            requests,
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }

    pub fn count(&self, matches: impl Fn(&Request) -> bool) -> usize {
        let requests = self.requests.lock().unwrap();
        requests.iter().filter(|request| matches(request)).count()
    }
}

/// A whole request, or `None` while more has to be read.
fn parse(raw: &[u8]) -> Option<Request> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target) = (first.next()?.to_string(), first.next()?);
    let headers: BTreeMap<String, String> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let length = headers
        .get("content-length")
        .map_or(0, |v| v.parse().unwrap());
    let body = raw.get(end + 4..end + 4 + length)?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    Some(Request {
        method,
        path: path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .map(decode)
            .collect(),
        query: url::form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect(),
        headers,
        body: String::from_utf8_lossy(body).into_owned(),
    })
}

fn decode(segment: &str) -> String {
    let pair = format!("s={}", segment.replace('+', "%2B"));
    let decoded = url::form_urlencoded::parse(pair.as_bytes())
        .next()
        .unwrap()
        .1
        .into_owned();
    decoded
}

/// The default rules: loopback and `localhost` are on the premises.
pub fn guard() -> Arc<ResidencyGuard> {
    Arc::new(ResidencyGuard::from_config(&ResidencyConfig::default()).unwrap())
}

/// Everything emitted in this test process.
static EVENTS: Mutex<Vec<Event>> = Mutex::new(Vec::new());

struct Collector;

#[async_trait::async_trait]
impl Exporter for Collector {
    fn name(&self) -> &'static str {
        "collector"
    }

    async fn send(&self, batch: &[Event]) -> Result<(), ExportError> {
        EVENTS.lock().unwrap().extend_from_slice(batch);
        Ok(())
    }
}

/// Install an event bus that collects. Tests in one process share it, and it
/// needs a runtime that outlives each of them.
pub fn collect_events() {
    static READY: OnceLock<()> = OnceLock::new();
    READY.get_or_init(|| {
        let (ready, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let options = BusOptions {
                    queue_capacity: 4096,
                    batch_size: 16,
                    overflow_dir: std::env::temp_dir()
                        .join(format!("currawong-events-{}", ulid::Ulid::new())),
                    overflow_max_files: 16,
                    retry_initial: Duration::from_secs(1),
                    retry_max: Duration::from_secs(1),
                };
                let bus = EventBus::start(vec![Arc::new(Collector)], &options).unwrap();
                export::install(bus).ok().expect("first install");
                ready.send(()).unwrap();
                std::future::pending::<()>().await;
            });
        });
        wait.recv().unwrap();
    });
}

/// `(recipient, outcome, provider)` of each removal event for a message, once
/// there are `count` of them.
pub async fn removals(message_id: &str, count: usize) -> Vec<(String, String, String)> {
    for _ in 0..500 {
        let mut found: Vec<_> = EVENTS
            .lock()
            .unwrap()
            .iter()
            .filter_map(|event| match &event.kind {
                EventKind::MessageRemediated {
                    message_id: id,
                    recipient,
                    provider,
                    outcome,
                    ..
                } if id == message_id => {
                    Some((recipient.clone(), outcome.clone(), provider.clone()))
                }
                _ => None,
            })
            .collect();
        if found.len() >= count {
            found.sort();
            return found;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("fewer than {count} removal events for {message_id}");
}

/// `(from, to)` of each verdict change event for a message.
pub fn verdict_changes(message_id: &str) -> Vec<(String, String)> {
    EVENTS
        .lock()
        .unwrap()
        .iter()
        .filter_map(|event| match &event.kind {
            EventKind::VerdictChanged {
                message_id: id,
                from,
                to,
                ..
            } if id == message_id => Some((from.clone(), to.clone())),
            _ => None,
        })
        .collect()
}
