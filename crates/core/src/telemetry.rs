//! JSON logs, Prometheus metrics and the health endpoints.
use crate::config::LogConfig;
use async_trait::async_trait;
use axum::{extract::State, http::StatusCode, routing::get, Router};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tracing_subscriber::{fmt::MakeWriter, util::SubscriberInitExt, EnvFilter};

pub const SMTP_CONNECTIONS_TOTAL: &str = "currawong_smtp_connections_total";
pub const SMTP_ACTIVE_CONNECTIONS: &str = "currawong_smtp_active_connections";
pub const MESSAGES_ACCEPTED_TOTAL: &str = "currawong_messages_accepted_total";
pub const MESSAGES_REJECTED_TOTAL: &str = "currawong_messages_rejected_total";
pub const MESSAGES_VERDICT_TOTAL: &str = "currawong_messages_verdict_total";
pub const AUTH_RESULTS_TOTAL: &str = "currawong_auth_results_total";
pub const DELIVERY_OUTCOMES_TOTAL: &str = "currawong_delivery_outcomes_total";
/// SMTP AUTH attempts by `result`, one of [`LOGIN_RESULTS`].
pub const SMTP_LOGINS_TOTAL: &str = "currawong_smtp_logins_total";
pub const LOGIN_RESULTS: [&str; 4] = ["accepted", "rejected", "locked", "error"];
/// Refused mail that is in the log file only, over the limits or too fast.
pub const REFUSALS_NOT_KEPT_TOTAL: &str = "currawong_refusals_not_kept_total";
pub const SPOOL_DEPTH: &str = "currawong_spool_depth";
pub const SPOOL_OLDEST_AGE: &str = "currawong_spool_oldest_message_age_seconds";
pub const SPOOL_BAD_FILES: &str = "currawong_spool_bad_files";
pub const SPOOL_FREE_BYTES: &str = "currawong_spool_free_bytes";
/// Set when a certificate is loaded, so it is missing on a gateway without TLS.
pub const TLS_CERT_EXPIRY: &str = "currawong_tls_certificate_expiry_timestamp_seconds";
pub const SCAN_DURATION_SECONDS: &str = "currawong_scan_duration_seconds";
/// Set once clamd has said, so it is missing on a gateway without clamd.
pub const CLAMD_SIGNATURES: &str = "currawong_clamd_signatures_timestamp_seconds";
/// Messages relayed on a valid scan stamp instead of being scanned again.
pub const SCAN_SKIPPED_TOTAL: &str = "currawong_scan_skipped_total";
pub const ROUTING_LOOPS_TOTAL: &str = "currawong_routing_loops_total";
pub const JOURNAL_UNREADABLE_TOTAL: &str = "currawong_journal_unreadable_total";
pub const RESIDENCY_REPORT_FAILURES_TOTAL: &str = "currawong_residency_report_failures_total";

/// Each readiness check gets this long before `/readyz` reports it as failed.
pub const READY_TIMEOUT: Duration = Duration::from_secs(2);

#[async_trait]
pub trait ReadinessCheck: Send + Sync {
    fn name(&self) -> &'static str;
    /// A failed advisory check is named in the body and does not fail
    /// `/readyz`. For something outside the gateway that affects some of its
    /// mail: taking the whole gateway out of service would not help.
    fn advisory(&self) -> bool {
        false
    }
    async fn check(&self) -> Result<(), String>;
}

#[derive(Clone)]
struct HealthState {
    checks: Arc<Vec<Arc<dyn ReadinessCheck>>>,
    /// Caps `/readyz` evaluations in flight; extra callers get 503 at once.
    slots: Arc<tokio::sync::Semaphore>,
}

/// `/readyz` evaluations allowed at the same time.
pub const MAX_READYZ: usize = 4;

static RECORDER: OnceLock<PrometheusHandle> = OnceLock::new();

/// `RUST_LOG`, when set and valid, wins over `log.level`.
fn env_filter(cfg: &LogConfig, rust_log: Option<&str>) -> EnvFilter {
    rust_log
        .and_then(|value| EnvFilter::try_new(value).ok())
        .or_else(|| EnvFilter::try_new(&cfg.level).ok())
        .unwrap_or_else(|| EnvFilter::new("info"))
}

/// The subscriber `init_tracing` installs, writing to `writer`.
pub fn subscriber<W>(
    cfg: &LogConfig,
    rust_log: Option<&str>,
    writer: W,
) -> Box<dyn tracing::Subscriber + Send + Sync>
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    let builder = tracing_subscriber::fmt()
        .with_env_filter(env_filter(cfg, rust_log))
        .with_ansi(false)
        .with_target(true)
        .with_writer(writer);
    match cfg.format.as_str() {
        "pretty" => Box::new(builder.pretty().finish()),
        _ => Box::new(builder.json().finish()),
    }
}

pub fn init_tracing(cfg: &LogConfig) {
    let rust_log = std::env::var("RUST_LOG").ok();
    if let Err(err) = subscriber(cfg, rust_log.as_deref(), std::io::stdout).try_init() {
        eprintln!("currawongd: tracing already initialised: {err}");
    }
}

/// Start recording metrics. Call it before anything that sets one: a value set
/// earlier is lost, which matters for a gauge that is set only once.
pub fn install_metrics() {
    install_recorder();
}

fn install_recorder() -> PrometheusHandle {
    RECORDER
        .get_or_init(|| {
            let handle = PrometheusBuilder::new()
                .install_recorder()
                .expect("install prometheus recorder");
            describe_metrics();
            handle
        })
        .clone()
}

/// Describe and register every metric so `/metrics` lists them from startup,
/// before the first connection or message.
fn describe_metrics() {
    metrics::describe_counter!(
        SMTP_CONNECTIONS_TOTAL,
        "SMTP connections accepted by the gateway"
    );
    metrics::describe_gauge!(
        SMTP_ACTIVE_CONNECTIONS,
        "SMTP connections currently open across all listeners"
    );
    metrics::describe_counter!(MESSAGES_ACCEPTED_TOTAL, "Messages accepted after DATA");
    metrics::describe_counter!(MESSAGES_REJECTED_TOTAL, "Messages rejected before accept");
    metrics::describe_counter!(
        MESSAGES_VERDICT_TOTAL,
        "Evaluated messages by pipeline verdict"
    );
    metrics::describe_counter!(
        AUTH_RESULTS_TOTAL,
        "Email authentication checks by method and result"
    );
    metrics::describe_counter!(
        DELIVERY_OUTCOMES_TOTAL,
        "Per-recipient outbound delivery outcomes"
    );
    metrics::describe_counter!(SMTP_LOGINS_TOTAL, "SMTP AUTH attempts by result");
    metrics::describe_counter!(
        REFUSALS_NOT_KEPT_TOTAL,
        "Refused mail that the admin UI does not show"
    );
    metrics::describe_gauge!(SPOOL_DEPTH, "Messages waiting in the spool");
    metrics::describe_gauge!(
        SPOOL_OLDEST_AGE,
        "How long the oldest message in the spool has waited, in seconds"
    );
    metrics::describe_gauge!(
        SPOOL_BAD_FILES,
        "Files that recovery could not repair and set aside in the spool's bad directory"
    );
    metrics::describe_gauge!(
        SPOOL_FREE_BYTES,
        "Room left on the file system that holds the spool"
    );
    metrics::describe_gauge!(
        CLAMD_SIGNATURES,
        "When clamd's signature database was built, in Unix seconds"
    );
    metrics::describe_gauge!(
        TLS_CERT_EXPIRY,
        "When the gateway's own TLS certificate expires, in Unix seconds"
    );
    metrics::describe_histogram!(
        SCAN_DURATION_SECONDS,
        "Time spent scanning one message, in seconds"
    );
    metrics::describe_counter!(
        SCAN_SKIPPED_TOTAL,
        "Messages relayed on a valid scan stamp instead of being scanned again"
    );
    metrics::describe_counter!(
        ROUTING_LOOPS_TOTAL,
        "Messages refused because they were looping through the gateway"
    );
    metrics::describe_counter!(
        JOURNAL_UNREADABLE_TOTAL,
        "Journal reports whose original message could not be read"
    );
    metrics::describe_counter!(
        RESIDENCY_REPORT_FAILURES_TOTAL,
        "Signed residency reports that could not be written"
    );
    for name in [
        SMTP_CONNECTIONS_TOTAL,
        MESSAGES_ACCEPTED_TOTAL,
        MESSAGES_REJECTED_TOTAL,
        SCAN_SKIPPED_TOTAL,
        ROUTING_LOOPS_TOTAL,
        JOURNAL_UNREADABLE_TOTAL,
        RESIDENCY_REPORT_FAILURES_TOTAL,
    ] {
        metrics::counter!(name).increment(0);
    }
    for result in LOGIN_RESULTS {
        metrics::counter!(SMTP_LOGINS_TOTAL, "result" => result).increment(0);
    }
    metrics::counter!(REFUSALS_NOT_KEPT_TOTAL).increment(0);
    metrics::gauge!(SPOOL_DEPTH).increment(0.0);
    metrics::gauge!(SMTP_ACTIVE_CONNECTIONS).increment(0.0);
}

pub fn metrics_body() -> String {
    install_recorder().render()
}

pub fn router(checks: Vec<Arc<dyn ReadinessCheck>>) -> Router {
    let _ = install_recorder();
    let state = HealthState {
        checks: Arc::new(checks),
        slots: Arc::new(tokio::sync::Semaphore::new(MAX_READYZ)),
    };
    Router::new()
        .route("/metrics", get(|| async { metrics_body() }))
        .route("/healthz", get(|| async { (StatusCode::OK, "ok") }))
        .route("/readyz", get(readyz))
        .with_state(state)
}

/// Run every check at once, each under [`READY_TIMEOUT`]. The response names
/// failed checks only. Details (paths, peer errors) go to the log, not to an
/// unauthenticated caller.
async fn readyz(State(state): State<HealthState>) -> (StatusCode, String) {
    let Ok(_slot) = Arc::clone(&state.slots).try_acquire_owned() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "not ready: busy".into());
    };
    let mut set = tokio::task::JoinSet::new();
    for check in state.checks.iter() {
        let check = Arc::clone(check);
        set.spawn(async move {
            let result = tokio::time::timeout(READY_TIMEOUT, check.check()).await;
            (check.name(), check.advisory(), result)
        });
    }
    let (mut failed, mut degraded) = (Vec::new(), Vec::new());
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((_, _, Ok(Ok(())))) => {}
            Ok((name, true, _)) => {
                // Probes come every few seconds and this can last for days.
                // Whatever runs the check logs the change itself.
                tracing::debug!(check = name, "advisory readiness check failed");
                degraded.push(name);
            }
            Ok((name, false, Ok(Err(err)))) => {
                tracing::warn!(check = name, %err, "readiness check failed");
                failed.push(name);
            }
            Ok((name, false, Err(_))) => {
                tracing::warn!(check = name, "readiness check timed out");
                failed.push(name);
            }
            Err(err) => {
                tracing::warn!(%err, "readiness check panicked");
                failed.push("check");
            }
        }
    }
    failed.sort_unstable();
    degraded.sort_unstable();
    let (status, mut body) = if failed.is_empty() {
        (StatusCode::OK, "ready".to_string())
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            format!("not ready: {}", failed.join(", ")),
        )
    };
    if !degraded.is_empty() {
        body.push_str(&format!("; degraded: {}", degraded.join(", ")));
    }
    (status, body)
}

/// Bind the metrics and health server. Port `0` selects an ephemeral port.
pub fn init_metrics(addr: SocketAddr) -> std::io::Result<SocketAddr> {
    serve(addr, Vec::new())
}

pub fn serve(
    addr: SocketAddr,
    checks: Vec<Arc<dyn ReadinessCheck>>,
) -> std::io::Result<SocketAddr> {
    let app = router(checks);
    let listener = std::net::TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    let bound = listener.local_addr()?;
    let run = async move {
        let tokio_listener = match tokio::net::TcpListener::from_std(listener) {
            Ok(listener) => listener,
            Err(err) => {
                tracing::error!(%err, "observability listener failed");
                return;
            }
        };
        if let Err(err) = axum::serve(tokio_listener, app).await {
            tracing::error!(%err, "observability server stopped");
        }
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(run);
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        std::thread::spawn(move || rt.block_on(run));
    }
    Ok(bound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::{
        io::{self, Write},
        sync::{Arc, Mutex},
    };

    #[derive(Clone)]
    struct MemWriter(Arc<Mutex<Vec<u8>>>);

    impl MemWriter {
        fn new() -> Self {
            Self(Arc::new(Mutex::new(Vec::new())))
        }

        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    impl Write for MemWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(buf);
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

    fn log_cfg(format: &str, level: &str) -> LogConfig {
        LogConfig {
            format: format.into(),
            level: level.into(),
        }
    }

    #[test]
    fn json_mode_writes_one_json_object_per_line_with_the_message_span() {
        let buf = MemWriter::new();
        let sub = subscriber(&log_cfg("json", "info"), None, buf.clone());
        tracing::subscriber::with_default(sub, || {
            let span = tracing::info_span!("message", message_id = "01ARZ3NDEKTSV4RRFFQ69G5FAV");
            let _entered = span.enter();
            tracing::info!(verdict = "deliver", "evaluated");
            tracing::warn!("second line");
        });
        let text = buf.text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        for line in &lines {
            let value: Value = serde_json::from_str(line).expect("json line");
            assert_eq!(
                value["span"]["message_id"], "01ARZ3NDEKTSV4RRFFQ69G5FAV",
                "{line}"
            );
        }
        let first: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["fields"]["verdict"], "deliver");
        assert_eq!(first["level"], "INFO");
    }

    #[test]
    fn pretty_mode_is_not_json() {
        let buf = MemWriter::new();
        let sub = subscriber(&log_cfg("pretty", "info"), None, buf.clone());
        tracing::subscriber::with_default(sub, || tracing::info!("hello"));
        let text = buf.text();
        assert!(text.contains("hello"), "{text}");
        assert!(serde_json::from_str::<Value>(text.lines().next().unwrap()).is_err());
    }

    #[test]
    fn rust_log_overrides_the_configured_level() {
        let quiet = MemWriter::new();
        let sub = subscriber(&log_cfg("json", "warn"), None, quiet.clone());
        tracing::subscriber::with_default(sub, || tracing::debug!("detail"));
        assert!(quiet.text().is_empty());
        let loud = MemWriter::new();
        let sub = subscriber(&log_cfg("json", "warn"), Some("debug"), loud.clone());
        tracing::subscriber::with_default(sub, || tracing::debug!("detail"));
        assert!(loud.text().contains("detail"));
    }

    async fn get(addr: SocketAddr, path: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn metrics_and_healthz() {
        let _ = install_recorder();
        metrics::counter!(SMTP_CONNECTIONS_TOTAL).increment(1);
        let body = metrics_body();
        assert!(
            body.contains(SMTP_CONNECTIONS_TOTAL),
            "metrics render missing counter:\n{body}"
        );
        let addr = init_metrics(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let text = get(addr, "/healthz").await;
        assert!(text.contains("200"), "{text}");
        assert!(text.contains("ok"));
    }

    #[tokio::test]
    async fn serve_reports_a_bind_failure_instead_of_panicking() {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = taken.local_addr().unwrap();
        assert!(serve(addr, Vec::new()).is_err());
    }

    struct Hangs;

    #[async_trait]
    impl ReadinessCheck for Hangs {
        fn name(&self) -> &'static str {
            "hangs"
        }

        async fn check(&self) -> Result<(), String> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn readyz_work_is_capped() {
        let addr = serve(SocketAddr::from(([127, 0, 0, 1], 0)), vec![Arc::new(Hangs)]).unwrap();
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..MAX_READYZ + 2 {
            set.spawn(get(addr, "/readyz"));
        }
        let mut busy = 0;
        while let Some(text) = set.join_next().await {
            let text = text.unwrap();
            assert!(text.contains("503"), "{text}");
            busy += usize::from(text.contains("not ready: busy"));
        }
        assert!(busy >= 2, "{busy}");
    }

    struct Leaks;

    #[async_trait]
    impl ReadinessCheck for Leaks {
        fn name(&self) -> &'static str {
            "leaks"
        }

        async fn check(&self) -> Result<(), String> {
            Err("open /srv/secret-spool-path: permission denied".into())
        }
    }

    struct Advisory;

    #[async_trait]
    impl ReadinessCheck for Advisory {
        fn name(&self) -> &'static str {
            "advisory"
        }

        fn advisory(&self) -> bool {
            true
        }

        async fn check(&self) -> Result<(), String> {
            Err("mail.customer.example is down".into())
        }
    }

    #[tokio::test]
    async fn a_failed_advisory_check_is_named_and_does_not_fail_readyz() {
        let bind = SocketAddr::from(([127, 0, 0, 1], 0));
        let text = get(serve(bind, vec![Arc::new(Advisory)]).unwrap(), "/readyz").await;
        assert!(text.contains("200 OK"), "{text}");
        assert!(text.ends_with("ready; degraded: advisory"), "{text}");
        assert!(!text.contains("customer"), "{text}");
        let both: Vec<Arc<dyn ReadinessCheck>> = vec![Arc::new(Advisory), Arc::new(Leaks)];
        let text = get(serve(bind, both).unwrap(), "/readyz").await;
        assert!(text.contains("503"), "{text}");
        assert!(
            text.ends_with("not ready: leaks; degraded: advisory"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn readyz_times_out_a_hung_check_and_hides_error_details() {
        let addr = serve(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            vec![Arc::new(Hangs), Arc::new(Leaks)],
        )
        .unwrap();
        let started = std::time::Instant::now();
        let text = tokio::time::timeout(Duration::from_secs(10), get(addr, "/readyz"))
            .await
            .expect("readyz returned");
        assert!(
            started.elapsed() < READY_TIMEOUT * 3,
            "{:?}",
            started.elapsed()
        );
        assert!(text.contains("503"), "{text}");
        assert!(text.contains("not ready: hangs, leaks"), "{text}");
        assert!(!text.contains("secret-spool-path"), "{text}");
    }
}
