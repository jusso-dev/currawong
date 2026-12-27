//! The log line for mail that is turned away. `tracing` decides once per
//! process whether a line is wanted, and tests without a subscriber say no, so
//! this has a file of its own.
use currawong_core::{
    config::{Config, ListenerRole, LogConfig},
    telemetry::subscriber,
};
use currawong_smtp::{
    checks::CheckStack, relay::Relay, run_session, session::SessionContext, stream::BoxIo,
};
use currawong_spool::Spool;
use std::{
    io::Write,
    sync::{Arc, Mutex},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Send everything at once and return all that was answered.
async fn talk(ctx: &Arc<SessionContext>, input: &str) -> String {
    let (client, server) = tokio::io::duplex(1 << 20);
    let peer = "203.0.113.15:4000".parse().unwrap();
    let (mut read, mut write) = tokio::io::split(client);
    write.write_all(input.as_bytes()).await.unwrap();
    let stop = CancellationToken::new();
    run_session(BoxIo::new(server), peer, Arc::clone(ctx), stop, None).await;
    let mut out = String::new();
    read.read_to_string(&mut out).await.unwrap();
    out
}

/// It is the only record of that mail.
#[tokio::test]
async fn refused_mail_is_logged_and_passwords_are_not() {
    let log = Log::default();
    let writer = log.clone();
    let cfg = LogConfig {
        format: "json".into(),
        level: "info".into(),
    };
    let writer = move || writer.clone();
    let _guard = tracing::subscriber::set_default(subscriber(&cfg, Some("info"), writer));

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.spool.dir = dir.path().join("spool");
    cfg.domains.accept = vec!["example.test".into()];
    let ctx = Arc::new(SessionContext {
        spool: Arc::new(Spool::open(&cfg.spool.dir).await.unwrap()),
        cfg: Arc::new(cfg),
        tls: None,
        checks: Arc::new(CheckStack::disabled()),
        relay: Arc::new(Relay::empty()),
        role: ListenerRole::Inbound,
    });
    let hello = "EHLO mail.outside.test\r\nMAIL FROM:<a@outside.test>\r\n";
    let guesses: String = (0..25)
        .map(|n| format!("RCPT TO:<user{n}@elsewhere.test>\r\n"))
        .collect();
    // A client out of step sends its password where a command belongs.
    let out = talk(&ctx, &format!("c2VjcmV0\r\n{hello}{guesses}QUIT\r\n")).await;
    assert_eq!(
        out.matches("550 5.7.1 Relaying denied").count(),
        25,
        "{out}"
    );
    let bare = "RCPT TO:<b@example.test>\r\nDATA\r\nbare\nnewline\r\n";
    let out = talk(&ctx, &format!("{hello}{bare}")).await;
    assert!(out.contains("554 5.5.2 message refused"), "{out}");

    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    let refused: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .map(|line| line["fields"].clone())
        .filter(|fields| fields["message"] == "mail refused")
        .collect();
    // Twenty for the first connection, then the one of the second.
    assert_eq!(refused.len(), 21, "{text}");
    let first = &refused[0];
    assert_eq!(first["ip"], "203.0.113.15");
    assert_eq!(first["helo"], "mail.outside.test");
    assert_eq!(first["mail_from"], "a@outside.test");
    assert_eq!(first["command"], "RCPT TO:<user0@elsewhere.test>");
    assert_eq!(first["reply"], "550 5.7.1 Relaying denied");
    assert_eq!(refused[20]["command"], "DATA");
    assert_eq!(refused[20]["first_rcpt"], "b@example.test");
    assert!(!text.contains("c2VjcmV0"), "{text}");
}
