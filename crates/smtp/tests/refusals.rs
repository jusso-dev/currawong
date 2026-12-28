//! Refused mail is handed on for the record that the admin UI shows.
use currawong_core::config::{Config, ListenerRole, TenantConfig};
use currawong_smtp::{
    checks::CheckStack, relay::Relay, run_session, session::SessionContext, stream::BoxIo,
};
use currawong_spool::Spool;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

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

#[tokio::test]
async fn refused_mail_is_handed_on_with_its_sender_and_recipients() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.spool.dir = dir.path().join("spool");
    cfg.domains.accept = vec!["example.test".into()];
    let (refused, mut seen) = tokio::sync::mpsc::channel(64);
    let ctx = Arc::new(SessionContext {
        spool: Arc::new(Spool::open(&cfg.spool.dir).await.unwrap()),
        cfg: Arc::new(cfg),
        tls: None,
        checks: Arc::new(CheckStack::disabled().with_refusals(refused)),
        relay: Arc::new(Relay::empty()),
        role: ListenerRole::Inbound,
    });
    let out = talk(
        &ctx,
        "EHLO mail.outside.test\r\nMAIL FROM:<>\r\nRCPT TO:<x@elsewhere.test>\r\n\
         RCPT TO:<b@example.test>\r\nRCPT TO:<c@example.test>\r\nDATA\r\nbare\nnewline\r\n",
    )
    .await;
    assert!(out.contains("554 5.5.2 message refused"), "{out}");
    let (relayed, bare) = (seen.try_recv().unwrap(), seen.try_recv().unwrap());
    assert_eq!(relayed.mail_from, "<>");
    assert_eq!(relayed.recipients, ["x@elsewhere.test"]);
    assert_eq!(relayed.helo, "mail.outside.test");
    assert_eq!(relayed.ip.to_string(), "203.0.113.15");
    assert!(relayed.reply.starts_with("550 5.7.1"), "{relayed:?}");
    assert_eq!(bare.recipients, ["b@example.test", "c@example.test"]);
    assert!(seen.try_recv().is_err());
}

/// Old printers leave out the angle brackets, and are asked about too.
#[tokio::test]
async fn a_tenants_own_device_is_named_without_angle_brackets() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.spool.dir = dir.path().join("spool");
    cfg.domains.accept = vec!["example.test".into()];
    cfg.relay.tenants = vec![TenantConfig {
        id: "agency".into(),
        trusted_cidrs: vec!["203.0.113.0/24".into()],
        domains: vec!["example.test".into()],
        ..Default::default()
    }];
    let (refused, mut seen) = tokio::sync::mpsc::channel(64);
    let database = dir.path().join("relay.sqlite");
    let ctx = Arc::new(SessionContext {
        spool: Arc::new(Spool::open(&cfg.spool.dir).await.unwrap()),
        relay: Arc::new(Relay::open(&database, &cfg.relay.tenants).unwrap()),
        cfg: Arc::new(cfg),
        tls: None,
        checks: Arc::new(CheckStack::disabled().with_refusals(refused)),
        role: ListenerRole::Inbound,
    });
    let mail = "MAIL FROM: someone@elsewhere.test\r\nRCPT TO: x@outside.test\r\n";
    let out = talk(&ctx, &format!("EHLO printer\r\n{mail}QUIT\r\n")).await;
    let mut next = || seen.try_recv().unwrap_or_else(|_| panic!("{out}"));
    let (sender, recipient) = (next(), next());
    assert_eq!(sender.tenant_id.as_deref(), Some("agency"));
    assert_eq!(sender.mail_from, "someone@elsewhere.test", "{out}");
    assert_eq!(recipient.recipients, ["x@outside.test"], "{out}");
}
