//! Directory sync and post-delivery removal behind a running gateway, wired
//! as the daemon wires them, against an in-process Microsoft Graph.
#[path = "../../integrations/tests/support/mod.rs"]
mod support;

use currawong_core::config::TenantConfig;
use currawong_store::{MessageQuery, Scope};
use currawong_testkit::{send_eml, spawn_gateway};
use std::time::Duration;
use support::{
    graph::{user, FakeGraph},
    guard,
    rig::malicious,
};
use tokio_util::sync::CancellationToken;

const EML: &[u8] = b"From: a@outside.test\r\nTo: sam@example.test\r\nSubject: order\r\n\
Message-ID: <order-1@outside.test>\r\n\r\nhello\r\n";

async fn until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..1000 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting until {what}");
}

#[tokio::test]
async fn a_synced_directory_validates_recipients_and_delivered_mail_is_clawed_back() {
    let dir = tempfile::tempdir().unwrap();
    let graph = FakeGraph::start(dir.path()).await;
    graph.tenant.lock().unwrap().users = vec![
        user("sam@example.test", "Sam Lee", &["s.lee@example.test"]),
        user("kim@example.test", "Kim Tran", &[]),
        user("ana@example.test", "Ana Diaz", &[]),
    ];
    let m365 = graph.config("tenant-a", dir.path());
    let gateway = spawn_gateway(|cfg| {
        cfg.recipients.validate = true;
        cfg.relay.tenants = vec![TenantConfig {
            id: "tenant-a".into(),
            domains: vec!["example.test".into()],
            trusted_cidrs: Vec::new(),
            ..Default::default()
        }];
        cfg.mailboxes.m365 = vec![m365];
    })
    .await;
    let shutdown = CancellationToken::new();
    let remediation =
        currawongd::remediation::start(&gateway.cfg, &guard(), &gateway.state, None, &shutdown)
            .unwrap();
    let synced = || {
        let status = remediation.directory.status(&Scope::All).unwrap();
        status.first().is_some_and(|s| s.succeeded_at.is_some())
    };
    until("the first sync is done", synced).await;

    let send = |to: &'static [&'static str]| send_eml(gateway.addr, "a@outside.test", to, EML);
    assert_eq!(send(&["nobody@example.test"]).await.code, 550);
    assert_eq!(send(&["S.Lee@example.test"]).await.code, 250);
    assert_eq!(
        send(&["sam@example.test", "kim@example.test"]).await.code,
        250
    );

    // Deliver as the next hop would, then change our mind.
    gateway.run_pipeline().await.unwrap();
    let query = MessageQuery {
        recipient: Some("kim@example.test".into()),
        ..MessageQuery::default()
    };
    let log = &gateway.state.messages;
    let id = log.list(&Scope::All, &query).unwrap().remove(0).id;
    for who in ["sam", "kim"] {
        let address = format!("{who}@example.test");
        log.delivery(&id, &address, "delivered", "250 OK").unwrap();
        graph.tenant.lock().unwrap().deliver(
            &format!("id-{who}"),
            "inbox",
            "<order-1@outside.test>",
        );
    }
    use currawong_core::VerdictSink;
    remediation.remediator.verdict_changed(malicious(&id)).await;
    until("both copies are gone", || {
        let tenant = graph.tenant.lock().unwrap();
        let places = tenant.places("<order-1@outside.test>");
        places.len() == 2
            && places
                .iter()
                .all(|(_, folder)| folder.starts_with("folder-"))
    })
    .await;
    until("the log says so", || {
        let rows = log.list(&Scope::All, &query).unwrap();
        rows[0].remediated_at.is_some()
    })
    .await;
    shutdown.cancel();
}
