//! The state database behind a running gateway: recipient validation at RCPT
//! and one message log row per recipient.
use currawong_store::{MessageQuery, Recipient, Scope};
use currawong_testkit::{eicar_message, send_eml, spawn_fake_clamd, spawn_gateway};

const EML: &[u8] = b"From: a@outside.test\r\nTo: sam@example.test\r\n\
Subject: =?utf-8?Q?Caf=C3=A9?= order\r\nMessage-ID: <order-1@outside.test>\r\n\r\nhello\r\n";

#[tokio::test]
async fn unknown_recipients_are_refused_once_the_directory_covers_the_domain() {
    let gateway = spawn_gateway(|cfg| cfg.recipients.validate = true).await;
    let addr = gateway.addr;
    let send = |to: &'static str| async move { send_eml(addr, "a@outside.test", &[to], EML).await };
    // Nothing is known about the domain yet.
    assert_eq!(send("nobody@example.test").await.code, 250);
    gateway
        .state
        .recipients
        .replace("t", "csv", &[Recipient::new("sam@example.test")])
        .unwrap();
    let refused = send("nobody@example.test").await;
    assert_eq!(refused.code, 550, "{refused:?}");
    assert_eq!(send("Sam@example.test").await.code, 250);
    assert_eq!(send("postmaster@example.test").await.code, 250);
}

#[tokio::test]
async fn a_trusted_relay_is_told_about_unknown_local_recipients_too() {
    let gateway = spawn_gateway(|cfg| {
        cfg.recipients.validate = true;
        cfg.relay.tenants = vec![currawong_core::config::TenantConfig {
            id: "tenant-a".into(),
            domains: vec!["example.test".into()],
            trusted_cidrs: vec!["127.0.0.1/32".into()],
            ..Default::default()
        }];
    })
    .await;
    gateway
        .state
        .recipients
        .replace("tenant-a", "csv", &[Recipient::new("sam@example.test")])
        .unwrap();
    let addr = gateway.addr;
    let send =
        |to: &'static str| async move { send_eml(addr, "sam@example.test", &[to], EML).await.code };
    assert_eq!(send("nobody@example.test").await, 550);
    assert_eq!(send("sam@example.test").await, 250);
    // Mail to other organisations is not checked against our directory.
    assert_eq!(send("anyone@outside.test").await, 250);
}

#[tokio::test]
async fn validation_is_off_unless_configured() {
    let gateway = spawn_gateway(|_| {}).await;
    gateway
        .state
        .recipients
        .replace("t", "csv", &[Recipient::new("sam@example.test")])
        .unwrap();
    let result = send_eml(
        gateway.addr,
        "a@outside.test",
        &["nobody@example.test"],
        EML,
    )
    .await;
    assert_eq!(result.code, 250, "{result:?}");
}

#[tokio::test]
async fn every_recipient_gets_a_message_log_row_with_its_verdict() {
    let clamd = spawn_fake_clamd().await;
    let gateway = spawn_gateway(|cfg| {
        cfg.scanner.clamd.address = format!("tcp:{clamd}");
        cfg.relay.tenants = vec![currawong_core::config::TenantConfig {
            id: "tenant-a".into(),
            domains: vec!["example.test".into()],
            trusted_cidrs: Vec::new(),
            ..Default::default()
        }];
    })
    .await;
    let to = ["sam@example.test", "Kim@example.test"];
    assert!(send_eml(gateway.addr, "a@outside.test", &to, EML)
        .await
        .accepted());
    assert!(send_eml(
        gateway.addr,
        "b@outside.test",
        &["sam@example.test"],
        &eicar_message()
    )
    .await
    .accepted());
    gateway.run_pipeline().await.unwrap();
    let find = |sender: &str| {
        gateway
            .state
            .messages
            .list(
                &Scope::tenant("tenant-a"),
                &MessageQuery {
                    sender: Some(sender.into()),
                    ..MessageQuery::default()
                },
            )
            .unwrap()
    };
    let clean = find("a@outside.test");
    let mut recipients: Vec<_> = clean.iter().map(|r| r.recipient.as_str()).collect();
    recipients.sort();
    assert_eq!(recipients, ["kim@example.test", "sam@example.test"]);
    for row in &clean {
        assert_eq!(row.subject, "Café order");
        assert_eq!(row.internet_message_id, "<order-1@outside.test>");
        assert_eq!(
            (row.verdict.as_str(), row.direction.as_str()),
            ("deliver", "inbound")
        );
        assert!(!row.monitor);
    }
    let infected = find("b@outside.test");
    assert_eq!(infected.len(), 1);
    assert_eq!(infected[0].verdict, "quarantine");
    assert!(
        infected[0].reason.contains("malware"),
        "{}",
        infected[0].reason
    );
}
