//! A tenant's domain over SMTP, from the moment it is typed in to the moment
//! the tenant is suspended. Nothing is restarted in between.
use currawong_core::config::DomainRoute;
use currawong_store::{MessageQuery, NewTenant, Scope, TenantKind};
use currawong_testkit::{send_eml, spawn_gateway, TestGateway};

const EML: &[u8] = b"From: a@outside.test\r\nTo: jo@acme.example\r\nSubject: hello\r\n\
Message-ID: <hello@outside.test>\r\n\r\nhello\r\n";

async fn rcpt(gateway: &TestGateway) -> u16 {
    let to = ["jo@acme.example"];
    let sent = send_eml(gateway.addr, "a@outside.test", &to, EML);
    // As the admin API does after each change.
    currawongd::admin::publish_tenants(&gateway.cfg, &gateway.state).unwrap();
    sent.await.code
}

#[tokio::test]
async fn an_unverified_domain_receives_nothing() {
    let gateway = spawn_gateway(|_| {}).await;
    let tenants = &gateway.state.tenants;
    let new = |id: &str| NewTenant {
        id: id.into(),
        parent_id: None,
        kind: TenantKind::Customer,
        name: id.into(),
        trusted_cidrs: Vec::new(),
    };
    tenants.create(&new("acme")).unwrap();
    assert_eq!(rcpt(&gateway).await, 550, "nobody's domain");
    let claim = tenants.add_domain("acme", "acme.example").unwrap();
    assert_eq!(rcpt(&gateway).await, 550, "claimed");
    let route = DomainRoute {
        domain: "acme.example".into(),
        next_hop: "mail.acme.example".into(),
        platform: None,
    };
    tenants
        .set_route("acme", "acme.example", &route, false)
        .unwrap();
    assert!(tenants.set_active("acme", "acme.example", true).is_err());
    let wrong = ["currawong-verify=guess".to_string()];
    assert!(tenants
        .verify_domain("acme", "acme.example", &wrong)
        .is_err());
    assert_eq!(rcpt(&gateway).await, 550, "routed, not verified");

    tenants
        .verify_domain("acme", "acme.example", &[claim.txt_value])
        .unwrap();
    assert_eq!(rcpt(&gateway).await, 550, "verified, not active");
    tenants.set_active("acme", "acme.example", true).unwrap();
    assert_eq!(rcpt(&gateway).await, 250);
    gateway.run_pipeline().await.unwrap();
    let log = &gateway.state.messages;
    let rows = log
        .list(&Scope::tenant("acme"), &MessageQuery::default())
        .unwrap();
    assert_eq!(rows.len(), 1, "the message is acme's");

    tenants.update("acme", "Acme", &[], true).unwrap();
    assert_eq!(rcpt(&gateway).await, 550, "suspended");
}
