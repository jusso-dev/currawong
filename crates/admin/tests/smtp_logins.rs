//! SMTP logins from the web UI and the API, used against the same store that
//! the SMTP listeners read.
mod common;

use axum::http::{Method, StatusCode};
use common::{admin, Admin, Browser};
use currawong_quarantine::Role;
use currawong_smtp::relay::{Login, Senders};
use currawong_store::{Scope, TenantKind};

/// Customers `acme` and `other` of an MSP, each with an active domain.
async fn world() -> (Admin, Browser, Browser) {
    let admin = admin().await;
    admin.tenant("msp", TenantKind::Msp, None);
    for id in ["acme", "other"] {
        admin.tenant(id, TenantKind::Customer, Some("msp"));
        let tenants = &admin.state.store.tenants;
        let domain = format!("{id}.example");
        let claim = tenants.add_domain(id, &domain).unwrap();
        let proof = std::slice::from_ref(&claim.txt_value);
        tenants.verify_domain(id, &domain, proof).unwrap();
        let route = serde_json::json!({ "domain": domain, "next_hop": "mail.outside.example" });
        let route = serde_json::from_value(route).unwrap();
        tenants.set_route(id, &domain, &route, false).unwrap();
        tenants.set_active(id, &domain, true).unwrap();
    }
    admin.state.publish_tenants().await.unwrap();
    let jo = admin.user("jo@acme.example", Role::TenantAdmin, Some("acme"));
    let msp = admin.user("kit@msp.example", Role::MspAdmin, Some("msp"));
    let (jo, msp) = (admin.browser(jo), admin.browser(msp));
    (admin, jo, msp)
}

async fn sign_in(admin: &Admin, username: &str, password: &str) -> Login {
    let ip = "192.0.2.1".parse().unwrap();
    let relay = &admin.state.relay;
    relay.login(ip, username.into(), password.into()).await
}

/// The password on the page that shows it once.
fn shown(body: &str) -> String {
    let (_, rest) = body.split_once(r#"id="secret">"#).expect(body);
    rest.split('<').next().unwrap().to_string()
}

#[tokio::test]
async fn smtp_logins_are_made_and_replaced_on_the_page() {
    let (admin, jo, _) = world().await;
    let form = "username=Scanner%40acme.example&send_as=office%40acme.example%2C+hr%40acme.example";
    let made = admin.post(&jo, "/smtp-logins", form).await;
    assert_eq!(made.status, StatusCode::OK, "{}", made.body);
    let first = shown(&made.body);
    let Login::Accepted(context) = sign_in(&admin, "scanner@acme.example", &first).await else {
        panic!("the login does not work");
    };
    assert_eq!(context.tenant_id, "acme");
    let addresses = [
        "scanner@acme.example",
        "hr@acme.example",
        "office@acme.example",
    ];
    assert_eq!(
        context.senders,
        Senders::Listed(addresses.map(String::from).to_vec())
    );
    let page = admin.get(&jo, "/smtp-logins").await.body;
    assert!(page.contains("office@acme.example"), "{page}");
    assert!(!page.contains(&first), "a password is shown once");

    // A mistake stays on the page, with what was typed.
    let mistake = "username=printer-2&send_as=&tenant_id=";
    let refused = admin.post(&jo, "/smtp-logins", mistake).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    for part in [
        "Say which addresses printer-2 may send from",
        r#"value="printer-2""#,
    ] {
        assert!(refused.body.contains(part), "{part} in {}", refused.body);
    }

    // Locked by somebody guessing, and opened by a new password.
    while sign_in(&admin, "scanner@acme.example", "guess").await == Login::Rejected {}
    let page = admin.get(&jo, "/smtp-logins").await.body;
    assert!(page.contains("Too many wrong passwords"), "{page}");
    let path = "/smtp-logins/scanner%40acme.example";
    let reset = admin.post(&jo, &format!("{path}/reset"), "").await;
    let second = shown(&reset.body);
    assert_ne!(first, second);
    let page = admin.get(&jo, "/smtp-logins").await.body;
    assert!(!page.contains("Too many wrong passwords"), "{page}");

    let gone = admin.post(&jo, &format!("{path}/remove"), "").await;
    assert_eq!(gone.location(), "/smtp-logins?done=removed");
    assert!(admin.state.relay.logins().unwrap().is_empty());
    let audit = admin
        .state
        .store
        .audit
        .list(&Scope::tenant("acme"), &Default::default());
    let actions: Vec<String> = audit
        .unwrap()
        .into_iter()
        .map(|row| row.entry.action)
        .collect();
    for action in ["create", "reset", "remove"] {
        let action = format!("smtp_login.{action}");
        assert!(actions.contains(&action), "{action} in {actions:?}");
    }
}

#[tokio::test]
async fn smtp_logins_stay_within_the_callers_tenants() {
    let (admin, jo, msp) = world().await;
    let api = "/api/v1/smtp-logins";
    let create = |tenant: &str, username: &str, any: bool| {
        serde_json::json!({ "tenant_id": tenant, "username": username, "any_sender": any })
            .to_string()
    };
    let made = admin
        .post(&msp, api, &create("other", "exchange", true))
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    assert_eq!(made.json()["any_sender"], true);
    // One name for the whole gateway, and no word on who has it.
    let clash = admin
        .post(&jo, api, &create("acme", "Exchange", true))
        .await;
    assert_eq!(clash.status, StatusCode::CONFLICT);
    let said = clash.body.replace("another", "");
    assert!(!said.contains("other"), "{}", clash.body);
    for (tenant, username, status) in [
        ("other", "mine", StatusCode::NOT_FOUND),
        ("acme", "jo@other.example", StatusCode::BAD_REQUEST),
        ("acme", "two words", StatusCode::BAD_REQUEST),
    ] {
        let any = tenant == "other";
        let refused = admin.post(&jo, api, &create(tenant, username, any)).await;
        assert_eq!(refused.status, status, "{username}: {}", refused.body);
    }
    assert_eq!(admin.get(&jo, api).await.json(), serde_json::json!([]));
    assert_eq!(admin.get(&msp, api).await.json()[0]["username"], "exchange");
    let theirs = format!("{api}/exchange");
    let refused = admin.call(Some(&jo), Method::DELETE, &theirs, "").await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND);

    // A tenant that is deleted leaves no login behind.
    let tenants = &admin.state.store.tenants;
    tenants.set_active("other", "other.example", false).unwrap();
    tenants.remove_domain("other", "other.example").unwrap();
    let deleted = admin
        .call(Some(&msp), Method::DELETE, "/api/v1/tenants/other", "")
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.body);
    assert!(admin.state.relay.logins().unwrap().is_empty());
}
