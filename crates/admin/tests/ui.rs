//! What people meet in the web UI: errors that stay on the page, removals
//! that show what they will take, and secrets that never come back.
mod common;

use axum::http::{Method, StatusCode};
use common::{admin, admin_with, Admin, Browser};
use currawong_core::config::{DomainRoute, M365Config};
use currawong_integrations::credentials::m365_secret;
use currawong_quarantine::{ListQuery, Principal, Role};
use currawong_store::{MessageQuery, NewRefusal, Scope, TenantKind};

fn exchange(domain: &str, host: &str) -> DomainRoute {
    serde_json::from_value(serde_json::json!({
        "domain": domain, "mailbox_platform": "exchange_onprem", "exchange_version": "2019",
        "mailbox_hosts": [host], "tls_cert_name": host,
    }))
    .unwrap()
}

/// Tenant `acme` with a proved domain that delivers to Exchange.
async fn acme() -> (Admin, Browser) {
    let admin = admin().await;
    admin.tenant("acme", TenantKind::Customer, None);
    let tenants = &admin.state.store.tenants;
    let claim = tenants.add_domain("acme", "acme.example").unwrap();
    let proof = std::slice::from_ref(&claim.txt_value);
    tenants
        .verify_domain("acme", "acme.example", proof)
        .unwrap();
    let route = exchange("acme.example", "exch01.acme.example");
    tenants
        .set_route("acme", "acme.example", &route, false)
        .unwrap();
    let user = admin.user("jo@acme.example", Role::TenantAdmin, Some("acme"));
    let browser = admin.browser(user);
    (admin, browser)
}

fn accepts(admin: &Admin, domain: &str) -> bool {
    admin.state.cfg.live().accepts(domain)
}

fn next_hop(admin: &Admin, domain: &str) -> Option<String> {
    let route = admin.state.cfg.live().route_for(domain)?;
    Some(route.platform?.delivery_hosts()[0].clone())
}

#[tokio::test]
async fn ui_a_domain_is_activated_only_when_every_server_passes() {
    let (admin, jo) = acme().await;
    *admin.checks.problem.lock().unwrap() = Some("The server refused the connection.".into());
    let refused = admin
        .post(&jo, "/domains/acme.example/activate", "tenant=acme")
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    // On the domain's own page, beside the button.
    assert!(refused.body.contains("The server refused the connection."));
    assert!(refused.body.contains("Activate domain"));
    assert!(!accepts(&admin, "acme.example"));
    // A tenant set this route, so only public addresses may be probed.
    assert_eq!(
        *admin.checks.asked.lock().unwrap(),
        [("acme.example".to_string(), false)]
    );
    let shown = admin
        .post(&jo, "/domains/acme.example/check", "tenant=acme")
        .await;
    assert_eq!(shown.status, StatusCode::OK);
    assert!(shown.body.contains("exch01.acme.example"));

    *admin.checks.problem.lock().unwrap() = None;
    let done = admin
        .post(&jo, "/domains/acme.example/activate", "tenant=acme")
        .await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
    assert!(accepts(&admin, "acme.example"));
}

#[tokio::test]
async fn ui_an_active_domain_moves_to_new_servers_without_an_outage() {
    let (admin, jo) = acme().await;
    let path = "/api/v1/domains/acme.example";
    let on = admin.post(&jo, &format!("{path}/activate"), "").await;
    assert_eq!(on.status, StatusCode::OK, "{}", on.body);
    let mut route = serde_json::to_value(exchange("acme.example", "exch02.acme.example")).unwrap();
    route.as_object_mut().unwrap().remove("domain");
    let put = |route: String| {
        let (admin, jo, path) = (&admin, &jo, format!("{path}/route"));
        async move { admin.call(Some(jo), Method::PUT, &path, &route).await }
    };
    *admin.checks.problem.lock().unwrap() = Some("It is down.".into());
    let refused = put(route.to_string()).await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert!(refused.body.contains("Nothing was changed. It is down."));
    assert!(accepts(&admin, "acme.example"));
    let old = Some("exch01.acme.example".to_string());
    assert_eq!(next_hop(&admin, "acme.example"), old);

    *admin.checks.problem.lock().unwrap() = None;
    let moved = put(route.to_string()).await;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.body);
    assert_eq!(moved.json()["active"], true);
    assert!(accepts(&admin, "acme.example"));
    let new = Some("exch02.acme.example".to_string());
    assert_eq!(next_hop(&admin, "acme.example"), new);
}

#[tokio::test]
async fn ui_a_removal_shows_what_it_will_take_before_it_does() {
    let (admin, jo) = acme().await;
    admin.state.publish_tenants().await.unwrap();
    admin.message("M1", Some("acme"), "sam@acme.example", "Your invoice");
    admin.message("M2", Some("acme"), "kim@acme.example", "Your invoice");
    let verdicts = || -> Vec<String> {
        let log = &admin.state.store.messages;
        let rows = log.list(&Scope::All, &MessageQuery::default()).unwrap();
        rows.into_iter().map(|row| row.verdict).collect()
    };
    let form = "subject=invoice&recipient=&tenant=acme";
    let preview = admin.post(&jo, "/removals", form).await;
    assert_eq!(preview.status, StatusCode::OK);
    assert!(preview.body.contains("2 messages found for acme name"));
    assert!(preview.body.contains("sam@acme.example"));
    assert_eq!(verdicts(), ["deliver", "deliver"]);
    // Everything, and nothing at all, are answered on the form.
    let all = admin.post(&jo, "/removals", "subject=+&tenant=acme").await;
    assert_eq!(all.status, StatusCode::BAD_REQUEST);
    assert!(all.body.contains("Find matching mail"));
    let none = admin.post(&jo, "/removals", "subject=zebra").await;
    assert!(none.body.contains("No copy to remove was found."));

    let bare = admin
        .post(&jo, "/removals", &format!("{form}&confirmed=1"))
        .await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST, "no reason was given");
    let done = admin
        .post(
            &jo,
            "/removals",
            &format!("{form}&confirmed=1&reason=phish"),
        )
        .await;
    assert!(done.body.contains("Removing 2 delivered copies."));
    assert_eq!(verdicts(), ["quarantine", "quarantine"]);
    // Condemned is not the same as gone.
    let list = admin.get(&jo, "/messages").await;
    assert_eq!(list.body.matches("Still in mailbox").count(), 2);
    let page = admin.get(&jo, "/messages/M1").await;
    assert!(page.body.contains("Removal waiting"), "{}", page.body);
}

#[tokio::test]
async fn ui_a_secret_goes_in_and_never_comes_out() {
    let admin = admin_with(|cfg| {
        cfg.mailboxes.m365 = vec![M365Config {
            tenant: "acme".into(),
            directory_id: "acme.example".into(),
            client_id: "an-app".into(),
            client_secret_file: None,
            sync_directory: true,
            vip_group: None,
            login_url: "https://login.example".into(),
            graph_url: "https://graph.example".into(),
            ca_file: None,
        }];
    })
    .await;
    admin.tenant("acme", TenantKind::Customer, None);
    let jo = admin.browser(admin.user("jo@acme.example", Role::TenantAdmin, Some("acme")));
    let page = admin.get(&jo, "/tenants/acme").await;
    assert!(page.body.contains("Secret needed"));
    let path = "/api/v1/tenants/acme/mailboxes/m365/secret";
    let saved = admin
        .call(
            Some(&jo),
            Method::PUT,
            path,
            r#"{"secret":"not-a-real-secret "}"#,
        )
        .await;
    assert_eq!(saved.status, StatusCode::NO_CONTENT, "{}", saved.body);
    let store = &admin.state.store;
    let sealed = store.secrets.get(&m365_secret("acme")).unwrap().unwrap();
    assert_eq!(sealed.as_slice(), b"not-a-real-secret");
    for path in [
        "/tenants/acme",
        "/api/v1/tenants/acme/mailboxes",
        "/audit",
        "/api/v1/audit",
    ] {
        let reply = admin.get(&jo, path).await;
        assert_eq!(reply.status, StatusCode::OK, "{path}");
        assert!(!reply.body.contains("not-a-real-secret"), "{path}");
    }
    // Only for a platform the configuration has.
    let other = path.replace("m365", "exchange_ews");
    let missing = admin
        .call(Some(&jo), Method::PUT, &other, r#"{"secret":"x"}"#)
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn ui_recipients_are_imported_for_the_tenants_own_domains() {
    let (admin, jo) = acme().await;
    let file = "PrimarySmtpAddress,DisplayName\nsam@acme.example,Sam\nlee@elsewhere.example,Lee\n";
    let form = format!(
        "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"r.csv\"\r\n\r\n{file}\r\n--b--\r\n"
    );
    let done = admin.post(&jo, "/tenants/acme/recipients", &form).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert!(done.body.contains("elsewhere.example: 1"), "{}", done.body);
    let known = admin.state.store.recipients.list(&Scope::All, 10).unwrap();
    assert_eq!(known.len(), 1);
    assert_eq!(known[0].address, "sam@acme.example");
}

#[tokio::test]
async fn ui_connector_scripts_put_dns_after_activation() {
    let admin = admin_with(|cfg| {
        cfg.gateway.hostname = "gw.currawong.example".into();
        cfg.gateway.addresses = vec!["203.0.113.10".parse().unwrap()];
        cfg.domains.routes = vec![exchange("acme.example", "exch01.acme.example")];
        cfg.domains.accept = vec!["acme.example".into()];
    })
    .await;
    let root = admin.browser(admin.user("root@example.com.au", Role::PlatformAdmin, None));
    let setup = admin.get(&root, "/api/v1/domains/acme.example/setup").await;
    assert_eq!(setup.status, StatusCode::OK, "{}", setup.body);
    let scripts = setup.json()["scripts"].as_array().unwrap().clone();
    let ids: Vec<&str> = scripts.iter().map(|s| s["id"].as_str().unwrap()).collect();
    assert_eq!(
        ids,
        [
            "receive",
            "send",
            "transport",
            "dns",
            "rollback",
            "rollback-removal"
        ]
    );
    assert!(scripts[0]["text"]
        .as_str()
        .unwrap()
        .contains("203.0.113.10"));
    let form = admin.get(&root, "/domains/acme.example/setup").await;
    assert!(form.body.contains("value=\"203.0.113.10\""));
    let page = admin
        .get(
            &root,
            "/domains/acme.example/setup?gateway_ips=203.0.113.10",
        )
        .await;
    let at = |text: &str| page.body.find(text).unwrap_or_else(|| panic!("no {text}"));
    assert!(at("activate the domain") < at("DNS changes"));
    assert!(!page.body.contains("ApplicationImpersonation"));
    assert!(page.body.contains("Stop Currawong removing"));
    // Removing delivered mail is a separate step, after mail flows.
    let asked = "gateway_ips=203.0.113.10&removal_account=svc-currawong";
    let page = admin
        .get(&root, &format!("/domains/acme.example/setup?{asked}"))
        .await;
    let at = |text: &str| page.body.find(text).unwrap_or_else(|| panic!("no {text}"));
    assert!(at("DNS changes") < at("Let Currawong remove delivered mail"));
    assert!(at("If you need to go back") < at("Stop Currawong removing delivered mail"));
    assert!(page.body.contains("-Role ApplicationImpersonation -User"));
    let typo = admin
        .get(
            &root,
            "/domains/acme.example/setup?gateway_ips=203.0.113.10&removal_account=ACME%5Csvc",
        )
        .await;
    assert!(
        typo.body.contains("cannot be &#34;ACME\\svc&#34;"),
        "{}",
        typo.body
    );
    // A typo is explained on the form.
    let typo = admin
        .get(&root, "/domains/acme.example/setup?gateway_ips=203.0.113")
        .await;
    assert!(typo.body.contains("is not an IP address"));
    let pasted = "output=Count%2CName%0A3%2C198.51.100.7&gateway_ips=203.0.113.10";
    let found = admin
        .post(&root, "/domains/acme.example/bypass", pasted)
        .await;
    assert!(found.body.contains("went around Currawong"));
    assert!(found.body.contains("198.51.100.7"));
}

#[tokio::test]
async fn ui_suspicious_mail_is_reviewed_before_it_is_released() {
    let (admin, jo) = acme().await;
    for (n, queue) in ["spam", "bec"].into_iter().enumerate() {
        let id = format!("01ARZ3NDEKTSV4RRFFQ69G5FA{n}");
        admin
            .hold(&id, Some("acme"), queue, "sam@acme.example", queue)
            .await;
    }
    let list = admin.get(&jo, "/quarantine").await;
    assert_eq!(list.body.matches("/release\"").count(), 1, "spam only");
    assert!(list.body.contains(">Review<"));
    assert!(list.body.contains("Impersonation"));
    // Sam is told that there is more than they can see.
    let sam = admin.browser(admin.user("sam@acme.example", Role::EndUser, Some("acme")));
    let mine = admin.get(&sam, "/quarantine").await;
    assert!(!mine.body.contains("Impersonation"));
    let principal = Principal::in_tenant("sam@acme.example", Role::EndUser, Some("acme"));
    let held = admin
        .state
        .quarantine
        .list(&principal, &ListQuery::default());
    let id = held.unwrap().items[0].id.clone();
    let deleted = admin
        .post(&sam, &format!("/quarantine/{id}/delete"), "")
        .await;
    assert_eq!(deleted.status, StatusCode::SEE_OTHER);
    let empty = admin.get(&sam, "/quarantine").await;
    assert!(empty
        .body
        .contains("only be released by your administrator"));
}

#[tokio::test]
async fn ui_a_policy_that_can_never_match_says_so() {
    let (admin, jo) = acme().await;
    admin.tenant("other", TenantKind::Customer, None);
    let database = admin.state.cfg.policy.database.as_ref().unwrap();
    let mut store = currawong_policy::PolicyStore::open(database).unwrap();
    // Another tenant's group of the same name is no help, and stays unseen.
    store
        .set_group(Some("other"), "vips", &["boss@other.example".into()])
        .unwrap();
    let typed = r#"{"id":"hold-vips","scope":{"group":"vips"},
        "conditions":[{"flag":"malwre"}],"actions":[{"quarantine":"policy"}]}"#;
    let fine = r#"{"id":"hold-malware","scope":"tenant",
        "conditions":[{"flag":"malware"}],"actions":[{"quarantine":"malware"}]}"#;
    for (id, policy) in [("hold-vips", typed), ("hold-malware", fine)] {
        let path = format!("/api/v1/policies/{id}");
        let saved = admin.call(Some(&jo), Method::PUT, &path, policy).await;
        assert_eq!(saved.status, StatusCode::NO_CONTENT, "{}", saved.body);
    }
    let list = admin.get(&jo, "/policies").await;
    let page = admin.get(&jo, "/policies/edit?id=hold-vips").await;
    for shown in [&list, &page] {
        assert_eq!(shown.status, StatusCode::OK);
        assert!(shown.body.contains("malwre"), "{}", shown.body);
        assert!(shown.body.contains("is not defined"), "{}", shown.body);
        assert!(!shown.body.contains("other.example"));
    }
    assert_eq!(list.body.matches("check the spelling").count(), 2);
    assert_eq!(list.body.matches("Needs attention").count(), 1);
    assert!(page.body.contains("policy-warnings"));
    let page = admin.get(&jo, "/policies/edit?id=hold-malware").await;
    assert!(!page.body.contains("policy-warnings"), "{}", page.body);

    // Once the group is there, only the misspelt flag is left.
    store
        .set_group(Some("acme"), "vips", &["boss@acme.example".into()])
        .unwrap();
    let list = admin.get(&jo, "/policies").await;
    assert_eq!(list.body.matches("check the spelling").count(), 1);
}

/// An expiring certificate or old signatures concern whoever runs the gateway,
/// and nobody else can do anything about them.
#[tokio::test]
async fn ui_the_gateways_own_health_is_for_those_who_run_it() {
    let (admin, jo) = acme().await;
    let root = admin.browser(admin.user("root@example.com.au", Role::PlatformAdmin, None));
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    currawong_core::vitals::update(|seen| {
        seen.clamd = Some(currawong_core::vitals::Clamd {
            answers: Some(false),
            signatures_built_at: Some(now - 86_400),
            takes_largest: None,
        });
        seen.queue = Some(currawong_core::vitals::Queue {
            counted_at: now,
            waiting: 1300,
            oldest_secs: 7300,
            oldest_new_secs: 5,
            bad_files: 0,
        });
    });
    let problem = "ClamAV is not answering, so mail is waiting to be scanned";
    let health = admin.get(&root, "/health").await.body;
    for part in [
        "This gateway",
        problem,
        "Check that clamd is running.",
        "1,300 messages, the oldest for 2 hours",
    ] {
        assert!(health.contains(part), "{part} in {health}");
    }
    let home = admin.get(&root, "/").await.body;
    assert!(home.contains(problem), "{home}");
    assert!(!home.contains("Check that clamd"), "{home}");
    for path in ["/health", "/"] {
        let page = admin.get(&jo, path).await.body;
        assert!(!page.contains("ClamAV"), "{path}: {page}");
    }
    let api = admin.get(&jo, "/api/v1/health").await.json();
    assert_eq!(api["gateway"], serde_json::Value::Null);
}

#[tokio::test]
async fn ui_a_message_is_taken_back_from_the_portal() {
    let admin = admin_with(|cfg| cfg.encrypt.portal.enabled = true).await;
    for tenant in ["acme", "globex"] {
        admin.tenant(tenant, TenantKind::Customer, None);
    }
    let jo = admin.browser(admin.user("jo@acme.example", Role::TenantAdmin, Some("acme")));
    let auditor = admin.browser(admin.user("ann@acme.example", Role::Auditor, Some("acme")));
    let other = admin.browser(admin.user("pat@globex.example", Role::TenantAdmin, Some("globex")));
    let portal = admin.state.portal.clone().unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp() as u64;
    let hold = |to: &str| {
        admin.message("m1", Some("acme"), to, "Payroll");
        portal
            .store("m1", to, b"secret", &Default::default(), now)
            .unwrap()
    };
    // As the gateway does before it hands the link over.
    admin.state.store.messages.copied("m1", "notice").unwrap();
    let (wrong, right) = (hold("wrong@example.net"), hold("right@example.net"));
    let code = portal.issue_code(&right, now).unwrap().code;
    portal.open_message(&right, &code, now).unwrap();
    // Not logged for this message, so not shown to anyone.
    portal
        .store("m1", "x@example.net", b"x", &Default::default(), now)
        .unwrap();

    let page = admin.get(&auditor, "/messages/m1").await;
    assert!(page.body.contains("Not opened yet"), "{}", page.body);
    assert!(page.body.contains("Opened"));
    assert!(!page.body.contains("x@example.net"));
    assert!(!page.body.contains("/messages/m1/withdraw"));
    assert!(!page.body.contains("Never opened"));
    let path = "/api/v1/messages/m1/withdraw";
    let asked = r#"{"reason":"Wrong person","recipient":"Wrong@example.net"}"#;
    let refused = admin.call(Some(&auditor), Method::POST, path, asked).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    for path in ["/messages/m1", "/api/v1/messages/m1/portal"] {
        let hidden = admin.get(&other, path).await;
        assert_eq!(hidden.status, StatusCode::NOT_FOUND, "{path}");
    }
    let refused = admin.call(Some(&other), Method::POST, path, asked).await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND);
    let silent = admin
        .post(&jo, "/messages/m1/withdraw", "recipient=*&reason=+")
        .await;
    assert!(
        silent.body.contains("ive a reason of up to"),
        "{}",
        silent.body
    );
    let nobody = admin
        .post(&jo, "/messages/m1/withdraw", "recipient=&reason=Oops")
        .await;
    assert!(nobody.body.contains("hoose whose copy"), "{}", nobody.body);
    assert!(portal.recipient(&wrong, now).is_ok());
    assert!(portal.recipient(&right, now).is_ok());

    let done = admin.call(Some(&jo), Method::POST, path, asked).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(done.json()["recipients"][0], "wrong@example.net");
    assert!(portal.recipient(&wrong, now).is_err());
    assert!(portal.recipient(&right, now).is_ok());
    let copies = admin.get(&jo, "/api/v1/messages/m1/portal").await.json();
    let states: Vec<_> = copies.as_array().unwrap().iter().collect();
    assert_eq!(states[0]["state"], "opened");
    assert_eq!(states[1]["state"], "withdrawn");
    // Whether it was read is what a privacy officer asks first.
    let page = admin.get(&jo, "/messages/m1").await;
    assert!(page.body.contains("Never opened"), "{}", page.body);
    assert!(page.body.contains("/messages/m1/withdraw"));
    let again = admin.call(Some(&jo), Method::POST, path, asked).await;
    assert_eq!(again.status, StatusCode::CONFLICT);

    let rest = admin
        .post(&jo, "/messages/m1/withdraw", "recipient=*&reason=All+of+it")
        .await;
    assert_eq!(rest.location(), "/messages/m1?done=withdrawn");
    assert!(portal.recipient(&right, now).is_err());
    let log = admin
        .state
        .store
        .audit
        .list(&Scope::All, &Default::default());
    let withdrawn: Vec<_> = log
        .unwrap()
        .into_iter()
        .filter(|row| row.entry.action == "portal.withdraw")
        .collect();
    assert_eq!(withdrawn.len(), 2);
    assert!(withdrawn[1]
        .entry
        .details
        .to_string()
        .contains("Wrong person"));
}

#[tokio::test]
async fn ui_a_locked_recipient_is_let_in_again() {
    let admin = admin_with(|cfg| cfg.encrypt.portal.enabled = true).await;
    for tenant in ["acme", "globex"] {
        admin.tenant(tenant, TenantKind::Customer, None);
    }
    let jo = admin.browser(admin.user("jo@acme.example", Role::TenantAdmin, Some("acme")));
    let other = admin.browser(admin.user("pat@globex.example", Role::TenantAdmin, Some("globex")));
    let portal = admin.state.portal.clone().unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp() as u64;
    let to = "sam@example.net";
    admin.message("m1", Some("acme"), to, "Payroll");
    admin.state.store.messages.copied("m1", "notice").unwrap();
    let token = portal
        .store("m1", to, b"secret", &Default::default(), now)
        .unwrap();
    let path = "/api/v1/messages/m1/unlock";
    let asked = r#"{"recipient":"sam@example.net"}"#;
    // Only a locked copy has anything to unlock.
    let page = admin.get(&jo, "/messages/m1").await;
    assert!(!page.body.contains("/messages/m1/unlock"));
    let early = admin.call(Some(&jo), Method::POST, path, asked).await;
    assert_eq!(early.status, StatusCode::CONFLICT);

    portal.issue_code(&token, now).unwrap();
    for _ in 0..5 {
        portal.open_message(&token, "wrong", now).unwrap_err();
    }
    assert!(portal.issue_code(&token, now + 90).is_err());
    let hidden = admin.call(Some(&other), Method::POST, path, asked).await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    let page = admin.get(&jo, "/messages/m1").await;
    assert!(page.body.contains("/messages/m1/unlock"), "{}", page.body);
    let done = admin
        .post(&jo, "/messages/m1/unlock", "recipient=sam%40example.net")
        .await;
    assert_eq!(done.location(), "/messages/m1?done=unlocked");
    let code = portal.issue_code(&token, now + 90).unwrap().code;
    assert_eq!(
        portal.open_message(&token, &code, now + 91).unwrap(),
        b"secret"
    );
    let log = admin
        .state
        .store
        .audit
        .list(&Scope::All, &Default::default());
    assert!(log
        .unwrap()
        .iter()
        .any(|row| row.entry.action == "portal.unlock" && row.entry.target == to));
}

#[tokio::test]
async fn ui_refused_mail_is_found_by_whoever_it_was_for() {
    let admin = admin().await;
    for tenant in ["acme", "globex"] {
        admin.tenant(tenant, TenantKind::Customer, None);
    }
    let jo = admin.browser(admin.user("jo@acme.example", Role::TenantAdmin, Some("acme")));
    let root = admin.browser(admin.user("root@example.com.au", Role::PlatformAdmin, None));
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let refusal = |tenant: Option<&str>, from: &str, to: &str, reply: &str, times| NewRefusal {
        tenant_id: tenant.map(str::to_string),
        ip: "192.0.2.7".into(),
        helo: "mail.outside.example".into(),
        mail_from: from.into(),
        recipient: to.into(),
        reply: reply.into(),
        times,
        first_at: now,
        last_at: now,
    };
    let (acme, globex) = (Some("acme"), Some("globex"));
    admin
        .state
        .store
        .refusals
        .record(&[
            refusal(
                acme,
                "a@supplier.example",
                "sam@acme.example",
                "550 5.1.1 <b>no</b>",
                1,
            ),
            refusal(
                acme,
                "<>",
                "sam@acme.example",
                "451 4.7.1 try again later",
                4,
            ),
            refusal(
                globex,
                "z@supplier.example",
                "pat@globex.example",
                "550 5.1.1 no",
                1,
            ),
            refusal(None, "", "", "554 5.7.1 listed", 1),
        ])
        .unwrap();
    let page = admin.get(&jo, "/refused").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    for shown in [
        "a@supplier.example",
        "&#60;b&#62;no",
        "4 times since",
        "Told to try later",
        "bounce or notice",
        "platform administrators only",
    ] {
        assert!(page.body.contains(shown), "no {shown}: {}", page.body);
    }
    assert!(!page.body.contains("globex") && !page.body.contains("5.7.1 listed"));
    // One of the two has a sender to look for.
    assert_eq!(page.body.matches("Did it arrive later?").count(), 1);
    let (_, rest) = page.body.split_once("<a href=\"/messages?").unwrap();
    let query = rest.split('"').next().unwrap().replace("&#38;", "&");
    let looked = admin.get(&jo, &format!("/messages?{query}")).await;
    assert!(looked.body.contains("No messages match"), "{}", looked.body);
    let log = &admin.state.store.messages;
    log.record(&currawong_store::NewMessage {
        id: &currawong_core::MessageId("later".into()),
        tenant_id: acme,
        direction: currawong_core::Direction::Inbound,
        mail_from: "a@supplier.example",
        recipients: &["sam@acme.example".to_string()],
        subject: "Second try",
        internet_message_id: "<2@supplier.example>",
        verdict: "deliver",
        reason: "",
        monitor: false,
        score: None,
        received_at: now + 60,
    })
    .unwrap();
    let looked = admin.get(&jo, &format!("/messages?{query}")).await;
    assert!(looked.body.contains("Second try"), "{}", looked.body);
    let one = admin
        .get(&jo, "/refused?sender=supplier.example&recipient=")
        .await;
    assert!(one.body.contains("a@supplier.example") && !one.body.contains("4 times"));
    let none = admin
        .get(&jo, "/refused?recipient=nobody%40acme.example")
        .await;
    assert!(none.body.contains("without a recipient"), "{}", none.body);
    assert!(none.body.contains("Only a platform administrator"));
    let peek = admin.get(&jo, "/refused?tenant=globex").await;
    assert!(!peek.body.contains("z@supplier.example"), "{}", peek.body);
    let all = admin.get(&root, "/refused").await;
    assert!(all.body.contains("5.7.1 listed") && all.body.contains("Sender not given"));

    let first = admin.get(&root, "/api/v1/refusals?limit=3").await.json();
    assert_eq!(first["items"].as_array().unwrap().len(), 3);
    let next = first["next"].as_str().unwrap();
    let rest = admin
        .get(&root, &format!("/api/v1/refusals?limit=3&cursor={next}"))
        .await
        .json();
    assert_eq!(rest["items"].as_array().unwrap().len(), 1);
    assert!(rest["next"].is_null());
    // The message list says where else to look.
    let empty = admin.get(&jo, "/messages?sender=nobody%40x.example").await;
    assert!(empty.body.contains("/refused"));
}

#[tokio::test]
async fn ui_dns_records_are_checked_and_explained() {
    let admin = admin_with(|cfg| {
        cfg.gateway.hostname = "gw.currawong.example".into();
        cfg.gateway.addresses = vec!["203.0.113.10".parse().unwrap()];
        cfg.domains.routes = vec![exchange("mail.acme.example", "exch01.acme.example")];
        cfg.domains.accept = vec!["mail.acme.example".into()];
    })
    .await;
    let root = admin.browser(admin.user("root@example.com.au", Role::PlatformAdmin, None));
    let page = admin.get(&root, "/domains/mail.acme.example").await;
    assert!(page.body.contains("Check the DNS records"), "{}", page.body);
    assert!(!page.body.contains("Needs fixing"));
    let put = |name: &str, text: &str| {
        let mut all = admin.dns.0.lock().unwrap();
        all.insert(name.into(), vec![text.into()]);
    };
    put(
        "mail.acme.example",
        "v=spf1 include:_spf.outside.example <b> -all",
    );
    put("_dmarc.acme.example", "v=DMARC1; p=reject; sp=none");
    let page = admin.get(&root, "/domains/mail.acme.example/records").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    for shown in [
        "old.outside.example",
        "10 gw.currawong.example.",
        "v=spf1 ip4:203.0.113.10 include:_spf.outside.example &#60;b&#62; -all",
        "does not sign",
    ] {
        assert!(page.body.contains(shown), "no {shown}: {}", page.body);
    }
    let path = "/api/v1/domains/mail.acme.example/records";
    let found = admin.get(&root, path).await.json();
    let states: Vec<_> = found["records"].as_array().unwrap().iter().collect();
    let kinds: Vec<_> = states.iter().map(|r| r["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["MX", "SPF", "DKIM", "DMARC"]);
    // The organisation's policy for its subdomains, not for itself.
    assert_eq!(states[3]["state"], "attention");
    assert!(states[3]["text"].as_str().unwrap().contains("acme.example"));
    // Somebody else's domain is not looked up for them.
    admin.tenant("globex", TenantKind::Customer, None);
    let pat = admin.browser(admin.user("pat@globex.example", Role::TenantAdmin, Some("globex")));
    let hidden = admin.get(&pat, path).await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn ui_a_signing_key_is_made_published_and_used() {
    let (admin, jo) = acme().await;
    let auditor = admin.browser(admin.user("ann@acme.example", Role::Auditor, Some("acme")));
    let page = admin.get(&jo, "/domains/acme.example/records").await;
    assert!(page.body.contains("Make a signing key"), "{}", page.body);
    let page = admin.get(&auditor, "/domains/acme.example/records").await;
    assert!(!page.body.contains("Make a signing key"));
    let refused = admin.post(&auditor, "/domains/acme.example/dkim", "").await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    let made = admin
        .post(&jo, "/domains/acme.example/dkim", "tenant=acme")
        .await;
    assert_eq!(
        made.location(),
        "/domains/acme.example/records?tenant=acme&done=key#records"
    );
    let page = admin
        .get(&jo, "/domains/acme.example/records?done=key")
        .await;
    let selector = admin.checks.keys.lock().unwrap()[0].selector.clone();
    assert!(page
        .body
        .contains(&format!("{selector}._domainkey.acme.example")));
    assert!(page.body.contains("v=DKIM1; p=acme"));
    assert!(page.body.contains("Sign with this key"));
    // One at a time, and never before DNS has it.
    let second = admin.post(&jo, "/domains/acme.example/dkim", "").await;
    assert!(
        second.body.contains("here is a new key already"),
        "{}",
        second.body
    );
    let path = format!("/domains/acme.example/dkim/{selector}/activate");
    let early = admin.post(&jo, &path, "").await;
    assert_eq!(early.status, StatusCode::CONFLICT);
    assert!(early.body.contains("DNS does not have"), "{}", early.body);
    assert_eq!(admin.checks.keys.lock().unwrap()[0].state, "pending");

    *admin.checks.published.lock().unwrap() = true;
    let api = format!("/api/v1/domains/acme.example/dkim/{selector}/activate");
    let missing = api.replace(&selector, "other");
    let missing = admin.call(Some(&jo), Method::POST, &missing, "").await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    let done = admin.call(Some(&jo), Method::POST, &api, "").await;
    assert_eq!(done.status, StatusCode::NO_CONTENT, "{}", done.body);
    let page = admin.get(&jo, "/domains/acme.example/records").await;
    assert!(page.body.contains("Make a new key"), "{}", page.body);
    let next = admin
        .call(
            Some(&jo),
            Method::POST,
            "/api/v1/domains/acme.example/dkim",
            "",
        )
        .await;
    assert_eq!(next.status, StatusCode::CREATED, "{}", next.body);
    assert_ne!(next.json()["selector"], selector.as_str());
    let gone = admin.post(&jo, "/domains/acme.example/remove", "").await;
    assert_eq!(gone.status, StatusCode::SEE_OTHER, "{}", gone.body);
    let left = admin.checks.keys.lock().unwrap().clone();
    assert!(left.iter().all(|key| key.state == "retired"), "{left:?}");
    let log = admin
        .state
        .store
        .audit
        .list(&Scope::All, &Default::default());
    let actions: Vec<_> = log
        .unwrap()
        .into_iter()
        .map(|row| row.entry.action)
        .collect();
    for action in ["dkim.create", "dkim.activate"] {
        assert!(actions.iter().any(|a| a == action), "{actions:?}");
    }
}

#[tokio::test]
async fn ui_no_key_is_made_for_a_domain_that_is_not_proved() {
    let (admin, jo) = acme().await;
    let tenants = &admin.state.store.tenants;
    tenants.add_domain("acme", "new.example").unwrap();
    let page = admin.get(&jo, "/domains/new.example/records").await;
    assert!(!page.body.contains("Make a signing key"), "{}", page.body);
    let refused = admin
        .call(
            Some(&jo),
            Method::POST,
            "/api/v1/domains/new.example/dkim",
            "",
        )
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert!(admin.checks.keys.lock().unwrap().is_empty());
}

#[tokio::test]
async fn ui_new_default_policies_are_offered_to_the_platform() {
    let (admin, jo) = acme().await;
    let root = admin.browser(admin.user("root@example.com.au", Role::PlatformAdmin, None));
    let auditor = admin.browser(admin.user("ann@example.com.au", Role::Auditor, None));
    let database = admin.state.cfg.policy.database.as_ref().unwrap();
    let mut store = currawong_policy::PolicyStore::open(database).unwrap();
    // As an earlier version filled it.
    let mut old = currawong_policy::default_pack().clone();
    old.policies
        .retain(|p| p.id != "sender-other-tenant" && p.id != "bec-warn");
    assert!(store.seed(&old).unwrap());

    let page = admin.get(&root, "/policies").await;
    for shown in [
        "Default policies you do not have",
        "sender-other-tenant",
        "allow that first",
        "it has the flag bec.display_name_spoof",
        "It acts on mail straight away",
    ] {
        assert!(page.body.contains(shown), "no {shown}: {}", page.body);
    }
    let home = admin.get(&root, "/").await;
    assert!(home
        .body
        .contains("2 default policies are waiting for your decision"));
    for who in [&jo, &auditor] {
        for path in ["/policies", "/"] {
            let page = admin.get(who, path).await;
            assert!(
                !page.body.contains("efault policies"),
                "{path}: {}",
                page.body
            );
        }
    }
    for who in [&jo, &auditor] {
        let path = "/api/v1/policy-pack/new/bec-warn";
        let refused = admin.call(Some(who), Method::POST, path, "").await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
    }
    assert!(store.get(None, "bec-warn").unwrap().is_none());

    let added = admin
        .post(&root, "/policies/new/sender-other-tenant/add", "")
        .await;
    assert_eq!(added.location(), "/policies?done=added");
    assert!(store.get(None, "sender-other-tenant").unwrap().is_some());
    let path = "/api/v1/policy-pack/new/bec-warn";
    let left_out = admin.call(Some(&root), Method::DELETE, path, "").await;
    assert_eq!(left_out.status, StatusCode::NO_CONTENT, "{}", left_out.body);
    let again = admin.call(Some(&root), Method::POST, path, "").await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.body);
    let none = admin.get(&root, "/api/v1/policy-pack/new").await;
    assert_eq!(none.body, "[]");
    let page = admin.get(&root, "/policies").await;
    assert!(!page.body.contains("you do not have"));
}

#[tokio::test]
async fn ui_a_policy_that_is_not_the_default_shows_what_differs() {
    let (admin, jo) = acme().await;
    let root = admin.browser(admin.user("root@example.com.au", Role::PlatformAdmin, None));
    let pack = currawong_policy::default_pack();
    let mut policy = pack.policies[0].clone();
    let default = policy.clone();
    let database = admin.state.cfg.policy.database.as_ref().unwrap();
    let mut store = currawong_policy::PolicyStore::open(database).unwrap();
    assert!(store.seed(pack).unwrap());
    let mark = "Different from the default";
    let edit = format!("/policies/edit?id={}", policy.id);
    let api = format!("/api/v1/policies/{}/default", policy.id);
    for path in ["/policies", &edit] {
        assert!(!admin.get(&root, path).await.body.contains(mark), "{path}");
    }
    assert_eq!(admin.get(&root, &api).await.json()["same"], true);

    // Switched off: the list says that already.
    policy.enabled = false;
    store.upsert(None, &policy).unwrap();
    assert!(!admin.get(&root, "/policies").await.body.contains(mark));
    policy.priority = 4321;
    store.upsert(None, &policy).unwrap();
    assert!(admin.get(&root, "/policies").await.body.contains(mark));
    let page = admin.get(&root, &edit).await.body;
    let take = "Replace the text below with the default";
    for shown in [mark, "State", "Off", "4321", take] {
        assert!(page.contains(shown), "no {shown}: {page}");
    }
    assert!(!page.contains("Applies to"), "{page}");
    let found = admin.get(&root, &api).await.json();
    assert_eq!(found["same"], false);
    assert_eq!(found["policy"]["priority"], default.priority);

    // In the editor only, until somebody saves it.
    let page = admin.get(&root, &format!("{edit}&default=1")).await.body;
    let text = format!("priority = {}", default.priority);
    assert!(page.contains("not saved yet") && page.contains(&text));
    // Taking the default does not switch it on.
    assert!(page.contains("enabled = false"), "{page}");
    assert_eq!(store.get(None, &policy.id).unwrap().unwrap(), policy);

    policy.priority = default.priority;
    store.upsert(None, &policy).unwrap();
    let page = admin.get(&root, &edit).await.body;
    assert!(page.contains(mark) && !page.contains(take), "{page}");

    // A tenant's policy of the same name has no default.
    let own = format!(
        r#"{{"id":"{}","scope":"tenant","actions":["deliver"]}}"#,
        policy.id
    );
    let path = format!("/api/v1/policies/{}", policy.id);
    let made = admin.call(Some(&jo), Method::PUT, &path, &own).await;
    assert_eq!(made.status, StatusCode::NO_CONTENT, "{}", made.body);
    assert!(!admin.get(&jo, &edit).await.body.contains(mark));
    assert_eq!(admin.get(&jo, &api).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn ui_a_pack_that_cannot_be_read_is_not_taken_for_the_same_policies() {
    let admin = common::admin_with(|cfg| {
        cfg.policy.pack = Some("/nowhere/pack.toml".into());
        let database = cfg.policy.database.as_ref().unwrap();
        let mut store = currawong_policy::PolicyStore::open(database).unwrap();
        store.seed(currawong_policy::default_pack()).unwrap();
    })
    .await;
    let root = admin.browser(admin.user("root@example.com.au", Role::PlatformAdmin, None));
    let id = &currawong_policy::default_pack().policies[0].id;
    for path in ["/policies".into(), format!("/policies/edit?id={id}")] {
        let page = admin.get(&root, &path).await;
        assert_eq!(page.status, StatusCode::OK);
        assert!(page.body.contains("policy pack cannot be read"), "{path}");
        assert!(!page.body.contains("/nowhere"));
    }
    let api = format!("/api/v1/policies/{id}/default");
    let reply = admin.get(&root, &api).await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn ui_a_dry_run_shows_the_mail_it_would_have_acted_on() {
    let (admin, jo) = acme().await;
    let policy = |dry: bool, queue: &str| {
        format!(
            r#"{{"id":"hold-it","scope":"tenant","dry_run":{dry},
            "conditions":[],"actions":[{{"quarantine":"{queue}"}}]}}"#
        )
    };
    let path = "/api/v1/policies/hold-it";
    let tried = policy(true, "policy");
    let saved = admin.call(Some(&jo), Method::PUT, path, &tried).await;
    assert_eq!(saved.status, StatusCode::NO_CONTENT, "{}", saved.body);
    let edit = "/policies/edit?id=hold-it";
    let page = admin.get(&jo, edit).await;
    let waits = "has not read this policy yet";
    assert!(page.body.contains(waits), "{}", page.body);

    // What the pipeline does when it has read the policy, and with mail.
    let trials = &admin.state.store.trials;
    let database = admin.state.cfg.policy.database.as_ref().unwrap();
    let store = currawong_policy::PolicyStore::open(database).unwrap();
    let saved = store.get(Some("acme"), "hold-it").unwrap().unwrap();
    let trial = currawong_store::Trial {
        owner: Some("acme".into()),
        policy: "hold-it".into(),
        version: saved.version(),
    };
    trials
        .begin(std::slice::from_ref(&trial), 1_798_000_000)
        .unwrap();
    let page = admin.get(&jo, edit).await;
    let none = "It would have acted on no mail since";
    assert!(page.body.contains(none), "{}", page.body);
    admin.message("m1", Some("acme"), "sam@acme.example", "Lunch on Friday");
    let hit = [(trial, "sam@acme.example".to_string())];
    trials.record("m1", &hit, 1_798_000_100).unwrap();
    let page = admin.get(&jo, edit).await;
    for shown in [
        "It would have acted 1 time,",
        "quarantine policy",
        "Lunch on Friday",
    ] {
        assert!(page.body.contains(shown), "no {shown}: {}", page.body);
    }
    let list = admin.get(&jo, "/policies").await;
    assert!(list.body.contains("1 match"), "{}", list.body);
    let results = format!("{path}/trial");
    let found = admin.get(&jo, &results).await.json();
    assert_eq!(found["running"], true);
    assert_eq!(found["matches"], 1);
    assert_eq!(found["examples"][0]["id"], "m1");
    // Another tenant has the very same policy, and nothing to see here.
    admin.tenant("globex", TenantKind::Customer, None);
    let pat = admin.browser(admin.user("pat@globex.example", Role::TenantAdmin, Some("globex")));
    let missing = admin.get(&pat, &results).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    admin.call(Some(&pat), Method::PUT, path, &tried).await;
    let theirs = admin.get(&pat, &results).await.json();
    assert_eq!(
        (&theirs["running"], &theirs["matches"]),
        (&true.into(), &0.into())
    );

    // It starts again when the policy is changed, and is over when it acts.
    let changed = policy(true, "spam");
    admin.call(Some(&jo), Method::PUT, path, &changed).await;
    assert_eq!(admin.get(&jo, &results).await.json()["matches"], 0);
    let live = policy(false, "spam");
    admin.call(Some(&jo), Method::PUT, path, &live).await;
    assert_eq!(admin.get(&jo, &results).await.json()["running"], false);
    let page = admin.get(&jo, edit).await;
    assert!(!page.body.contains("What it would have done"));
}

#[tokio::test]
async fn ui_the_reason_of_a_verdict_is_given_in_words() {
    let (admin, jo) = acme().await;
    for (id, reason) in [("m1", "spam-quarantine"), ("m2", "our-own-policy")] {
        let log = &admin.state.store.messages;
        log.record(&currawong_store::NewMessage {
            id: &currawong_core::MessageId(id.into()),
            tenant_id: Some("acme"),
            direction: currawong_core::Direction::Inbound,
            mail_from: "a@outside.example",
            recipients: &["sam@acme.example".to_string()],
            subject: "Offer",
            internet_message_id: "",
            verdict: "quarantine",
            reason,
            monitor: false,
            score: None,
            received_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        })
        .unwrap();
    }
    let page = admin.get(&jo, "/messages/m1").await;
    assert!(page.body.contains("It looks like spam."), "{}", page.body);
    // For whoever looks after the policies.
    assert!(page.body.contains("spam-quarantine"));
    let page = admin.get(&jo, "/messages/m2").await;
    assert!(page.body.contains("our-own-policy"), "{}", page.body);
    let list = admin.get(&jo, "/messages").await;
    assert!(list.body.contains("It looks like spam."), "{}", list.body);

    // The policy that decided, for those who may open it.
    let root = admin.browser(admin.user("root@example.com.au", Role::PlatformAdmin, None));
    let platforms = r#"href="/policies/edit?id=spam-quarantine""#;
    let own = r#"href="/policies/edit?id=our-own-policy&#38;tenant=acme""#;
    let page = admin.get(&root, "/messages/m1").await.body;
    assert!(page.contains(platforms), "{page}");
    let page = admin.get(&jo, "/messages/m1").await.body;
    assert!(!page.contains(platforms) && page.contains("A policy of the platform"));
    assert!(!admin.get(&jo, "/messages/m2").await.body.contains(own));
    let put = |id: &str| {
        let body = format!(r#"{{"id":"{id}","scope":"tenant","actions":["deliver"]}}"#);
        let (admin, jo, path) = (&admin, &jo, format!("/api/v1/policies/{id}"));
        async move {
            let made = admin.call(Some(jo), Method::PUT, &path, &body).await;
            assert_eq!(made.status, StatusCode::NO_CONTENT, "{}", made.body);
        }
    };
    put("our-own-policy").await;
    for who in [&jo, &root] {
        let page = admin.get(who, "/messages/m2").await.body;
        assert!(page.contains(own), "{page}");
    }
    // Either could have been the one.
    put("spam-quarantine").await;
    let page = admin.get(&root, "/messages/m1").await.body;
    assert!(!page.contains("/policies/edit"), "{page}");
}
