//! No route shows or changes another tenant's data. Tenant `bravo` is full
//! of data marked `BRAVO`; people of `acme` and its MSP try every route in
//! the table against it.
mod common;

use axum::http::{Method, StatusCode};
use common::{admin_with, probed, Admin, Browser};
use currawong_admin::routes;
use currawong_core::{
    config::{DomainRoute, M365Config},
    Direction, MessageId,
};
use currawong_integrations::credentials::m365_secret;
use currawong_quarantine::{ListQuery, Principal, Role};
use currawong_smtp::{
    exchange_health::{FlowHealth, HostHealth},
    relay::{RelayLogin, Senders},
};
use currawong_store::{
    AuditEntry, AuditQuery, Branding, MessageQuery, NewCertificate, NewMessage, Recipient, Scope,
    TenantKind,
};

const MARK: &str = "BRAVO";

struct World {
    admin: Admin,
    /// Bravo's ids, by the first segment of the path that takes them.
    held: String,
    user: String,
    certificate: String,
    outsiders: Vec<(&'static str, Browser)>,
}

async fn world() -> World {
    let admin = admin_with(|cfg| {
        cfg.mailboxes.m365 = vec![M365Config {
            tenant: "bravo".into(),
            directory_id: "bravo-directory".into(),
            client_id: format!("{MARK}-client"),
            client_secret_file: None,
            sync_directory: true,
            vip_group: None,
            login_url: "https://login.example".into(),
            graph_url: "https://graph.example".into(),
            ca_file: None,
        }];
    })
    .await;
    for (id, kind, parent) in [
        ("msp-a", TenantKind::Msp, None),
        ("msp-b", TenantKind::Msp, None),
        ("acme", TenantKind::Customer, Some("msp-a")),
        ("bravo", TenantKind::Customer, Some("msp-b")),
    ] {
        admin.tenant(id, kind, parent);
    }
    let store = &admin.state.store;
    store
        .tenants
        .update("bravo", &format!("{MARK} Pty Ltd"), &[], false)
        .unwrap();
    admin.message(
        "01MSGBRAVO",
        Some("bravo"),
        "ceo@bravo.example",
        &format!("{MARK} merger"),
    );
    admin.board.set_hosts(vec![HostHealth {
        tenant_id: Some("bravo".into()),
        domain: "bravo-secret.example".into(),
        checked_at: 0,
        result: probed(&format!("{MARK}-exchange"), Some("it is down")),
    }]);
    admin.board.set_flows(vec![FlowHealth {
        tenant_id: "bravo".into(),
        direction: Direction::Inbound,
        last: None,
        stalled: true,
    }]);
    store
        .messages
        .record(&NewMessage {
            id: &MessageId("01TRIALBRAVO".into()),
            tenant_id: Some("bravo"),
            direction: Direction::Inbound,
            mail_from: "sender@outside.example",
            recipients: &["ceo@bravo.example".into()],
            subject: &format!("{MARK} trial"),
            internet_message_id: "<t@outside.example>",
            verdict: "quarantine",
            reason: "malware",
            monitor: true,
            score: None,
            received_at: time::OffsetDateTime::now_utc().unix_timestamp() - 5,
        })
        .unwrap();
    let held = admin
        .hold(
            "01ARZ3NDEKTSV4RRFFQ69G5FB1",
            Some("bravo"),
            "spam",
            "ceo@bravo.example",
            &format!("{MARK} held"),
        )
        .await;
    let claim = store
        .tenants
        .add_domain("bravo", "bravo-secret.example")
        .unwrap();
    store
        .tenants
        .verify_domain(
            "bravo",
            &claim.domain,
            std::slice::from_ref(&claim.txt_value),
        )
        .unwrap();
    let route = DomainRoute {
        domain: claim.domain.clone(),
        next_hop: "mail.bravo-secret.example".into(),
        platform: None,
    };
    store
        .tenants
        .set_route("bravo", &claim.domain, &route, false)
        .unwrap();
    store
        .tenants
        .set_active("bravo", &claim.domain, true)
        .unwrap();
    let branding = Branding {
        display_name: format!("{MARK} brand"),
        ..Branding::default()
    };
    store.branding.set("bravo", &branding).unwrap();
    store
        .audit
        .append(&AuditEntry::new(
            "boss@bravo.example",
            Some("bravo"),
            "policy.update",
            &format!("{MARK}-policy"),
        ))
        .unwrap();
    store
        .recipients
        .replace("bravo", "csv", &[Recipient::new("ceo@bravo.example")])
        .unwrap();
    store
        .usage
        .roll_up(time::OffsetDateTime::now_utc())
        .unwrap();
    let login = RelayLogin {
        tenant_id: "bravo".into(),
        username: format!("{MARK}-scanner"),
        senders: Senders::Domains,
    };
    assert!(admin.state.relay.add_login(&login, "x").unwrap());
    let certificate = store
        .certificates
        .put(&NewCertificate {
            tenant_id: "bravo".into(),
            address: format!("{MARK}@partner.example"),
            pem: "x".into(),
            names: Vec::new(),
            issuer: MARK.into(),
            fingerprint: MARK.into(),
            expires_at: 0,
            added_by: "boss@bravo.example".into(),
        })
        .unwrap();
    let user = admin
        .user("boss@bravo.example", Role::TenantAdmin, Some("bravo"))
        .id;
    let root = admin.browser(admin.user("root@example.com.au", Role::PlatformAdmin, None));
    let policy = r#"{"id":"BRAVO-policy","scope":"tenant","actions":["discard"]}"#;
    let made = admin
        .call(
            Some(&root),
            Method::PUT,
            "/api/v1/policies/BRAVO-policy?tenant=bravo",
            policy,
        )
        .await;
    assert_eq!(made.status, StatusCode::NO_CONTENT, "{}", made.body);
    admin.state.publish_tenants().await.unwrap();

    let outsiders = [
        ("tenant admin", Role::TenantAdmin, "acme"),
        ("MSP admin", Role::MspAdmin, "msp-a"),
        ("tenant auditor", Role::Auditor, "acme"),
        ("MSP auditor", Role::Auditor, "msp-a"),
        ("end user", Role::EndUser, "acme"),
    ]
    .into_iter()
    .map(|(name, role, tenant)| {
        let email = format!("{}@{tenant}.example", role.as_str());
        (name, admin.browser(admin.user(&email, role, Some(tenant))))
    })
    .collect();
    World {
        admin,
        held,
        user,
        certificate: certificate.id.to_string(),
        outsiders,
    }
}

impl World {
    /// `path` with bravo's ids. A new kind of id has to be added here, so a
    /// new route cannot go unchecked.
    fn aimed(&self, path: &str) -> String {
        let trimmed = path.strip_prefix("/api/v1").unwrap_or(path);
        let id = match trimmed.split('/').nth(1).unwrap_or_default() {
            "messages" => "01MSGBRAVO",
            "quarantine" => &self.held,
            "users" => &self.user,
            "tenants" => "bravo",
            "policies" | "policy-pack" => "BRAVO-policy",
            "domains" => "bravo-secret.example",
            "smtp-logins" => "BRAVO-scanner",
            "certificates" => &self.certificate,
            "me" | "account" => "not-a-token",
            "feeds" => "nothing",
            other if !path.contains('{') => other,
            other => panic!("say which of bravo's ids {path} takes ({other})"),
        };
        path.replace("{id}", id)
            .replace("{domain}", id)
            .replace("{name}", id)
            .replace("{username}", id)
            .replace("{platform}", "m365")
    }

    /// Everything of bravo's that a write could change.
    fn snapshot(&self) -> String {
        let store = &self.admin.state.store;
        let bravo = Scope::tenant("bravo");
        let policies = currawong_policy::PolicyStore::open(
            self.admin.state.cfg.policy.database.as_ref().unwrap(),
        )
        .unwrap();
        format!(
            "{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}",
            store.certificates.list(&bravo).unwrap(),
            self.admin.state.relay.logins().unwrap(),
            store.tenants.get("bravo").unwrap(),
            store.tenants.domains(&bravo).unwrap(),
            store.branding.own("bravo").unwrap(),
            store
                .messages
                .list(&bravo, &MessageQuery::default())
                .unwrap(),
            store.audit.list(&bravo, &AuditQuery::default()).unwrap(),
            self.admin.state.users.list(&bravo).unwrap(),
            self.admin
                .state
                .quarantine
                .list(
                    &Principal::in_tenant("x", Role::TenantAdmin, Some("bravo")),
                    &ListQuery {
                        all: true,
                        ..ListQuery::default()
                    }
                )
                .unwrap(),
            policies.list(Some("bravo")).unwrap(),
            store.recipients.list(&bravo, 100).unwrap(),
            store.secrets.exists(&m365_secret("bravo")).unwrap(),
            self.admin
                .state
                .remediator
                .jobs(&bravo, None, None, 100)
                .unwrap(),
        )
    }
}

/// A body every write accepts as far as validation goes, so what stops it is
/// the tenant.
fn body(path: &str) -> String {
    let json = match path.strip_prefix("/api/v1/") {
        Some("domains") => r#"{"domain":"new.example","tenant":"bravo"}"#,
        Some("users") => {
            r#"{"email":"new@bravo.example","name":"N","role":"end_user","tenant_id":"bravo"}"#
        }
        Some("smtp-logins") => r#"{"tenant_id":"bravo","username":"new","any_sender":true}"#,
        Some("certificates") => {
            r#"{"tenant_id":"bravo","address":"new@partner.example","certificate":"x"}"#
        }
        Some("tenants") => r#"{"id":"new","name":"New","parent_id":"msp-b"}"#,
        Some("me/tokens") => r#"{"name":"t","days":1}"#,
        Some("removals") => {
            r#"{"sender":"sender@outside.example","tenant":"bravo","reason":"because"}"#
        }
        Some(path) if path.ends_with("/bypass") => r#"{"output":"","gateway_ips":"203.0.113.1"}"#,
        Some(path) if path.ends_with("/secret") => r#"{"secret":"taken"}"#,
        Some(path) if path.ends_with("/recipients") => {
            return "Address\nnew@bravo-secret.example\n".into()
        }
        Some("policy-pack") => return "[[policy]]\nid = \"x\"\nscope = \"tenant\"\n".into(),
        Some(path) if path.starts_with("policies/") => {
            r#"{"id":"BRAVO-policy","scope":"tenant","actions":["deliver"]}"#
        }
        Some(path) if path.ends_with("/branding") => {
            r##"{"display_name":"Taken","primary_colour":"#000000"}"##
        }
        Some(path) if path.ends_with("/route") => r#"{"next_hop":"evil.example"}"#,
        Some(path) if path.starts_with("users/") => r#"{"name":"Taken","disabled":true}"#,
        Some(path) if path.starts_with("tenants/") => r#"{"name":"Taken","suspended":true}"#,
        Some(_) => r#"{"reason":"because"}"#,
        None if path.ends_with("/branding") => {
            return "--b\r\nContent-Disposition: form-data; name=\"display_name\"\r\n\r\nTaken\r\n--b--\r\n".into()
        }
        None if path.ends_with("/certificates") => {
            return "--b\r\nContent-Disposition: form-data; name=\"tenant_id\"\r\n\r\nbravo\r\n--b--\r\n".into()
        }
        None if path.ends_with("/recipients") => {
            return "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"r.csv\"\r\n\r\nnew@bravo-secret.example\r\n--b--\r\n".into()
        }
        None => {
            return "confirmed=1&username=new&any_sender=1&sender=sender%40outside.example&secret=taken&gateway_ips=203.0.113.1&reason=because&name=Taken&email=new%40bravo.example&role=end_user&tenant_id=bravo\
                    &tenant=bravo&domain=new.example&id=BRAVO-policy&was=BRAVO-policy&parent_id=msp-b\
                    &platform=smtp&next_hop=evil.example&suspended=1&disabled=1&days=1\
                    &toml=id%3D%22BRAVO-policy%22%0Ascope%3D%22tenant%22\
                    &current=x&password=a+long+enough+phrase&again=a+long+enough+phrase"
                .into()
        }
    };
    json.into()
}

#[tokio::test]
async fn tenancy_no_route_shows_another_tenants_data() {
    let world = world().await;
    for (name, browser) in &world.outsiders {
        for route in routes::table()
            .into_iter()
            .filter(|route| route.method.is_safe())
        {
            let aimed = world.aimed(route.path);
            for path in [aimed.clone(), format!("{aimed}?tenant=bravo")] {
                let reply = world.admin.get(browser, &path).await;
                let what = format!("{path} as {name}: {}", reply.status);
                for secret in [MARK, "bravo-secret", "ceo@bravo", "boss@bravo"] {
                    // The page may repeat the id that was asked for.
                    let body = reply.body.replace(&aimed, "").replace("BRAVO-policy", "");
                    assert!(!body.contains(secret), "{what} shows {secret}\n{body}");
                }
                if route.path.contains('{') {
                    assert!(
                        matches!(reply.status, StatusCode::NOT_FOUND | StatusCode::FORBIDDEN),
                        "{what}"
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn tenancy_no_route_changes_another_tenants_data() {
    let world = world().await;
    let before = world.snapshot();
    for (name, browser) in &world.outsiders {
        for route in routes::table()
            .into_iter()
            .filter(|route| !route.method.is_safe())
        {
            let aimed = world.aimed(route.path);
            for path in [aimed.clone(), format!("{aimed}?tenant=bravo")] {
                // A changed password signs the browser out: use a fresh one.
                let browser = world.admin.browser(browser.user.clone());
                let reply = world
                    .admin
                    .call(
                        Some(&browser),
                        route.method.clone(),
                        &path,
                        &body(route.path),
                    )
                    .await;
                let what = format!(
                    "{} {path} as {name}: {} {}",
                    route.method, reply.status, reply.body
                );
                assert_ne!(reply.status, StatusCode::INTERNAL_SERVER_ERROR, "{what}");
                assert_eq!(world.snapshot(), before, "{what} changed bravo");
            }
        }
    }
}

#[tokio::test]
async fn tenancy_an_msp_sees_its_own_customers_only() {
    let world = world().await;
    let msp = &world
        .outsiders
        .iter()
        .find(|(name, _)| *name == "MSP admin")
        .unwrap()
        .1;
    world
        .admin
        .message("01MSGACME", Some("acme"), "sam@acme.example", "Acme order");
    let ids = |reply: common::Reply, field: &str| -> Vec<String> {
        let json = reply.json();
        let rows = json
            .get("items")
            .unwrap_or(&json)
            .as_array()
            .unwrap()
            .clone();
        rows.iter()
            .map(|row| row[field].as_str().unwrap().to_string())
            .collect()
    };
    let tenants = world.admin.get(msp, "/api/v1/tenants").await;
    assert_eq!(ids(tenants, "id"), ["acme", "msp-a"]);
    let messages = world.admin.get(msp, "/api/v1/messages").await;
    assert_eq!(ids(messages, "id"), ["01MSGACME"]);
    let one = world.admin.get(msp, "/api/v1/messages?tenant=acme").await;
    assert_eq!(ids(one, "id"), ["01MSGACME"]);
    let other = world.admin.get(msp, "/api/v1/messages?tenant=msp-b").await;
    assert_eq!(other.status, StatusCode::NOT_FOUND);
    // A new customer is theirs, and they see it at once.
    let made = world
        .admin
        .post(msp, "/api/v1/tenants", r#"{"id":"cobalt","name":"Cobalt"}"#)
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    assert_eq!(made.json()["parent_id"], "msp-a");
    assert_eq!(
        world.admin.get(msp, "/api/v1/tenants/cobalt").await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn tenancy_a_suspended_tenant_is_locked_out() {
    let world = world().await;
    let (_, tenant_admin) = &world.outsiders[0];
    assert_eq!(
        world.admin.get(tenant_admin, "/api/v1/me").await.status,
        StatusCode::OK
    );
    let tenants = &world.admin.state.store.tenants;
    tenants.update("msp-a", "MSP A", &[], true).unwrap();
    world.admin.state.publish_tenants().await.unwrap();
    let reply = world.admin.get(tenant_admin, "/api/v1/me").await;
    assert_eq!(
        reply.status,
        StatusCode::UNAUTHORIZED,
        "suspended with its MSP"
    );
}
