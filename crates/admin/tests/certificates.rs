//! S/MIME certificates of recipients, from the page and the API.
mod common;

use axum::http::{Method, StatusCode};
use common::{admin, Admin, Browser};
use currawong_quarantine::Role;
use currawong_store::{AuditQuery, Scope, TenantKind};

const OPS: &str = include_str!("../../../testdata/smime/ops.pem");
const SIGNING: &str = include_str!("../../../testdata/smime/ops-signing.pem");

/// Customers `acme` and `other` of an MSP, and an administrator of each.
async fn world() -> (Admin, Browser, Browser, Browser) {
    let admin = admin().await;
    admin.tenant("msp", TenantKind::Msp, None);
    for id in ["acme", "other"] {
        admin.tenant(id, TenantKind::Customer, Some("msp"));
    }
    let jo = admin.user("jo@acme.example", Role::TenantAdmin, Some("acme"));
    let sam = admin.user("sam@other.example", Role::TenantAdmin, Some("other"));
    let kit = admin.user("kit@msp.example", Role::MspAdmin, Some("msp"));
    let (jo, sam, kit) = (admin.browser(jo), admin.browser(sam), admin.browser(kit));
    (admin, jo, sam, kit)
}

fn form(fields: &[(&str, &str)], file: &str) -> String {
    let mut body = String::new();
    for (name, value) in fields {
        body +=
            &format!("--b\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n");
    }
    body + &format!(
        "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"c.pem\"\r\n\r\n{file}\r\n--b--\r\n"
    )
}

#[tokio::test]
async fn certificates_are_added_and_removed_on_the_page() {
    let (admin, jo, sam, _) = world().await;
    let store = &admin.state.store;
    let find = |tenant| {
        let found = store.certificates.find(tenant, "ops@partner.example");
        found.unwrap().is_some()
    };
    let body = form(&[("address", "Ops@Partner.example")], SIGNING);
    let refused = admin.post(&jo, "/certificates", &body).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert!(refused.body.contains("only for signing"));
    // What was typed is still there.
    assert!(refused.body.contains(r#"value="Ops@Partner.example""#));

    // Shown first, and used only once somebody has compared it.
    let body = form(&[("address", "Ops@Partner.example")], OPS);
    let check = admin.post(&jo, "/certificates", &body).await;
    assert_eq!(check.status, StatusCode::OK, "{}", check.body);
    assert!(check.body.contains("not in use yet") && !check.body.contains("Replace the"));
    assert!(!find("acme"));
    let confirm = |address: &str, more: &str| {
        let pem: String = url::form_urlencoded::byte_serialize(OPS.as_bytes()).collect();
        format!("address={address}&certificate={pem}{more}")
    };
    let body = confirm("ops%40partner.example", "");
    let added = admin.post(&jo, "/certificates/add", &body).await;
    assert_eq!(added.status, StatusCode::SEE_OTHER, "{}", added.body);
    assert!(find("acme") && !find("other"));
    let again = form(&[("address", "ops@partner.example")], OPS);
    let again = admin.post(&jo, "/certificates", &again).await;
    assert!(again.body.contains("Replace the certificate"));

    // Of somebody else: not without the box.
    let other = |more| confirm("o%27brien%40partner.example", more);
    let unsure = admin.post(&jo, "/certificates/add", &other("")).await;
    assert_eq!(unsure.status, StatusCode::BAD_REQUEST);
    assert!(unsure.body.contains("was issued to ops@partner.example"));
    let sure = admin
        .post(&jo, "/certificates/add", &other("&other_name=1"))
        .await;
    assert_eq!(sure.status, StatusCode::SEE_OTHER, "{}", sure.body);
    let list = store.certificates.list(&Scope::All).unwrap();
    assert_eq!(list[0].address, "o'brien@partner.example");
    store.certificates.remove(list[0].id).unwrap();

    let page = admin.get(&jo, "/certificates").await.body;
    for shown in ["ops@partner.example", "Example Partner CA", "SHA-256 "] {
        assert!(page.contains(shown), "{shown}");
    }
    assert!(!page.contains("Issued to"));
    let theirs = admin.get(&sam, "/certificates").await.body;
    assert!(!theirs.contains("ops@partner.example"));

    let id = store.certificates.list(&Scope::All).unwrap()[0].id;
    let path = format!("/certificates/{id}/remove");
    assert_eq!(
        admin.post(&sam, &path, "").await.status,
        StatusCode::NOT_FOUND
    );
    assert!(find("acme"));
    assert_eq!(
        admin.post(&jo, &path, "").await.status,
        StatusCode::SEE_OTHER
    );
    assert!(!find("acme"));
    let log = store
        .audit
        .list(&Scope::tenant("acme"), &AuditQuery::default())
        .unwrap();
    let actions: Vec<&str> = log.iter().map(|row| row.entry.action.as_str()).collect();
    assert!(actions.contains(&"smime.add") && actions.contains(&"smime.remove"));
}

#[tokio::test]
async fn a_certificate_of_somebody_else_needs_a_second_word() {
    let (admin, _, _, kit) = world().await;
    let ask = |tenant: Option<&str>, other_name: bool| {
        serde_json::json!({
            "tenant_id": tenant,
            "address": "boss@partner.example",
            "certificate": OPS,
            "other_name": other_name,
        })
        .to_string()
    };
    let post = |body: String| {
        let (admin, kit) = (&admin, &kit);
        async move {
            let path = "/api/v1/certificates";
            admin.call(Some(kit), Method::POST, path, &body).await
        }
    };
    let refused = post(ask(Some("acme"), false)).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.body.contains("issued to ops@partner.example"));
    let made = post(ask(Some("acme"), true)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    let made = made.json();
    assert_eq!(made["state"], "good");
    assert_eq!(made["names"][0], "ops@partner.example");
    let page = admin.get(&kit, "/certificates").await.body;
    assert!(page.contains("Issued to ops@partner.example"));

    let path = format!("/api/v1/certificates/{}", made["id"]);
    let gone = admin.call(Some(&kit), Method::DELETE, &path, "").await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT);
    let left = admin.get(&kit, "/api/v1/certificates").await.json();
    assert_eq!(left, serde_json::json!([]));
}

#[tokio::test]
async fn the_overview_warns_the_tenants_own_administrators() {
    let (admin, jo, sam, _) = world().await;
    let store = &admin.state.store;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let put = |address: &str, days: i64| {
        let new = currawong_store::NewCertificate {
            tenant_id: "acme".into(),
            address: address.into(),
            pem: "x".into(),
            names: Vec::new(),
            issuer: "CA".into(),
            fingerprint: "AB".into(),
            expires_at: now + days * 86_400,
            added_by: "jo@acme.example".into(),
        };
        store.certificates.put(&new).unwrap();
    };
    put("late@partner.example", -1);
    put("soon@partner.example", 9);
    put("sooner@partner.example", 3);
    put("fine@partner.example", 90);
    store.tenants.add_domain("acme", "acme.example").unwrap();
    currawong_core::vitals::update(|seen| {
        seen.dkim = Some(currawong_core::vitals::Dkim {
            missing: vec!["cw202612._domainkey.acme.example".into()],
            ..Default::default()
        })
    });
    let page = admin.get(&jo, "/").await.body;
    let late = "The S/MIME certificate of late@partner.example has expired";
    let soon = "2 S/MIME certificates of recipients expire within 30 days";
    let key = "DNS does not have the DKIM key that mail from acme.example is signed with";
    for said in [late, soon, key] {
        assert!(page.contains(said), "{said}\n{page}");
    }
    // Somebody else's.
    let page = admin.get(&sam, "/").await.body;
    assert!(!page.contains("S/MIME") && !page.contains("DKIM"), "{page}");

    // What is broken is not pushed out by what waits.
    for n in 0..9 {
        let domain = format!("d{n}.example");
        store.tenants.add_domain("acme", &domain).unwrap();
    }
    let page = admin.get(&jo, "/").await.body;
    assert!(page.contains(late) && page.contains(key), "{page}");
    assert!(page.contains("And 5 more"), "{page}");
}
