//! Holes found by a security review of the admin server, one test each.
mod common;

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use common::{admin, admin_with, Admin, Browser, PASSWORD};
use currawong_admin::{
    auth::{
        totp,
        users::{NewUser, Stage},
        SESSION_COOKIE,
    },
    server::{serve_within, Limits},
};
use currawong_integrations::credentials::m365_secret;
use currawong_quarantine::Role;
use currawong_store::{AuditQuery, Recipient, Scope, TenantKind};
use std::time::{Duration, Instant};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

fn person(admin: &Admin, email: &str, role: Role, tenant: Option<&str>) -> Browser {
    admin.browser(admin.user(email, role, tenant))
}

fn with_token(token: &str, method: Method, path: &str, body: &str) -> Request<Body> {
    let kind = if body.starts_with('{') {
        "application/json"
    } else {
        "application/x-www-form-urlencoded"
    };
    Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, kind)
        .header("sec-fetch-site", "same-origin")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn login(email: &str, password: &str) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri("/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body(Body::from(format!("email={email}&password={password}")))
        .unwrap()
}

#[tokio::test]
async fn an_msps_own_tenant_administrator_cannot_make_an_auditor_of_its_customers() {
    let admin = admin().await;
    admin.tenant("msp", TenantKind::Msp, None);
    admin.tenant("acme", TenantKind::Customer, Some("msp"));
    admin.message("M1", Some("acme"), "ceo@acme.example", "Merger");
    let boss = admin.user("auditor@msp.example", Role::Auditor, Some("msp"));
    let inside = person(&admin, "it@msp.example", Role::TenantAdmin, Some("msp"));
    let make = |role: &str, email: &str| {
        format!(r#"{{"email":"{email}","name":"N","role":"{role}","tenant_id":"msp"}}"#)
    };
    let body = make("auditor", "spy@msp.example");
    let refused = admin.post(&inside, "/api/v1/users", &body).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    let path = format!("/api/v1/users/{}/reset", boss.id);
    let reset = admin.post(&inside, &path, "{}").await;
    assert_eq!(reset.status, StatusCode::FORBIDDEN);
    // Nor by turning somebody into one.
    let made = admin
        .post(
            &inside,
            "/api/v1/users",
            &make("end_user", "sam@msp.example"),
        )
        .await;
    assert_eq!(made.status, StatusCode::CREATED);
    let sam = made.json()["id"].as_str().unwrap().to_string();
    let path = format!("/api/v1/users/{sam}");
    let turned = admin
        .call(Some(&inside), Method::PATCH, &path, r#"{"role":"auditor"}"#)
        .await;
    assert_eq!(turned.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_deleted_tenants_id_and_belongings_go_to_nobody() {
    let admin = admin().await;
    admin.tenant("msp-a", TenantKind::Msp, None);
    admin.tenant("msp-b", TenantKind::Msp, None);
    admin.tenant("acme", TenantKind::Customer, Some("msp-a"));
    admin.message("M1", Some("acme"), "ceo@acme.example", "Merger");
    let store = &admin.state.store;
    store.secrets.put(&m365_secret("acme"), b"x").unwrap();
    store
        .recipients
        .replace("acme", "csv", &[Recipient::new("ceo@acme.example")])
        .unwrap();
    let a = person(&admin, "a@msp-a.example", Role::MspAdmin, Some("msp-a"));
    let b = person(&admin, "b@msp-b.example", Role::MspAdmin, Some("msp-b"));
    let policy = r#"{"id":"p","scope":"tenant","actions":["discard"]}"#;
    let path = "/api/v1/policies/p?tenant=acme";
    let saved = admin.call(Some(&a), Method::PUT, path, policy).await;
    assert_eq!(saved.status, StatusCode::NO_CONTENT, "{}", saved.body);
    let gone = admin
        .call(Some(&a), Method::DELETE, "/api/v1/tenants/acme", "")
        .await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT, "{}", gone.body);
    assert!(!store.secrets.exists(&m365_secret("acme")).unwrap());
    assert!(store.recipients.list(&Scope::All, 10).unwrap().is_empty());
    let database = admin.state.cfg.policy.database.as_ref().unwrap();
    let policies = currawong_policy::PolicyStore::open(database).unwrap();
    assert!(policies.list(Some("acme")).unwrap().is_empty());

    let new = r#"{"id":"acme","name":"Mine now"}"#;
    let taken = admin.post(&b, "/api/v1/tenants", new).await;
    assert_eq!(taken.status, StatusCode::CONFLICT);
    let other = r#"{"id":"msp-a","name":"Mine now"}"#;
    let used = admin.post(&b, "/api/v1/tenants", other).await;
    assert_eq!(
        taken.body.replace("acme", "X"),
        used.body.replace("msp-a", "X"),
        "one in use and one that was sound the same"
    );
    let messages = admin.get(&b, "/api/v1/messages").await;
    assert!(!messages.body.contains("Merger"));
}

#[tokio::test]
async fn a_burst_of_passwords_gets_no_more_tries_than_a_queue() {
    let admin = admin().await;
    let new = NewUser {
        email: "sam@example.com.au".into(),
        name: "Sam".into(),
        role: Role::PlatformAdmin,
        tenant_id: None,
    };
    let user = admin.state.users.create(&new, Some(PASSWORD)).unwrap();
    let tries = (0..60).map(|_| admin.send(login("sam@example.com.au", "guess")));
    let replies = futures::future::join_all(tries).await;
    let checked = replies
        .iter()
        .filter(|reply| reply.status == StatusCode::UNAUTHORIZED)
        .count();
    assert_eq!(checked, 10);
    // The right one, after ten wrong ones, is not looked at.
    let right = admin.send(login("sam@example.com.au", PASSWORD)).await;
    assert_eq!(right.status, StatusCode::TOO_MANY_REQUESTS);

    // Codes: somebody who has the password, all at once.
    let user = user.unwrap();
    let half = admin
        .state
        .users
        .start_session(&user, Stage::Enrol)
        .unwrap();
    let secret = admin.state.users.enrolment(&half).unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp() as u64;
    let code = totp::code_now(&secret, now);
    assert!(admin
        .state
        .users
        .finish_enrolment(&half, &user, &code)
        .unwrap());
    let user = admin.state.users.get(&user.id).unwrap().unwrap();
    let mut checked = 0;
    for round in 0..4 {
        // As after fifteen minutes, or from another address.
        let ip = "203.0.113.9".parse().unwrap();
        admin.state.throttle.succeeded(ip, &user.email);
        let session = admin.state.users.start_session(&user, Stage::Totp).unwrap();
        let csrf = admin.state.users.session(&session).unwrap().unwrap().csrf;
        let guesses = (0..15).map(|_| {
            let request = Request::builder()
                .method(Method::POST)
                .uri("/login/code")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("sec-fetch-site", "same-origin")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={session}"))
                .body(Body::from(format!("_csrf={csrf}&code=000000")))
                .unwrap();
            admin.send(request)
        });
        for reply in futures::future::join_all(guesses).await {
            checked += usize::from(reply.status == StatusCode::UNAUTHORIZED);
        }
        assert!(checked <= 20, "{checked} in round {round}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hanging_up_does_not_free_the_place_or_the_count() {
    let admin = admin().await;
    for n in 0..40 {
        let request = login(&format!("u{n}%40example.com.au"), "guess");
        let mut request = request;
        let peer = currawong_admin::server::Peer(([198, 51, 100, n], 4000).into());
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(peer));
        let app = admin.app.clone();
        let sent = tower::ServiceExt::oneshot(app, request);
        let _ = tokio::time::timeout(Duration::from_millis(1), sent).await;
    }
    // Whoever hung up while hashing still holds a place until it is done.
    assert!(admin.state.verify_slots.available_permits() < 4);
    let ip = "198.51.100.1".parse().unwrap();
    for _ in 0..9 {
        admin.state.throttle.attempt(ip, "u1@example.com.au");
    }
    assert!(!admin.state.throttle.attempt(ip, "u1@example.com.au"));
}

#[tokio::test]
async fn a_read_only_token_changes_nothing() {
    let admin = admin().await;
    admin.tenant("acme", TenantKind::Customer, None);
    let sam = admin.user("sam@acme.example", Role::EndUser, Some("acme"));
    let users = &admin.state.users;
    let (_, token) = users.create_token(&sam, "ro", true, 30).unwrap();
    let (other, _) = users.create_token(&sam, "other", false, 30).unwrap();
    let held = admin
        .hold(
            "01ARZ3NDEKTSV4RRFFQ69G5FB1",
            Some("acme"),
            "spam",
            "sam@acme.example",
            "x",
        )
        .await;
    let read = with_token(&token, Method::GET, "/api/v1/quarantine", "");
    assert_eq!(admin.send(read).await.status, StatusCode::OK);
    for (method, path) in [
        (Method::POST, format!("/api/v1/quarantine/{held}/release")),
        (Method::DELETE, format!("/api/v1/me/tokens/{}", other.id)),
    ] {
        let reply = admin.send(with_token(&token, method, &path, "{}")).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path}");
    }
    assert_eq!(users.tokens(&sam.id).unwrap().len(), 2);
    // Tokens are for the API: the pages do not know them, writable or not.
    let (_, full) = users.create_token(&sam, "rw", false, 30).unwrap();
    users.set_password(&sam.id, PASSWORD, false).unwrap();
    let form = format!("current={PASSWORD}&password=a+new+long+phrase&again=a+new+long+phrase");
    let change = with_token(&full, Method::POST, "/account/password", &form);
    let reply = admin.send(change).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert!(reply.location().starts_with("/login"));
    assert!(users.check_own_password(&sam, PASSWORD).unwrap());
}

#[tokio::test]
async fn a_reset_ends_the_accounts_tokens() {
    let admin = admin().await;
    admin.tenant("acme", TenantKind::Customer, None);
    let jo = person(&admin, "jo@acme.example", Role::TenantAdmin, Some("acme"));
    let sam = admin.user("sam@acme.example", Role::TenantAdmin, Some("acme"));
    let (_, token) = admin
        .state
        .users
        .create_token(&sam, "thief", false, 30)
        .unwrap();
    let me = || with_token(&token, Method::GET, "/api/v1/me", "");
    assert_eq!(admin.send(me()).await.status, StatusCode::OK);
    let path = format!("/api/v1/users/{}/reset", sam.id);
    assert_eq!(admin.post(&jo, &path, "{}").await.status, StatusCode::OK);
    assert_eq!(admin.send(me()).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_change_that_cannot_be_recorded_is_not_made() {
    let admin = admin().await;
    admin.tenant("acme", TenantKind::Customer, None);
    let tenants = &admin.state.store.tenants;
    let claim = tenants.add_domain("acme", "acme.example").unwrap();
    let proof = std::slice::from_ref(&claim.txt_value);
    tenants
        .verify_domain("acme", "acme.example", proof)
        .unwrap();
    let route = serde_json::from_str(r#"{"domain":"acme.example","next_hop":"mail.acme.example"}"#);
    tenants
        .set_route("acme", "acme.example", &route.unwrap(), false)
        .unwrap();
    let root = person(&admin, "root@example.com.au", Role::PlatformAdmin, None);
    let (record, _) = admin
        .state
        .users
        .create_token(&root.user, "t", false, 30)
        .unwrap();
    let stop = "CREATE TRIGGER full BEFORE INSERT ON audit_log
                BEGIN SELECT RAISE(ABORT, 'disk full'); END;";
    let db = &admin.state.store.db;
    db.with(|conn| Ok(conn.execute_batch(stop)?)).unwrap();
    for (method, path, body) in [
        (Method::POST, "/api/v1/domains/acme.example/activate", ""),
        (
            Method::POST,
            "/api/v1/domains",
            r#"{"domain":"new.example","tenant":"acme"}"#,
        ),
        (
            Method::POST,
            "/api/v1/tenants",
            r#"{"id":"new","name":"New"}"#,
        ),
        (
            Method::DELETE,
            &*format!("/api/v1/me/tokens/{}", record.id),
            "",
        ),
        (
            Method::PUT,
            "/api/v1/tenants/acme/recipients",
            "Address\nsam@acme.example\n",
        ),
    ] {
        let reply = admin.call(Some(&root), method, path, body).await;
        assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR, "{path}");
    }
    let domains = tenants.domains(&Scope::All).unwrap();
    assert_eq!(domains.len(), 1);
    assert!(!domains[0].active);
    assert_eq!(tenants.list(&Scope::All).unwrap().len(), 1);
    assert_eq!(admin.state.users.tokens(&root.user.id).unwrap().len(), 1);
    let known = admin.state.store.recipients.list(&Scope::All, 10).unwrap();
    assert!(known.is_empty());
}

#[tokio::test]
async fn a_change_that_fails_is_recorded_as_failed() {
    let admin = admin().await;
    admin.tenant("acme", TenantKind::Customer, None);
    let jo = person(&admin, "jo@acme.example", Role::TenantAdmin, Some("acme"));
    let body = r#"{"domain":"acme.example"}"#;
    let made = admin.post(&jo, "/api/v1/domains", body).await;
    assert_eq!(made.status, StatusCode::CREATED);
    let path = "/api/v1/domains/acme.example/activate";
    let refused = admin.post(&jo, path, "").await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    let query = AuditQuery {
        action: Some("domain.activate".into()),
        ..AuditQuery::default()
    };
    let log = admin.state.store.audit.list(&Scope::tenant("acme"), &query);
    let rows = log.unwrap();
    assert_eq!(rows.len(), 2);
    let failed = rows[0].entry.details["failed"].as_str().unwrap();
    assert!(failed.contains("not verified"), "{failed}");
}

#[tokio::test]
async fn one_persons_wrong_password_locks_only_their_own() {
    let admin = admin().await;
    admin.tenant("acme", TenantKind::Customer, None);
    admin.tenant("bravo", TenantKind::Customer, None);
    let sam = person(&admin, "sam@acme.example", Role::EndUser, Some("acme"));
    let lee = person(&admin, "lee@bravo.example", Role::EndUser, Some("bravo"));
    let form = "current=wrong&password=a+new+long+phrase&again=a+new+long+phrase";
    for _ in 0..11 {
        admin.post(&sam, "/account/password", form).await;
    }
    let locked = admin.post(&sam, "/account/password", form).await;
    assert!(locked.body.contains("Too many attempts"));
    let other = admin.post(&lee, "/account/password", form).await;
    assert!(other.body.contains("current password is not right"));
}

#[tokio::test]
async fn an_address_in_use_elsewhere_is_not_given_away() {
    let admin = admin().await;
    admin.tenant("acme", TenantKind::Customer, None);
    admin.tenant("bravo", TenantKind::Customer, None);
    admin.user("lee@bravo.example", Role::EndUser, Some("bravo"));
    let jo = person(&admin, "jo@acme.example", Role::TenantAdmin, Some("acme"));
    let body = r#"{"email":"lee@bravo.example","name":"N","role":"end_user"}"#;
    let body = body.replace("\"role\"", "\"tenant_id\":\"acme\",\"role\"");
    let reply = admin.post(&jo, "/api/v1/users", &body).await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert!(!reply.body.contains("already has"), "{}", reply.body);
    assert!(reply.body.contains("lee@bravo.example cannot be used"));
}

#[tokio::test]
async fn a_large_change_is_summed_up_in_the_log() {
    let admin = admin_with(|_| {}).await;
    let root = person(&admin, "root@example.com.au", Role::PlatformAdmin, None);
    let many: Vec<String> = (0..2000)
        .map(|n| format!(r#"{{"recipient":"p{n}@acme.example"}}"#))
        .collect();
    let policy = format!(
        r#"{{"id":"big","scope":"global","conditions":[{}],"actions":["deliver"]}}"#,
        many.join(",")
    );
    let path = "/api/v1/policies/big";
    let saved = admin.call(Some(&root), Method::PUT, path, &policy).await;
    assert_eq!(saved.status, StatusCode::NO_CONTENT, "{}", saved.body);
    let log = &admin.state.store.audit;
    let rows = log.list(&Scope::All, &AuditQuery::default()).unwrap();
    let details = &rows[0].entry.details;
    assert!(details["omitted_bytes"].as_u64().unwrap() > 16 * 1024);
    assert!(details.to_string().len() < 200);
}

#[tokio::test]
async fn connections_that_do_nothing_are_closed_and_counted() {
    let admin = admin().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = Limits {
        header: Duration::from_millis(300),
        request: Duration::from_millis(600),
        connections: 8,
        ..Limits::default()
    };
    let stop = tokio_util::sync::CancellationToken::new();
    tokio::spawn(serve_within(
        listener,
        None,
        admin.app.clone(),
        stop.clone(),
        limits,
    ));
    let mut quiet = TcpStream::connect(addr).await.unwrap();
    let mut half = TcpStream::connect(addr).await.unwrap();
    half.write_all(b"GET /login HTTP/1.1\r\nHost: ")
        .await
        .unwrap();
    // The body it promises never comes.
    let root = person(&admin, "root@example.com.au", Role::PlatformAdmin, None);
    let mut slow = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST /tenants HTTP/1.1\r\nHost: x\r\nCookie: {SESSION_COOKIE}={}\r\n\
         Sec-Fetch-Site: same-origin\r\nContent-Length: 100\r\n\r\nid=",
        root.cookie
    );
    slow.write_all(head.as_bytes()).await.unwrap();
    let started = Instant::now();
    for stream in [&mut quiet, &mut half, &mut slow] {
        let mut answer = Vec::new();
        let closed = stream.read_to_end(&mut answer);
        let ended = tokio::time::timeout(Duration::from_secs(5), closed).await;
        assert!(ended.is_ok(), "still open");
    }
    assert!(started.elapsed() < Duration::from_secs(5));

    // Only so many at once, and the places come back.
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(TcpStream::connect(addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut extra = TcpStream::connect(addr).await.unwrap();
    let mut byte = [0u8; 1];
    let refused = tokio::time::timeout(Duration::from_millis(150), extra.read(&mut byte)).await;
    assert!(matches!(refused, Ok(Ok(0) | Err(_))), "{refused:?}");
    drop(held);
    tokio::time::sleep(Duration::from_millis(400)).await;
    let mut fine = TcpStream::connect(addr).await.unwrap();
    fine.write_all(b"GET /login HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut answer = String::new();
    fine.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}
