//! Signing in: password and authenticator, single sign-on against a provider
//! that runs in this process, and the HTTPS listener both of them use.
mod common;

use axum::{
    body::Body,
    extract::{Form, State},
    http::{header, Method, Request, StatusCode},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use common::{admin, admin_with, Admin, Reply, BASE};
use currawong_admin::{
    auth::{oidc::FLOW_COOKIE, totp, users::NewUser, SESSION_COOKIE},
    server,
};
use currawong_core::config::OidcConfig;
use currawong_quarantine::Role;
use currawong_smtp::tls::TlsManager;
use currawong_store::{AuditQuery, Scope, TenantKind};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const FIRST: &str = "one-time-Password-1";
const CHOSEN: &str = "three unrelated quiet words";

fn now() -> u64 {
    time::OffsetDateTime::now_utc()
        .unix_timestamp()
        .unsigned_abs()
}

/// A browser with one cookie, before it is signed in.
struct Visitor<'a> {
    admin: &'a Admin,
    cookie: String,
}

impl Visitor<'_> {
    fn csrf(&self) -> String {
        let session = self.admin.state.users.session(&self.cookie).unwrap();
        session.map(|session| session.csrf).unwrap_or_default()
    }

    async fn send(&mut self, method: Method, path: &str, form: &str) -> Reply {
        let form = format!("_csrf={}&{form}", self.csrf());
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "same-origin")
            .header(header::COOKIE, format!("{SESSION_COOKIE}={}", self.cookie))
            .body(Body::from(form))
            .unwrap();
        let reply = self.admin.send(request).await;
        if let Some(cookie) = reply.cookie(SESSION_COOKIE) {
            self.cookie = cookie;
        }
        reply
    }

    async fn get(&mut self, path: &str) -> Reply {
        self.send(Method::GET, path, "").await
    }

    async fn post(&mut self, path: &str, form: &str) -> Reply {
        self.send(Method::POST, path, form).await
    }

    async fn password(&mut self, password: &str) -> Reply {
        let form = format!("email=Jo%40acme.example&password={password}&next=/messages");
        self.post("/login", &form).await
    }
}

fn add_jo(admin: &Admin, password: Option<&str>) {
    admin.tenant("acme", TenantKind::Customer, None);
    let new = NewUser {
        email: "jo@acme.example".into(),
        name: "Jo".into(),
        role: Role::TenantAdmin,
        tenant_id: Some("acme".into()),
    };
    admin.state.users.create(&new, password).unwrap().unwrap();
}

fn actions(admin: &Admin) -> Vec<String> {
    let log = &admin.state.store.audit;
    let rows = log.list(&Scope::All, &AuditQuery::default()).unwrap();
    rows.into_iter().map(|row| row.entry.action).collect()
}

#[tokio::test]
async fn sign_in_takes_a_new_person_from_one_time_password_to_their_own() {
    let admin = admin().await;
    add_jo(&admin, Some(FIRST));
    let mut jo = Visitor {
        admin: &admin,
        cookie: String::new(),
    };
    let wrong = jo.password("not-the-password").await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert!(wrong.cookie(SESSION_COOKIE).is_none());

    let right = jo.password(FIRST).await;
    assert_eq!(right.status, StatusCode::SEE_OTHER);
    assert_eq!(right.location(), "/login/enrol?next=%2Fmessages");
    let set = right.headers[header::SET_COOKIE].to_str().unwrap();
    for part in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/"] {
        assert!(set.contains(part), "{part}: {set}");
    }
    // Half a sign-in opens nothing, and no step can be skipped.
    for path in ["/messages", "/account", "/login/password", "/login/code"] {
        let away = jo.get(path).await;
        assert_eq!(away.status, StatusCode::SEE_OTHER, "{path}");
        assert!(away.location().starts_with("/login"), "{path}");
    }
    let api = jo.get("/api/v1/me").await;
    assert_eq!(api.status, StatusCode::UNAUTHORIZED);

    let page = jo.get("/login/enrol").await;
    let secret = admin.state.users.enrolment(&jo.cookie).unwrap();
    let shown = page.body.replace(' ', "");
    assert!(shown.contains(&totp::base32(&secret)));
    assert!(page.body.contains("<svg class=\"qr\""));
    let bad = jo.post("/login/enrol", "code=000000&next=/messages").await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    let code = totp::code_now(&secret, now());
    let half = jo.cookie.clone();
    let enrolled = jo
        .post("/login/enrol", &format!("code={code}&next=/messages"))
        .await;
    assert_eq!(enrolled.location(), "/login/password?next=%2Fmessages");
    assert_ne!(jo.cookie, half, "each step has a new session");
    assert!(admin.state.users.session(&half).unwrap().is_none());

    for (password, again) in [
        ("short", "short"),
        (FIRST, FIRST),
        (CHOSEN, "something else"),
    ] {
        let form = format!("password={password}&again={again}");
        let refused = jo.post("/login/password", &form).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{password}");
    }
    let form = format!("password={CHOSEN}&again={CHOSEN}&next=/messages");
    let done = jo.post("/login/password", &form).await;
    assert_eq!(done.location(), "/messages");
    assert_eq!(jo.get("/messages").await.status, StatusCode::OK);

    // The next time: password, then a code that works once.
    let mut again = Visitor {
        admin: &admin,
        cookie: String::new(),
    };
    assert_eq!(
        again.password(FIRST).await.status,
        StatusCode::UNAUTHORIZED,
        "the one-time password was used"
    );
    let asked = again.password(CHOSEN).await;
    assert_eq!(asked.location(), "/login/code?next=%2Fmessages");
    let replayed = again.post("/login/code", &format!("code={code}")).await;
    assert_eq!(replayed.status, StatusCode::UNAUTHORIZED, "a used code");
    let next = totp::code_now(&secret, now() + 30);
    let form = format!("code={next}&next=//evil.example");
    let done = again.post("/login/code", &form).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER);
    assert_eq!(done.location(), "/", "never to another site");

    let out = again.post("/logout", "").await;
    assert_eq!(out.location(), "/login");
    assert_eq!(again.get("/messages").await.status, StatusCode::SEE_OTHER);
    let log = actions(&admin);
    for action in ["login", "login.enrolled", "login.failed"] {
        assert!(log.iter().any(|a| a == action), "{action}: {log:?}");
    }
}

#[tokio::test]
async fn sign_in_locks_after_ten_failures() {
    let admin = admin().await;
    add_jo(&admin, Some(FIRST));
    let mut jo = Visitor {
        admin: &admin,
        cookie: String::new(),
    };
    for _ in 0..10 {
        let wrong = jo.password("guess").await;
        assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    }
    let locked = jo.password(FIRST).await;
    assert_eq!(locked.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(locked.cookie(SESSION_COOKIE).is_none());
}

#[tokio::test]
async fn sign_in_other_sites_can_send_nothing() {
    let admin = admin().await;
    let root = admin.browser(admin.user("root@example.com.au", Role::PlatformAdmin, None));
    let forged = |site: Option<&str>, csrf: Option<&str>| {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/tenants")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, format!("{SESSION_COOKIE}={}", root.cookie));
        if let Some(site) = site {
            request = request.header("sec-fetch-site", site);
        }
        if let Some(csrf) = csrf {
            request = request.header("x-csrf-token", csrf);
        }
        request.body(Body::from("id=forged&name=Forged")).unwrap()
    };
    let token = Some(root.csrf.as_str());
    for (site, csrf) in [
        (Some("cross-site"), token),
        (Some("same-site"), token),
        (None, token),
        (Some("same-origin"), None),
        (Some("same-origin"), Some("0".repeat(64).as_str())),
    ] {
        let reply = admin.send(forged(site, csrf)).await;
        assert!(
            !reply.status.is_success() && reply.status != StatusCode::SEE_OTHER,
            "{site:?} {csrf:?}: {}",
            reply.status
        );
    }
    let tenants = admin.state.store.tenants.list(&Scope::All).unwrap();
    assert!(tenants.is_empty());
    let own = admin.send(forged(Some("same-origin"), token)).await;
    assert_eq!(own.status, StatusCode::SEE_OTHER, "{}", own.body);
}

#[tokio::test]
async fn sign_in_changes_to_the_audit_log_are_found() {
    let admin = admin().await;
    let root = admin.browser(admin.user("root@example.com.au", Role::PlatformAdmin, None));
    for id in ["one", "two", "three"] {
        let body = format!(r#"{{"id":"{id}","name":"{id}"}}"#);
        let made = admin.post(&root, "/api/v1/tenants", &body).await;
        assert_eq!(made.status, StatusCode::CREATED);
    }
    let check = "/api/v1/audit/verify";
    let good = admin.get(&root, check).await.json();
    assert_eq!(good["intact"], true, "{good}");
    let db = &admin.state.store.db;
    let edit = "UPDATE audit_log SET target = 'innocent' WHERE target = 'two';";
    let refused = db.with(|conn| Ok(conn.execute_batch(edit)?));
    assert!(refused.is_err(), "the log is append-only");
    // Whoever holds the file can lift that, and is found out by the chain.
    let lifted =
        format!("DROP TRIGGER audit_log_no_update; DROP TRIGGER audit_log_no_delete; {edit}");
    db.with(|conn| Ok(conn.execute_batch(&lifted)?)).unwrap();
    let bad = admin.get(&root, check).await.json();
    assert_eq!(bad["intact"], false, "{bad}");
    let page = admin.get(&root, "/audit?check=1").await;
    assert!(page.body.contains("The log has been changed."));
}

// ---------------------------------------------------------- single sign-on

/// A certificate for `localhost`, on disk, that also serves as its own CA.
fn certificate(dir: &Path) -> (PathBuf, PathBuf) {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key_pair.serialize_pem()).unwrap();
    (cert_path, key_path)
}

async fn serve_tls(dir: &Path, app: Router) -> SocketAddr {
    let (cert, key) = certificate(dir);
    let tls = Arc::new(TlsManager::load(&cert, &key).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor: server::Acceptor = Arc::new(move || tls.acceptor().as_ref().clone());
    tokio::spawn(server::serve(
        listener,
        Some(acceptor),
        app,
        CancellationToken::new(),
    ));
    addr
}

/// What the provider will say about the next person.
#[derive(Clone)]
struct Idp {
    issuer: String,
    key: Arc<rcgen::KeyPair>,
    claims: Arc<Mutex<serde_json::Value>>,
    challenge: Arc<Mutex<String>>,
}

impl Idp {
    async fn start(dir: &Path) -> Self {
        // The issuer has the port in it, so the port comes first.
        let idp = Self {
            issuer: String::new(),
            key: Arc::new(rcgen::KeyPair::generate().unwrap()),
            claims: Arc::default(),
            challenge: Arc::default(),
        };
        let issuer: Arc<Mutex<String>> = Arc::default();
        let base = issuer.clone();
        let discovery = move || {
            let base = base.lock().unwrap().clone();
            async move {
                Json(serde_json::json!({
                    "issuer": base,
                    "authorization_endpoint": format!("{base}/authorize"),
                    "token_endpoint": format!("{base}/token"),
                    "jwks_uri": format!("{base}/keys"),
                }))
            }
        };
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/keys", get(keys))
            .route("/token", post(token))
            .with_state(idp.clone());
        let addr = serve_tls(dir, app).await;
        let url = format!("https://localhost:{}", addr.port());
        issuer.lock().unwrap().clone_from(&url);
        Self { issuer: url, ..idp }
    }
}

async fn keys(State(idp): State<Idp>) -> Json<serde_json::Value> {
    // An uncompressed P-256 point: 4, x, y.
    let point = idp.key.public_key_raw();
    let half = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
    Json(serde_json::json!({ "keys": [{
        "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": "k1",
        "x": half(&point[1..33]), "y": half(&point[33..65]),
    }]}))
}

async fn token(
    State(idp): State<Idp>,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let verifier = Sha256::digest(form["code_verifier"].as_bytes());
    let right = form["client_secret"] == "not-a-real-secret"
        && form["code"] == "the-code"
        && URL_SAFE_NO_PAD.encode(verifier) == *idp.challenge.lock().unwrap();
    if !right {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some("k1".into());
    let key = jsonwebtoken::EncodingKey::from_ec_der(&idp.key.serialize_der());
    let claims = idp.claims.lock().unwrap().clone();
    let id_token = jsonwebtoken::encode(&header, &claims, &key).unwrap();
    Ok(Json(serde_json::json!({ "id_token": id_token })))
}

struct Sso {
    admin: Admin,
    idp: Idp,
    _dir: tempfile::TempDir,
}

async fn sso() -> Sso {
    let dir = tempfile::tempdir().unwrap();
    let idp = Idp::start(dir.path()).await;
    let secret = dir.path().join("secret");
    std::fs::write(&secret, "not-a-real-secret\n").unwrap();
    let (issuer, ca) = (idp.issuer.clone(), dir.path().join("cert.pem"));
    let admin = admin_with(|cfg| {
        cfg.admin.oidc = vec![OidcConfig {
            id: "work".into(),
            name: "Work account".into(),
            issuer,
            client_id: "currawong".into(),
            client_secret_file: secret,
            ca_file: Some(ca),
            trust_email: false,
        }];
    })
    .await;
    add_jo(&admin, None);
    Sso {
        admin,
        idp,
        _dir: dir,
    }
}

impl Sso {
    fn page(&self, path: &str, cookie: &str) -> Request<Body> {
        // The provider sends the browser back, so this comes from elsewhere.
        Request::builder()
            .uri(path)
            .header("sec-fetch-site", "cross-site")
            .header(header::COOKIE, format!("{FLOW_COOKIE}={cookie}"))
            .body(Body::empty())
            .unwrap()
    }

    /// Go to the provider and come back as whoever `edit` makes of Jo.
    async fn sign_in(&self, edit: impl FnOnce(&mut serde_json::Value)) -> Reply {
        self.come_back(edit, |_, _| {}).await
    }

    async fn come_back(
        &self,
        edit: impl FnOnce(&mut serde_json::Value),
        tamper: impl FnOnce(&mut String, &mut String),
    ) -> Reply {
        let begin = self
            .admin
            .send(self.page("/login/sso/work?next=/messages", ""))
            .await;
        assert_eq!(begin.status, StatusCode::SEE_OTHER, "{}", begin.body);
        let to = url::Url::parse(begin.location()).unwrap();
        let sent: HashMap<String, String> = to.query_pairs().into_owned().collect();
        assert!(begin.location().starts_with(&self.idp.issuer));
        assert_eq!(sent["code_challenge_method"], "S256");
        assert_eq!(
            sent["redirect_uri"],
            format!("{BASE}/login/sso/work/callback")
        );
        self.idp
            .challenge
            .lock()
            .unwrap()
            .clone_from(&sent["code_challenge"]);
        let mut claims = serde_json::json!({
            "iss": self.idp.issuer, "aud": "currawong", "sub": "jo-at-work",
            "exp": now() + 300, "iat": now(), "nonce": sent["nonce"],
            "email": "jo@acme.example", "email_verified": true,
        });
        edit(&mut claims);
        *self.idp.claims.lock().unwrap() = claims;
        let (mut state, mut cookie) = (sent["state"].clone(), begin.cookie(FLOW_COOKIE).unwrap());
        tamper(&mut state, &mut cookie);
        let path = format!("/login/sso/work/callback?code=the-code&state={state}");
        self.admin.send(self.page(&path, &cookie)).await
    }
}

#[tokio::test]
async fn sign_in_with_a_provider_links_the_account_once() {
    let sso = sso().await;
    let door = sso.admin.send(sso.page("/login", "")).await;
    assert!(door.body.contains("Work account"));

    let first = sso.sign_in(|_| {}).await;
    assert_eq!(first.status, StatusCode::SEE_OTHER, "{}", first.body);
    assert_eq!(first.location(), "/messages");
    let session = first.cookie(SESSION_COOKIE).unwrap();
    let who = sso.admin.state.users.session(&session).unwrap().unwrap();
    assert_eq!(who.user.email, "jo@acme.example");

    // From now on the provider's subject counts, not the address.
    let renamed = sso
        .sign_in(|c| c["email"] = "new@acme.example".into())
        .await;
    assert_eq!(renamed.status, StatusCode::SEE_OTHER);
    let other = sso.sign_in(|c| c["sub"] = "someone-else".into()).await;
    assert_eq!(other.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn sign_in_with_a_provider_refuses_what_it_cannot_trust() {
    let sso = sso().await;
    type Edit = fn(&mut serde_json::Value);
    let cases: [(&str, Edit); 7] = [
        ("unverified address", |c| c["email_verified"] = false.into()),
        ("no word on the address", |c| {
            c.as_object_mut().unwrap().remove("email_verified");
        }),
        ("no account", |c| c["email"] = "lee@acme.example".into()),
        ("another application", |c| c["aud"] = "other".into()),
        ("another issuer", |c| {
            c["iss"] = "https://evil.example".into()
        }),
        ("another sign-in", |c| c["nonce"] = "0".repeat(64).into()),
        ("expired", |c| c["exp"] = (now() - 600).into()),
    ];
    for (what, edit) in cases {
        let reply = sso.sign_in(edit).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{what}");
        assert!(reply.cookie(SESSION_COOKIE).is_none(), "{what}");
    }
    let state = sso
        .come_back(|_| {}, |state, _| *state = "0".repeat(64))
        .await;
    assert_eq!(state.status, StatusCode::UNAUTHORIZED);
    let cookie = sso.come_back(|_| {}, |_, cookie| cookie.clear()).await;
    assert_eq!(cookie.status, StatusCode::UNAUTHORIZED);
    // Nothing above made or linked an account.
    let users = sso.admin.state.users.list(&Scope::All).unwrap();
    assert_eq!(users.len(), 1);
    assert!(!users[0].sso_linked);
}

#[tokio::test]
async fn sign_in_page_is_served_over_https_while_other_clients_stall() {
    let admin = admin().await;
    let dir = tempfile::tempdir().unwrap();
    let addr = serve_tls(dir.path(), admin.app.clone()).await;
    // Connected, and silent.
    let mut stalled = Vec::new();
    for _ in 0..20 {
        stalled.push(tokio::net::TcpStream::connect(addr).await.unwrap());
    }
    let ca = dir.path().join("cert.pem");
    let tls = currawong_integrations::export::tls::client_config(Some(&ca)).unwrap();
    let http = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .build()
        .unwrap();
    let url = format!("https://localhost:{}/login", addr.port());
    let get = tokio::time::timeout(std::time::Duration::from_secs(5), http.get(&url).send());
    let reply = get.await.expect("not held up").unwrap();
    assert_eq!(reply.status(), 200);
    let header = |name: &str| reply.headers()[name].to_str().unwrap().to_string();
    assert!(header("strict-transport-security").contains("max-age=31536000"));
    assert!(header("content-security-policy").contains("default-src 'none'"));
    assert_eq!(header("cache-control"), "no-store");
    // Plain HTTP gets nothing.
    let plain = reqwest::Client::builder()
        .tls_backend_preconfigured(
            currawong_integrations::export::tls::client_config(None).unwrap(),
        )
        .build()
        .unwrap();
    let clear = plain.get(format!("http://localhost:{}/login", addr.port()));
    assert!(clear.send().await.is_err());
}
