//! An admin server over in-memory state, called without a socket.
#![allow(dead_code)]
use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use currawong_admin::{
    auth::{
        users::{NewUser, Stage, User},
        SESSION_COOKIE,
    },
    server::Peer,
    state::{AppState, Parts, TxtLookup},
};
use currawong_core::{
    config::{Config, OidcConfig},
    Direction, MessageId, VerdictChange, VerdictSink,
};
use currawong_quarantine::{Hold, QuarantineStore, Role};
use currawong_spool::Spool;
use currawong_store::{NewTenant, State, TenantKind};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tower::ServiceExt;

pub const BASE: &str = "https://admin.example.com.au";
pub const PASSWORD: &str = "correct horse battery staple";

#[derive(Default)]
pub struct Dns(pub Mutex<HashMap<String, Vec<String>>>);

#[async_trait]
impl TxtLookup for Dns {
    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .unwrap_or_default())
    }
}

#[derive(Default)]
pub struct Changes(pub Mutex<Vec<VerdictChange>>);

#[async_trait]
impl VerdictSink for Changes {
    async fn verdict_changed(&self, change: VerdictChange) {
        self.0.lock().unwrap().push(change);
    }
}

pub struct Admin {
    pub state: AppState,
    pub app: Router,
    pub dns: Arc<Dns>,
    pub changes: Arc<Changes>,
    _dir: tempfile::TempDir,
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
}

impl Reply {
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|err| panic!("{err}: {}", self.body))
    }

    pub fn location(&self) -> &str {
        self.headers[header::LOCATION].to_str().unwrap()
    }

    /// The new value of a cookie, if one was set.
    pub fn cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|value| value.strip_prefix(&format!("{name}=")))
            .map(|rest| rest.split(';').next().unwrap().to_string())
    }
}

/// A signed-in browser.
#[derive(Clone)]
pub struct Browser {
    pub cookie: String,
    pub csrf: String,
    pub user: User,
}

pub async fn admin() -> Admin {
    admin_with(|_| {}).await
}

pub async fn admin_with(change: impl FnOnce(&mut Config)) -> Admin {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.spool.dir = dir.path().join("spool");
    cfg.domains.accept = Vec::new();
    cfg.policy.database = Some(dir.path().join("policy.sqlite"));
    cfg.admin.enabled = true;
    cfg.admin.base_url = BASE.into();
    change(&mut cfg);
    let spool = Arc::new(Spool::open(&cfg.spool.dir).await.unwrap());
    let quarantine = QuarantineStore::open(dir.path().join("held")).unwrap();
    let store = State::in_memory().unwrap();
    let (dns, changes) = (Arc::new(Dns::default()), Arc::new(Changes::default()));
    let quarantine = quarantine.with_audit(Arc::new(currawong_admin::audit::QuarantineAudit(
        store.audit.clone(),
    )));
    let state = AppState::new(Parts {
        cfg: Arc::new(cfg),
        store,
        quarantine,
        spool,
        dns: dns.clone(),
        verdicts: Some(changes.clone()),
        route_check: None,
    })
    .unwrap();
    Admin {
        app: currawong_admin::router(state.clone()),
        state,
        dns,
        changes,
        _dir: dir,
    }
}

impl Admin {
    pub fn tenant(&self, id: &str, kind: TenantKind, parent: Option<&str>) {
        self.state
            .store
            .tenants
            .create(&NewTenant {
                id: id.into(),
                parent_id: parent.map(str::to_string),
                kind,
                name: format!("{id} name"),
                trusted_cidrs: Vec::new(),
            })
            .unwrap();
    }

    pub fn user(&self, email: &str, role: Role, tenant: Option<&str>) -> User {
        let new = NewUser {
            email: email.into(),
            name: email.split('@').next().unwrap().into(),
            role,
            tenant_id: tenant.map(str::to_string),
        };
        self.state.users.create(&new, None).unwrap().unwrap()
    }

    /// Signed in, skipping the forms.
    pub fn browser(&self, user: User) -> Browser {
        let cookie = self.state.users.start_session(&user, Stage::Full).unwrap();
        let csrf = self.state.users.session(&cookie).unwrap().unwrap().csrf;
        Browser { cookie, csrf, user }
    }

    pub async fn send(&self, request: Request<Body>) -> Reply {
        let mut request = request;
        let peer = Peer("203.0.113.9:4000".parse().unwrap());
        request.extensions_mut().insert(ConnectInfo(peer));
        let response = self.app.clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        let bytes = to_bytes(body, usize::MAX).await.unwrap();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    /// As this browser's pages would send it: JSON to the API, a form to the UI.
    pub async fn call(
        &self,
        who: Option<&Browser>,
        method: Method,
        path: &str,
        body: &str,
    ) -> Reply {
        let kind = if path.starts_with("/api/") && body.starts_with(['{', '[']) {
            "application/json"
        } else if body.starts_with("--") {
            "multipart/form-data; boundary=b"
        } else {
            "application/x-www-form-urlencoded"
        };
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, kind)
            .header("sec-fetch-site", "same-origin");
        if let Some(who) = who {
            request = request
                .header(header::COOKIE, format!("{SESSION_COOKIE}={}", who.cookie))
                .header("x-csrf-token", &who.csrf);
        }
        self.send(request.body(Body::from(body.to_string())).unwrap())
            .await
    }

    pub async fn get(&self, who: &Browser, path: &str) -> Reply {
        self.call(Some(who), Method::GET, path, "").await
    }

    pub async fn post(&self, who: &Browser, path: &str, body: &str) -> Reply {
        self.call(Some(who), Method::POST, path, body).await
    }

    /// A delivered message in the log.
    pub fn message(&self, id: &str, tenant: Option<&str>, recipient: &str, subject: &str) {
        let log = &self.state.store.messages;
        log.record(&currawong_store::NewMessage {
            id: &MessageId(id.into()),
            tenant_id: tenant,
            direction: Direction::Inbound,
            mail_from: "sender@outside.example",
            recipients: &[recipient.to_string()],
            subject,
            internet_message_id: "<m@outside.example>",
            verdict: "deliver",
            reason: "",
            monitor: false,
            score: None,
            received_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        })
        .unwrap();
        log.delivery(id, recipient, "delivered", "250").unwrap();
    }

    /// A held message; returns the item id.
    pub async fn hold(
        &self,
        id: &str,
        tenant: Option<&str>,
        queue: &str,
        rcpt: &str,
        subject: &str,
    ) -> String {
        let hold = Hold {
            message_id: MessageId(id.into()),
            tenant_id: tenant.map(str::to_string),
            queue: queue.into(),
            reason: format!("{queue} policy"),
            reasons: Vec::new(),
            sender: "sender@outside.example".into(),
            recipients: vec![rcpt.into()],
            score: Some(7.5),
            direction: Direction::Inbound,
            headers: Vec::new(),
            tls: Default::default(),
            encrypt: None,
        };
        let raw = format!("Subject: {subject}\r\n\r\nbody\r\n");
        self.state
            .quarantine
            .hold(&hold, raw.as_bytes(), time::OffsetDateTime::now_utc())
            .await
            .unwrap()
            .remove(0)
    }
}

pub fn oidc(issuer: &str, secret: std::path::PathBuf, ca: std::path::PathBuf) -> OidcConfig {
    OidcConfig {
        id: "idp".into(),
        name: "Example IdP".into(),
        issuer: issuer.into(),
        client_id: "currawong".into(),
        client_secret_file: secret,
        ca_file: Some(ca),
        trust_email: false,
    }
}
