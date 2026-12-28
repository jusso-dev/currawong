//! Policy TLS and encryption actions through the classify pass.
use currawong_admin::routes::portal::CodeMailer;
use currawong_auth::AuthChecker;
use currawong_core::{
    config::{Config, TenantConfig},
    Direction, MessageId, TlsRequirement,
};
use currawong_dlp::encrypt::{PortalStore, Route};
use currawong_policy::{default_pack, Action, Condition, Policy, PolicySet, Scope};
use currawong_quarantine::{EncryptMode, LinkAction, Principal, QuarantineStore};
use currawong_smtp::delivery::DeliveryObserver;
use currawong_spool::{Envelope, Spool, SpoolState};
use currawong_store::State;
use currawongd::{classify_pending, LogDeliveries, Pipeline, SpoolMailer};
use std::{io::Cursor, sync::Arc};
use time::OffsetDateTime;

const ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const RAW: &[u8] = b"From: payroll@example.test\r\nTo: ops@partner.test\r\nSubject: Payroll\r\n\
Content-Type: text/plain\r\n\r\nPayroll run attached.\r\n";

fn envelope() -> Envelope {
    Envelope {
        id: MessageId(ID.into()),
        tenant_id: Some("t1".into()),
        authenticated_as: Some("payroll@example.test".into()),
        mail_from: "payroll@example.test".into(),
        rcpt_to: vec!["ops@partner.test".into()],
        received_at: OffsetDateTime::now_utc(),
        remote_ip: "192.0.2.10".parse().unwrap(),
        helo: "client.example.test".into(),
        attempts: 0,
        next_attempt_at: None,
        state: SpoolState::Incoming,
        direction: Direction::Outbound,
        tls_version: None,
        tls_cipher: None,
        rcpt_status: Vec::new(),
        prepend_headers: Vec::new(),
        dsn_sent: false,
        tls: TlsRequirement::None,
        pipeline: "pending".into(),
    }
}

fn pack(actions: Vec<Action>) -> PolicySet {
    let mut set = default_pack().clone();
    set.policies.push(Policy {
        id: "partner".into(),
        tenant_id: None,
        scope: Scope::Global,
        priority: 10,
        enabled: true,
        dry_run: false,
        mandatory: false,
        override_floor: Vec::new(),
        conditions: vec![Condition::Recipient("*@partner.test".into())],
        actions,
    });
    set
}

/// The parser worker built beside this test binary.
fn worker_bin() -> std::path::PathBuf {
    currawong_scan::pool::worker_binary_from_exe()
        .expect("parser worker binary: run cargo build -p currawong-parser-worker")
}

struct Harness {
    _dir: tempfile::TempDir,
    cfg: Config,
    spool: Spool,
    pipeline: Pipeline,
    quarantine: QuarantineStore,
    state: State,
}

impl Harness {
    async fn new(actions: Vec<Action>, edit: impl FnOnce(&mut Config, &std::path::Path)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.spool.dir = dir.path().join("spool");
        cfg.scanner.clamd.address.clear();
        cfg.scanner.clamd.required = false;
        cfg.scanner.worker_binary = Some(worker_bin());
        cfg.gateway.hostname = "gw.example.test".into();
        cfg.relay.tenants = vec![TenantConfig {
            id: "t1".into(),
            domains: vec!["example.test".into()],
            trusted_cidrs: Vec::new(),
            ..Default::default()
        }];
        edit(&mut cfg, dir.path());
        let spool = Spool::open(&cfg.spool.dir).await.unwrap();
        spool
            .accept(envelope(), Cursor::new(RAW.to_vec()))
            .await
            .unwrap();
        let auth = AuthChecker::offline("currawong.example.test").unwrap();
        let state = State::in_memory().unwrap();
        let mut pipeline = Pipeline::new(Arc::new(cfg.clone()), auth)
            .with_policies(pack(actions))
            .with_state(state.clone());
        if cfg.encrypt.portal.enabled {
            let portal = &cfg.encrypt.portal;
            let store = PortalStore::open(&portal.dir, &portal.key_path, 30).unwrap();
            pipeline = pipeline.with_portal(Arc::new(store));
        }
        let quarantine = QuarantineStore::open(dir.path().join("held")).unwrap();
        Self {
            _dir: dir,
            cfg,
            spool,
            pipeline,
            quarantine,
            state,
        }
    }

    async fn classify(&mut self) {
        classify_pending(&self.spool, &self.pipeline, &self.quarantine)
            .await
            .unwrap();
    }

    /// Envelopes waiting for delivery other than the original.
    async fn outgoing(&self) -> Vec<(Envelope, Vec<u8>)> {
        let mut out = Vec::new();
        for env in self.spool.list(SpoolState::Incoming).await.unwrap() {
            if env.id.as_str() != ID && env.pipeline == "deliver" {
                let body = self.spool.read_body(&env.id).await.unwrap();
                out.push((env, body));
            }
        }
        out
    }

    async fn original(&self) -> Envelope {
        self.spool.load(&MessageId(ID.into())).await.unwrap()
    }
}

#[tokio::test]
async fn require_tls_and_require_dane_policies_mark_the_envelope_for_delivery() {
    let mut h = Harness::new(vec![Action::RequireTls], |_, _| {}).await;
    h.classify().await;
    let env = h.original().await;
    assert_eq!(env.pipeline, "deliver");
    assert_eq!(env.tls, TlsRequirement::Required);

    let mut h = Harness::new(vec![Action::RequireDane, Action::RequireTls], |_, _| {}).await;
    h.classify().await;
    assert_eq!(h.original().await.tls, TlsRequirement::Dane);
}

#[tokio::test]
async fn encrypt_portal_holds_the_message_and_sends_a_link() {
    let mut h = Harness::new(
        vec![Action::EncryptPortal, Action::RequireTls],
        |cfg, dir| {
            cfg.encrypt.portal.enabled = true;
            cfg.encrypt.portal.dir = dir.join("portal");
            cfg.encrypt.portal.key_path = dir.join("portal.key");
            cfg.encrypt.portal.base_url = "https://secure.example.test/".into();
        },
    )
    .await;
    h.classify().await;
    let original = h.original().await;
    assert_eq!(original.state, SpoolState::Done);
    assert_eq!(original.pipeline, "encrypted");
    let outgoing = h.outgoing().await;
    assert_eq!(outgoing.len(), 1);
    let (notice, body) = &outgoing[0];
    assert_eq!(notice.rcpt_to, ["ops@partner.test"]);
    assert_eq!(notice.mail_from, "postmaster@gw.example.test");
    // The notice keeps the policy's TLS requirement.
    assert_eq!(notice.tls, TlsRequirement::Required);
    let text = String::from_utf8_lossy(body);
    assert!(!text.contains("Payroll run attached"), "{text}");
    let token = text
        .split("https://secure.example.test/portal/")
        .nth(1)
        .expect("link in the notice")[..64]
        .to_string();

    // The portal holds the original and opens it with the code only.
    let portal = &h.cfg.encrypt.portal;
    let store = PortalStore::open(&portal.dir, &portal.key_path, 30).unwrap();
    let now = OffsetDateTime::now_utc().unix_timestamp() as u64;
    let issued = store.issue_code(&token, now).unwrap();
    assert_eq!(issued.recipient, "ops@partner.test");
    assert_eq!(
        issued.route,
        Route {
            tenant_id: Some("t1".into()),
            tls: TlsRequirement::Required,
        }
    );
    assert_eq!(store.open_message(&token, &issued.code, now).unwrap(), RAW);

    // Classifying again sends nothing more.
    h.classify().await;
    assert_eq!(h.outgoing().await.len(), 1);
}

#[tokio::test]
async fn portal_code_mail_follows_the_route_and_never_goes_in_clear() {
    let h = Harness::new(Vec::new(), |_, _| {}).await;
    let mailer = SpoolMailer {
        spool: Arc::new(Spool::open(&h.cfg.spool.dir).await.unwrap()),
        cfg: Arc::new(h.cfg.clone()),
    };
    for (asked, sent) in [
        (TlsRequirement::None, TlsRequirement::Required),
        (TlsRequirement::Dane, TlsRequirement::Dane),
    ] {
        let issued = currawong_dlp::encrypt::Issued {
            recipient: "ops@partner.test".into(),
            code: "123456".into(),
            route: Route {
                tenant_id: Some("t1".into()),
                tls: asked,
            },
        };
        mailer.send_code(&issued).await.unwrap();
        let outgoing = h.outgoing().await;
        let (env, body) = outgoing
            .iter()
            .find(|(env, _)| env.tls == sent)
            .expect("code mail spooled");
        assert_eq!(env.rcpt_to, ["ops@partner.test"]);
        assert_eq!(env.tenant_id.as_deref(), Some("t1"));
        assert_eq!(env.direction, Direction::Outbound);
        assert!(String::from_utf8_lossy(body).contains("123456"));
    }
}

#[tokio::test]
async fn encrypt_with_neither_a_certificate_nor_the_portal_is_quarantined() {
    for action in [Action::Encrypt, Action::EncryptSmime, Action::EncryptPortal] {
        let mut h = Harness::new(vec![action.clone()], |cfg, dir| {
            cfg.encrypt.smime_certs_dir = Some(dir.join("certs"));
        })
        .await;
        h.classify().await;
        let original = h.original().await;
        assert_eq!(original.pipeline, "quarantine", "{action:?}");
        assert!(h.outgoing().await.is_empty());
        let reason = h.quarantine.reason(ID).unwrap();
        assert!(reason.starts_with("encrypt"), "{reason}");
    }
}

/// A self-signed RSA certificate PEM for S/MIME to the recipient.
fn smime_cert() -> String {
    use aws_lc_rs::{
        encoding::{AsDer, Pkcs8V1Der},
        rsa::{KeyPair, KeySize},
    };
    let key = KeyPair::generate(KeySize::Rsa2048).unwrap();
    let der: Pkcs8V1Der = key.as_der().unwrap();
    let pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &der.as_ref().to_vec().into(),
        &rcgen::PKCS_RSA_SHA256,
    )
    .unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.not_before = rcgen::date_time_ymd(2025, 1, 1);
    params.not_after = rcgen::date_time_ymd(2045, 1, 1);
    params.self_signed(&pair).unwrap().pem()
}

#[tokio::test]
async fn encrypt_sends_smime_when_the_recipient_certificate_is_known() {
    let cert = smime_cert();
    let mut h = Harness::new(vec![Action::Encrypt], |cfg, dir| {
        let certs = dir.join("certs");
        std::fs::create_dir_all(&certs).unwrap();
        std::fs::write(certs.join("ops@partner.test.pem"), &cert).unwrap();
        cfg.encrypt.smime_certs_dir = Some(certs);
    })
    .await;
    h.classify().await;
    assert_eq!(h.original().await.pipeline, "encrypted");
    let outgoing = h.outgoing().await;
    assert_eq!(outgoing.len(), 1);
    let (env, body) = &outgoing[0];
    assert_eq!(env.rcpt_to, ["ops@partner.test"]);
    assert_eq!(env.mail_from, "payroll@example.test");
    let text = String::from_utf8_lossy(body);
    assert!(text.contains("Subject: Payroll\r\n"));
    assert!(text.contains("application/pkcs7-mime; smime-type=enveloped-data"));
    assert!(!text.contains("Payroll run attached"));
    // Tracking follows the encrypted copy to its recipient.
    let log = h.state.messages.clone();
    LogDeliveries::new(log.clone()).delivery(env, "ops@partner.test", "delivered", "250 ok");
    let rows = log.of_message(ID).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].verdict, "deliver");
    assert_eq!(rows[0].delivery.as_deref(), Some("delivered"));
}

#[tokio::test]
async fn a_certificate_that_the_tenant_added_is_used_for_its_mail_only() {
    for (tenant, sent) in [("t1", 1), ("t2", 0)] {
        let mut h = Harness::new(vec![Action::EncryptSmime], |_, _| {}).await;
        let new = currawong_store::NewCertificate {
            tenant_id: tenant.into(),
            address: "ops@partner.test".into(),
            pem: smime_cert(),
            names: Vec::new(),
            issuer: "CA".into(),
            fingerprint: "AB".into(),
            expires_at: i64::MAX,
            added_by: "jo@example.test".into(),
        };
        h.state.certificates.put(&new).unwrap();
        h.classify().await;
        let outgoing = h.outgoing().await;
        assert_eq!(outgoing.len(), sent, "certificate of {tenant}");
        for (_, body) in outgoing {
            let text = String::from_utf8_lossy(&body);
            assert!(text.contains("smime-type=enveloped-data"));
        }
        let expected = if sent == 1 { "encrypted" } else { "quarantine" };
        assert_eq!(h.original().await.pipeline, expected);
    }
}

#[tokio::test]
async fn a_tenants_own_certificate_is_not_replaced_by_the_gateways() {
    let cert = smime_cert();
    let mut h = Harness::new(vec![Action::EncryptSmime], |cfg, dir| {
        let certs = dir.join("certs");
        std::fs::create_dir_all(&certs).unwrap();
        std::fs::write(certs.join("ops@partner.test.pem"), &cert).unwrap();
        cfg.encrypt.smime_certs_dir = Some(certs);
    })
    .await;
    let old = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/smime/ops-old.pem"
    );
    let new = currawong_store::NewCertificate {
        tenant_id: "t1".into(),
        address: "ops@partner.test".into(),
        pem: std::fs::read_to_string(old).unwrap(),
        names: Vec::new(),
        issuer: "CA".into(),
        fingerprint: "AB".into(),
        expires_at: 0,
        added_by: "jo@example.test".into(),
    };
    h.state.certificates.put(&new).unwrap();
    h.classify().await;
    assert!(h.outgoing().await.is_empty());
    assert_eq!(h.original().await.pipeline, "quarantine");
}

impl Harness {
    /// Release the held item of `message` as a platform administrator.
    async fn release(&self, message: &str) -> MessageId {
        let admin = Principal::platform("admin@example.test");
        let item = self
            .quarantine
            .list(&admin, &Default::default())
            .unwrap()
            .items
            .into_iter()
            .find(|item| item.message_id == message)
            .expect("held item");
        self.quarantine
            .act(
                &self.spool,
                &admin,
                &item.id,
                LinkAction::Release,
                Some("checked"),
                OffsetDateTime::now_utc(),
            )
            .await
            .unwrap()
            .unwrap()
    }
}

#[tokio::test]
async fn a_release_keeps_the_policy_encryption_and_tls() {
    let cert = smime_cert();
    let mut h = Harness::new(
        vec![
            Action::Encrypt,
            Action::RequireTls,
            Action::Quarantine("dlp".into()),
        ],
        |cfg, dir| {
            let certs = dir.join("certs");
            std::fs::create_dir_all(&certs).unwrap();
            std::fs::write(certs.join("ops@partner.test.pem"), &cert).unwrap();
            cfg.encrypt.smime_certs_dir = Some(certs);
        },
    )
    .await;
    h.classify().await;
    assert_eq!(h.original().await.pipeline, "quarantine");
    let released = h.release(ID).await;
    let env = h.spool.load(&released).await.unwrap();
    assert_eq!(env.tls, TlsRequirement::Required);
    assert!(h.outgoing().await.is_empty());

    h.classify().await;
    let env = h.spool.load(&released).await.unwrap();
    assert_eq!(
        (env.state, env.pipeline.as_str()),
        (SpoolState::Done, "encrypted")
    );
    let outgoing = h.outgoing().await;
    assert_eq!(outgoing.len(), 1, "only the encrypted form goes out");
    let (sent, body) = &outgoing[0];
    assert_ne!(sent.id, released);
    assert_eq!(sent.rcpt_to, ["ops@partner.test"]);
    assert_eq!(sent.tls, TlsRequirement::Required);
    let text = String::from_utf8_lossy(body);
    assert!(text.contains("application/pkcs7-mime; smime-type=enveloped-data"));
    assert!(!text.contains("Payroll run attached"), "{text}");
}

#[tokio::test]
async fn a_message_held_because_it_could_not_be_encrypted_is_never_released_in_clear() {
    let mut h = Harness::new(
        vec![Action::EncryptSmime, Action::RequireDane],
        |cfg, dir| {
            cfg.encrypt.smime_certs_dir = Some(dir.join("certs"));
        },
    )
    .await;
    h.classify().await;
    assert_eq!(h.original().await.pipeline, "quarantine");
    let admin = Principal::platform("admin@example.test");
    let item = h
        .quarantine
        .list(&admin, &Default::default())
        .unwrap()
        .items[0]
        .clone();
    assert_eq!(item.encrypt, Some(EncryptMode::Smime));
    assert_eq!(item.tls, TlsRequirement::Dane);

    // Still no certificate: the release is held again, not sent.
    let released = h.release(ID).await;
    h.classify().await;
    assert!(h.outgoing().await.is_empty());
    let env = h.spool.load(&released).await.unwrap();
    assert_eq!(
        (env.state, env.pipeline.as_str()),
        (SpoolState::Done, "quarantine")
    );
    let reason = h.quarantine.reason(released.as_str()).unwrap();
    assert!(
        reason.starts_with("encrypt_smime: no S/MIME certificate"),
        "{reason}"
    );
    let events = h.quarantine.audit_table().events().unwrap();
    let actions: Vec<&str> = events.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(actions, ["release_started", "release", "release_failed"]);
    assert_eq!(events[2].item_id, item.id);
    assert_eq!(events[2].reason.as_deref(), Some(reason.as_str()));
    assert_eq!(events[2].detail.as_deref(), Some(released.as_str()));

    // The new hold keeps the requirements; once a certificate exists its
    // release goes out encrypted.
    let again = h
        .quarantine
        .list(&admin, &Default::default())
        .unwrap()
        .items
        .into_iter()
        .find(|i| i.message_id == released.as_str())
        .unwrap();
    assert_eq!(again.encrypt, Some(EncryptMode::Smime));
    assert_eq!(again.tls, TlsRequirement::Dane);
    let certs = h.cfg.encrypt.smime_certs_dir.clone().unwrap();
    std::fs::create_dir_all(&certs).unwrap();
    std::fs::write(certs.join("ops@partner.test.pem"), smime_cert()).unwrap();
    h.release(released.as_str()).await;
    h.classify().await;
    let outgoing = h.outgoing().await;
    assert_eq!(outgoing.len(), 1);
    let (sent, body) = &outgoing[0];
    assert_eq!(sent.tls, TlsRequirement::Dane);
    let text = String::from_utf8_lossy(body);
    assert!(text.contains("smime-type=enveloped-data"));
    assert!(!text.contains("Payroll run attached"), "{text}");
}
