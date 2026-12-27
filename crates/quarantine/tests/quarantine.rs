use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use currawong_core::{config::Config, Direction, MessageId, TlsRequirement};
use currawong_quarantine::{
    digest::{send_digests, DigestSettings},
    http::{router, HttpState},
    AuditEvent, AuditSink, BlobStore, EncryptMode, FsBlobStore, Hold, Link, LinkAction, LinkSigner,
    ListQuery, Principal, QuarantineError, QuarantineStore, Role, RELEASE_HAM_PIPELINE,
    RELEASE_PIPELINE,
};
use currawong_spool::{Spool, SpoolState};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

const MAX_ENTRIES: usize = currawong_quarantine::digest::MAX_ENTRIES;
const SPAM_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const VIRUS_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
const RAW: &[u8] =
    b"From: sender@outside.test\r\nTo: user@example.test\r\nSubject: Cheap <b>pills</b>\r\n\r\nbuy now\r\n";

struct Setup {
    _dir: tempfile::TempDir,
    store: QuarantineStore,
    blobs: FsBlobStore,
    spool: Arc<Spool>,
    links: LinkSigner,
    app: Router,
}

async fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let blobs = FsBlobStore::open(dir.path().join("held/blobs")).unwrap();
    let store = QuarantineStore::open(dir.path().join("held"))
        .unwrap()
        .with_blobs(Arc::new(blobs.clone()));
    let spool = Arc::new(Spool::open(dir.path().join("spool")).await.unwrap());
    let links = LinkSigner::new(vec![9; 32]).unwrap();
    let app = router(HttpState {
        store: store.clone(),
        spool: Arc::clone(&spool),
        links: links.clone(),
    });
    Setup {
        _dir: dir,
        store,
        blobs,
        spool,
        links,
        app,
    }
}

fn hold(id: &str, queue: &str, tenant: Option<&str>) -> Hold {
    Hold {
        message_id: MessageId(id.into()),
        tenant_id: tenant.map(str::to_string),
        queue: queue.into(),
        reason: format!("{queue} (queue {queue})"),
        reasons: vec![format!("policy {queue} matched")],
        sender: "sender@outside.test".into(),
        recipients: vec!["user@example.test".into()],
        score: None,
        direction: Direction::Inbound,
        headers: vec!["Authentication-Results: currawong.example.test; spf=pass\r\n".into()],
        tls: Default::default(),
        encrypt: None,
    }
}

fn settings() -> DigestSettings {
    let mut cfg = Config::default();
    cfg.gateway.hostname = "mx.example.test".into();
    cfg.quarantine.link_base_url = "https://quarantine.example.test/".into();
    DigestSettings::from_config(&cfg)
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, String) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

fn post(uri: &str, principal: Option<&Principal>, json: &str) -> Request<Body> {
    let mut request = Request::post(uri)
        .header("content-type", "application/json")
        .body(Body::from(json.to_string()))
        .unwrap();
    if let Some(principal) = principal {
        request.extensions_mut().insert(principal.clone());
    }
    request
}

/// Release link path from the digest's decoded text part.
fn release_path(digest: &[u8]) -> String {
    let message = mail_parser::MessageParser::default().parse(digest).unwrap();
    let text = message.body_text(0).unwrap().into_owned();
    let line = text
        .lines()
        .find(|line| line.starts_with("Release: "))
        .unwrap();
    let url = line.trim_start_matches("Release: ").trim();
    assert!(
        url.starts_with("https://quarantine.example.test/quarantine/link/"),
        "{url}"
    );
    url.trim_start_matches("https://quarantine.example.test")
        .to_string()
}

#[tokio::test]
async fn spam_released_from_a_digest_link_is_reinjected_and_audited() {
    let s = setup().await;
    let now = OffsetDateTime::now_utc();
    let ids = s
        .store
        .hold(&hold(SPAM_ID, "spam", Some("t1")), RAW, now)
        .await
        .unwrap();
    s.store
        .hold(&hold(VIRUS_ID, "malware", Some("t1")), RAW, now)
        .await
        .unwrap();

    assert_eq!(
        send_digests(&s.store, &s.spool, &s.links, &settings(), now)
            .await
            .unwrap(),
        1
    );
    // Not again within the interval.
    assert_eq!(
        send_digests(&s.store, &s.spool, &s.links, &settings(), now)
            .await
            .unwrap(),
        0
    );
    let digests = s.spool.list(SpoolState::Incoming).await.unwrap();
    assert_eq!(digests.len(), 1);
    let digest = &digests[0];
    assert_eq!(digest.rcpt_to, ["user@example.test"]);
    assert_eq!(digest.mail_from, "quarantine@mx.example.test");
    assert_eq!(digest.pipeline, "deliver");
    let body = s.spool.read_body(&digest.id).await.unwrap();
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("Auto-Submitted: auto-generated"), "{text}");
    let html = mail_parser::MessageParser::default()
        .parse(&body[..])
        .unwrap()
        .body_html(0)
        .unwrap()
        .into_owned();
    // Sender-controlled text is escaped, and only spam is offered to the user.
    assert!(
        html.contains("Cheap &#60;b&#62;pills") || html.contains("Cheap &lt;b&gt;pills"),
        "{html}"
    );
    assert_eq!(html.matches(">Release</a>").count(), 1, "{html}");
    let path = release_path(&body);

    // Following the link only asks for confirmation.
    let (status, page) = send(&s.app, Request::get(&path).body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(page.contains("<form method=\"post\">"), "{page}");
    assert_eq!(s.spool.list(SpoolState::Incoming).await.unwrap().len(), 1);

    let (status, page) = send(&s.app, Request::post(&path).body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(page.contains("released"), "{page}");

    // Re-injected for this recipient only, with the original bytes, marked to
    // skip policy.
    let released = s
        .spool
        .list(SpoolState::Incoming)
        .await
        .unwrap()
        .into_iter()
        .find(|env| env.pipeline == RELEASE_HAM_PIPELINE)
        .unwrap();
    assert_eq!(released.rcpt_to, ["user@example.test"]);
    assert_eq!(released.mail_from, "sender@outside.test");
    assert_eq!(released.tenant_id.as_deref(), Some("t1"));
    assert_eq!(
        released.prepend_headers,
        ["Authentication-Results: currawong.example.test; spf=pass\r\n"]
    );
    assert_eq!(s.spool.read_body(&released.id).await.unwrap(), RAW);
    let item = s.store.get(&ids[0]).unwrap().unwrap();
    assert_eq!(item.released_by.as_deref(), Some("user@example.test"));

    let events = s.store.audit_table().events().unwrap();
    let release = events.iter().find(|e| e.action == "release").unwrap();
    assert_eq!(release.actor, "user@example.test");
    assert_eq!(release.role, "end_user");
    assert_eq!(release.item_id, ids[0]);
    assert_eq!(release.detail.as_deref(), Some(released.id.as_str()));

    // The link works once.
    let (status, _) = send(&s.app, Request::post(&path).body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(
        s.spool
            .list(SpoolState::Incoming)
            .await
            .unwrap()
            .iter()
            .filter(|env| env.pipeline == RELEASE_HAM_PIPELINE)
            .count(),
        1
    );
}

#[tokio::test]
async fn end_users_get_403_on_virus_items() {
    let s = setup().await;
    let now = OffsetDateTime::now_utc();
    let ids = s
        .store
        .hold(&hold(VIRUS_ID, "malware", Some("t1")), RAW, now)
        .await
        .unwrap();
    let id = &ids[0];

    // Digests never link virus items, so forge a correctly signed one.
    let token = s.links.sign(&Link {
        item_id: id.clone(),
        recipient: "user@example.test".into(),
        action: LinkAction::Release,
        expires_at: now.unix_timestamp() + 3600,
    });
    let link = format!("/quarantine/link/{token}");
    let (status, page) = send(&s.app, Request::post(&link).body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{page}");

    let user = Principal::in_tenant("user@example.test", Role::EndUser, Some("t1"));
    let release = format!("/quarantine/items/{id}/release");
    let (status, _) = send(&s.app, post(&release, Some(&user), r#"{"reason":"mine"}"#)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let delete = format!("/quarantine/items/{id}/delete");
    let (status, _) = send(&s.app, post(&delete, Some(&user), "{}")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, list) = send(&s.app, {
        let mut request = Request::get("/quarantine/items")
            .body(Body::empty())
            .unwrap();
        request.extensions_mut().insert(user.clone());
        request
    })
    .await;
    assert_eq!(
        (status, list.as_str()),
        (StatusCode::OK, r#"{"items":[],"next":null}"#)
    );

    // No caller at all.
    let (status, _) = send(&s.app, post(&release, None, "{}")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Auditors read only; another tenant's admin sees nothing.
    let auditor = Principal::in_tenant("audit", Role::Auditor, Some("t1"));
    let (status, _) = send(&s.app, post(&release, Some(&auditor), r#"{"reason":"x"}"#)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let other = Principal::in_tenant("admin@t2", Role::TenantAdmin, Some("t2"));
    let (status, _) = send(&s.app, post(&release, Some(&other), r#"{"reason":"x"}"#)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(s.spool.list(SpoolState::Incoming).await.unwrap().is_empty());

    // The tenant admin can, with a reason.
    let admin = Principal::in_tenant("admin@t1", Role::TenantAdmin, Some("t1"));
    let (status, _) = send(&s.app, post(&release, Some(&admin), "{}")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = send(
        &s.app,
        post(
            &release,
            Some(&admin),
            r#"{"reason":"false positive, checked"}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(s.spool.list(SpoolState::Incoming).await.unwrap().len(), 1);

    let events = s.store.audit_table().events().unwrap();
    let actions: Vec<(&str, &str)> = events
        .iter()
        .map(|e| (e.action.as_str(), e.role.as_str()))
        .collect();
    assert_eq!(
        actions,
        [
            ("denied:release", "end_user"),
            ("denied:release", "end_user"),
            ("denied:delete", "end_user"),
            ("denied:release", "auditor"),
            ("denied:release", "tenant_admin"),
            ("release_started", "tenant_admin"),
            ("release", "tenant_admin"),
        ]
    );
    assert_eq!(
        events.last().unwrap().reason.as_deref(),
        Some("false positive, checked")
    );
}

#[tokio::test]
async fn expired_items_are_purged_from_db_and_blob_store() {
    let s = setup().await;
    let now = OffsetDateTime::now_utc();
    let old = s
        .store
        .hold(&hold(SPAM_ID, "spam", None), RAW, now - Duration::days(31))
        .await
        .unwrap();
    let fresh = s
        .store
        .hold(
            &hold(VIRUS_ID, "malware", None),
            RAW,
            now - Duration::days(1),
        )
        .await
        .unwrap();
    assert!(s.blobs.path(SPAM_ID).unwrap().exists());

    assert_eq!(s.store.purge(now).await.unwrap(), 1);
    assert!(s.store.get(&old[0]).unwrap().is_none());
    assert!(s.store.reason(SPAM_ID).is_err());
    assert!(!s.blobs.path(SPAM_ID).unwrap().exists());
    assert!(s.blobs.get(SPAM_ID).await.is_err());
    // Within retention: kept.
    assert!(s.store.get(&fresh[0]).unwrap().is_some());
    assert_eq!(s.blobs.get(VIRUS_ID).await.unwrap(), RAW);

    let events = s.store.audit_table().events().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(
        (events[0].action.as_str(), events[0].actor.as_str()),
        ("purge", "system")
    );
    assert_eq!(s.store.purge(now).await.unwrap(), 0);
}

#[tokio::test]
async fn holding_again_after_a_crash_adds_nothing_and_retention_is_per_queue() {
    let s = setup().await;
    let mut cfg = Config::default();
    cfg.quarantine
        .queue_retention_days
        .insert("malware".into(), 90);
    let store = s.store.clone().with_config(&cfg.quarantine);
    let now = OffsetDateTime::now_utc();
    let mut two = hold(SPAM_ID, "malware", None);
    two.recipients.push("other@example.test".into());
    let first = store.hold(&two, RAW, now).await.unwrap();
    let again = store.hold(&two, RAW, now).await.unwrap();
    assert_eq!(first, again);
    let item = store.get(&first[0]).unwrap().unwrap();
    assert_eq!(item.expires_at - item.created_at, 90 * 86_400);
    assert_eq!(item.subject, "Cheap <b>pills</b>");
    let admin = Principal::platform("root");
    let malware = ListQuery {
        queue: Some("Malware".into()),
        ..ListQuery::default()
    };
    assert_eq!(store.list(&admin, &malware).unwrap().items.len(), 2);

    // Deleting one recipient's copy keeps the bytes for the other.
    store
        .act(&s.spool, &admin, &first[0], LinkAction::Delete, None, now)
        .await
        .unwrap();
    assert!(s.blobs.get(SPAM_ID).await.is_ok());
    store
        .act(&s.spool, &admin, &first[1], LinkAction::Delete, None, now)
        .await
        .unwrap();
    assert!(s.blobs.get(SPAM_ID).await.is_err());
}

fn principal(actor: &str, role: Role, tenant: Option<&str>) -> Principal {
    match role {
        Role::PlatformAdmin => Principal::platform(actor),
        _ => Principal::in_tenant(actor, role, tenant),
    }
}

#[tokio::test]
async fn outbound_holds_notify_the_sender_and_never_the_external_recipient() {
    let s = setup().await;
    let now = OffsetDateTime::now_utc();
    let mut out = hold(SPAM_ID, "spam", Some("t1"));
    out.direction = Direction::Outbound;
    out.sender = "staff@example.test".into();
    out.recipients = vec!["victim@outside.test".into()];
    let ids = s.store.hold(&out, RAW, now).await.unwrap();

    assert_eq!(
        send_digests(&s.store, &s.spool, &s.links, &settings(), now)
            .await
            .unwrap(),
        1
    );
    let notices = s.spool.list(SpoolState::Incoming).await.unwrap();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].rcpt_to, ["staff@example.test"]);
    let body = s.spool.read_body(&notices[0].id).await.unwrap();
    let text = mail_parser::MessageParser::default()
        .parse(&body[..])
        .unwrap()
        .body_text(0)
        .unwrap()
        .into_owned();
    assert!(text.contains("To: victim@outside.test"), "{text}");
    assert!(!text.contains("/quarantine/link/"), "{text}");
    assert!(!String::from_utf8_lossy(&body).contains("/quarantine/link/"));

    // A correctly signed link for the external recipient is still refused,
    // and neither party sees the item as an end user.
    let token = s.links.sign(&Link {
        item_id: ids[0].clone(),
        recipient: "victim@outside.test".into(),
        action: LinkAction::Release,
        expires_at: now.unix_timestamp() + 3600,
    });
    let (status, _) = send(
        &s.app,
        Request::post(format!("/quarantine/link/{token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for actor in ["victim@outside.test", "staff@example.test"] {
        let user = principal(actor, Role::EndUser, Some("t1"));
        assert!(s
            .store
            .list(&user, &ListQuery::default())
            .unwrap()
            .items
            .is_empty());
        let err = s
            .store
            .act(&s.spool, &user, &ids[0], LinkAction::Release, None, now)
            .await
            .unwrap_err();
        assert!(matches!(err, QuarantineError::Forbidden), "{err:?}");
    }
    // An administrator can.
    let admin = principal("admin@t1", Role::TenantAdmin, Some("t1"));
    s.store
        .act(&s.spool, &admin, &ids[0], LinkAction::Release, None, now)
        .await
        .unwrap();
}

#[tokio::test]
async fn lists_are_scoped_in_the_query_searchable_and_paged() {
    let s = setup().await;
    let now = OffsetDateTime::now_utc();
    // Many newer items for another tenant must not crowd t1 out of a page.
    for n in 0..30u32 {
        let id = format!("01ARZ3NDEKTSV4RRFFQ69G{n:04}");
        let mut other = hold(&id, "spam", Some("t2"));
        other.recipients = vec![format!("u{n}@other.test")];
        s.store.hold(&other, RAW, now).await.unwrap();
    }
    let ids = [
        "01ARZ3NDEKTSV4RRFFQ69G5FA1",
        "01ARZ3NDEKTSV4RRFFQ69G5FA2",
        "01ARZ3NDEKTSV4RRFFQ69G5FA3",
    ];
    for (n, id) in ids.iter().enumerate() {
        let mut mine = hold(id, "spam", Some("t1"));
        mine.sender = format!("sender{n}@outside.test");
        let raw = format!("Subject: invoice {n}\r\n\r\nbody\r\n");
        let at = now - Duration::hours(10 + n as i64);
        s.store.hold(&mine, raw.as_bytes(), at).await.unwrap();
    }
    let admin = principal("admin@t1", Role::TenantAdmin, Some("t1"));
    let first = s
        .store
        .list(
            &admin,
            &ListQuery {
                limit: Some(2),
                ..ListQuery::default()
            },
        )
        .unwrap();
    assert_eq!(first.items.len(), 2);
    assert!(first
        .items
        .iter()
        .all(|i| i.tenant_id.as_deref() == Some("t1")));
    let second = s
        .store
        .list(
            &admin,
            &ListQuery {
                limit: Some(2),
                cursor: first.next.clone(),
                ..ListQuery::default()
            },
        )
        .unwrap();
    assert_eq!(second.items.len(), 1);
    assert_eq!(second.next, None);
    assert_ne!(second.items[0].id, first.items[0].id);

    let search = |query: ListQuery| s.store.list(&admin, &query).unwrap().items;
    let hit = search(ListQuery {
        subject: Some("voice 1".into()),
        ..ListQuery::default()
    });
    assert_eq!(hit.len(), 1);
    assert_eq!(hit[0].subject, "invoice 1");
    assert!(search(ListQuery {
        subject: Some("%".into()),
        ..ListQuery::default()
    })
    .is_empty());
    assert_eq!(
        search(ListQuery {
            sender: Some("SENDER2@outside.test".into()),
            ..ListQuery::default()
        })
        .len(),
        1
    );
    assert_eq!(
        search(ListQuery {
            since: Some((now - Duration::hours(11)).unix_timestamp()),
            ..ListQuery::default()
        })
        .len(),
        2
    );
    // An end user sees only their own inbound items.
    let user = principal("User@Example.test", Role::EndUser, Some("t1"));
    assert_eq!(
        s.store
            .list(&user, &ListQuery::default())
            .unwrap()
            .items
            .len(),
        3
    );
    let user = principal("u3@other.test", Role::EndUser, Some("t1"));
    assert!(s
        .store
        .list(&user, &ListQuery::default())
        .unwrap()
        .items
        .is_empty());
}

/// Fails while `fail` is set.
struct FlakyAudit {
    fail: AtomicBool,
    events: std::sync::Mutex<Vec<AuditEvent>>,
}

impl AuditSink for FlakyAudit {
    fn record(&self, event: &AuditEvent) -> Result<(), String> {
        if self.fail.load(Ordering::SeqCst) {
            return Err("audit store unavailable".into());
        }
        self.events.lock().unwrap().push(event.clone());
        Ok(())
    }
}

#[tokio::test]
async fn a_failed_audit_write_leaves_the_item_held_and_a_retry_completes() {
    let s = setup().await;
    let audit = Arc::new(FlakyAudit {
        fail: AtomicBool::new(true),
        events: std::sync::Mutex::new(Vec::new()),
    });
    let store = s.store.clone().with_audit(audit.clone());
    let now = OffsetDateTime::now_utc();
    let ids = store
        .hold(&hold(SPAM_ID, "spam", None), RAW, now)
        .await
        .unwrap();
    let admin = principal("root", Role::PlatformAdmin, None);
    for action in [LinkAction::Release, LinkAction::Delete] {
        let err = store
            .act(&s.spool, &admin, &ids[0], action, None, now)
            .await
            .unwrap_err();
        assert!(matches!(err, QuarantineError::Store(_)), "{err:?}");
        assert!(store.get(&ids[0]).unwrap().unwrap().held());
    }
    // Nothing was released without its audit row.
    assert!(s.spool.list(SpoolState::Incoming).await.unwrap().is_empty());
    assert!(s.blobs.get(SPAM_ID).await.is_ok());

    audit.fail.store(false, Ordering::SeqCst);
    let released = store
        .act(&s.spool, &admin, &ids[0], LinkAction::Release, None, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s.spool.list(SpoolState::Incoming).await.unwrap().len(), 1);
    let events = audit.events.lock().unwrap().clone();
    let actions: Vec<&str> = events.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(actions, ["release_started", "release"]);
    assert_eq!(events[1].detail.as_deref(), Some(released.as_str()));
}

/// File blobs whose delete fails for one key.
struct StuckBlob {
    inner: FsBlobStore,
    stuck: String,
}

#[async_trait::async_trait]
impl BlobStore for StuckBlob {
    async fn put(&self, key: &str, bytes: &[u8]) -> std::io::Result<()> {
        self.inner.put(key, bytes).await
    }
    async fn get(&self, key: &str) -> std::io::Result<Vec<u8>> {
        self.inner.get(key).await
    }
    async fn delete(&self, key: &str) -> std::io::Result<()> {
        if key == self.stuck {
            return Err(std::io::Error::other("bucket unavailable"));
        }
        self.inner.delete(key).await
    }
}

#[tokio::test]
async fn purge_continues_past_a_failing_item_and_expired_items_cannot_be_released() {
    let s = setup().await;
    let store = s.store.clone().with_blobs(Arc::new(StuckBlob {
        inner: s.blobs.clone(),
        stuck: SPAM_ID.into(),
    }));
    let now = OffsetDateTime::now_utc();
    let old = now - Duration::days(31);
    let stuck = store
        .hold(&hold(SPAM_ID, "spam", None), RAW, old)
        .await
        .unwrap();
    let gone = store
        .hold(&hold(VIRUS_ID, "virus", None), RAW, old)
        .await
        .unwrap();

    // Expired but not yet purged: nobody can release it.
    let admin = principal("root", Role::PlatformAdmin, None);
    let err = store
        .act(&s.spool, &admin, &stuck[0], LinkAction::Release, None, now)
        .await
        .unwrap_err();
    assert!(matches!(err, QuarantineError::NotFound), "{err:?}");

    assert_eq!(store.purge(now).await.unwrap(), 1);
    assert!(store.get(&gone[0]).unwrap().is_none());
    assert!(s.blobs.get(VIRUS_ID).await.is_err());
    // The failing item is kept, bytes and row, for the next pass.
    assert!(store.get(&stuck[0]).unwrap().is_some());
    assert!(s.blobs.get(SPAM_ID).await.is_ok());
    assert!(s.spool.list(SpoolState::Incoming).await.unwrap().is_empty());
}

#[tokio::test]
async fn the_blob_goes_when_the_last_recipient_is_released() {
    let s = setup().await;
    let now = OffsetDateTime::now_utc();
    let mut two = hold(SPAM_ID, "spam", None);
    two.recipients.push("other@example.test".into());
    let ids = s.store.hold(&two, RAW, now).await.unwrap();
    let admin = principal("root", Role::PlatformAdmin, None);
    s.store
        .act(&s.spool, &admin, &ids[0], LinkAction::Release, None, now)
        .await
        .unwrap();
    assert!(s.blobs.get(SPAM_ID).await.is_ok());
    s.store
        .act(&s.spool, &admin, &ids[1], LinkAction::Release, None, now)
        .await
        .unwrap();
    assert!(s.blobs.get(SPAM_ID).await.is_err());
    // Both re-injected copies carry the bytes.
    for env in s.spool.list(SpoolState::Incoming).await.unwrap() {
        assert_eq!(s.spool.read_body(&env.id).await.unwrap(), RAW);
        assert_eq!(env.pipeline, RELEASE_HAM_PIPELINE);
    }
}

#[tokio::test]
async fn queue_names_are_canonical_and_virus_and_pspf_need_an_admin() {
    let s = setup().await;
    let mut cfg = Config::default();
    cfg.quarantine.user_release_queues = vec!["SPAM".into()];
    cfg.quarantine
        .queue_retention_days
        .insert("Virus".into(), 90);
    let store = s.store.clone().with_config(&cfg.quarantine);
    let now = OffsetDateTime::now_utc();
    let mut score = hold("01ARZ3NDEKTSV4RRFFQ69G5FAX", "Spam ", None);
    score.score = Some(9.5);
    let spam = store.hold(&score, RAW, now).await.unwrap();
    let virus = store
        .hold(&hold(VIRUS_ID, " Virus", None), RAW, now)
        .await
        .unwrap();
    let pspf = store
        .hold(&hold(SPAM_ID, "PSPF", None), RAW, now)
        .await
        .unwrap();
    let item = store.get(&virus[0]).unwrap().unwrap();
    assert_eq!(item.queue, "virus");
    assert_eq!(item.expires_at - item.created_at, 90 * 86_400);
    assert_eq!(store.get(&spam[0]).unwrap().unwrap().score, Some(9.5));

    let user = principal("user@example.test", Role::EndUser, None);
    for id in [&virus[0], &pspf[0]] {
        let err = store
            .act(&s.spool, &user, id, LinkAction::Release, Some("mine"), now)
            .await
            .unwrap_err();
        assert!(matches!(err, QuarantineError::Forbidden), "{err:?}");
        let err = store
            .act(&s.spool, &user, id, LinkAction::Delete, None, now)
            .await
            .unwrap_err();
        assert!(matches!(err, QuarantineError::Forbidden), "{err:?}");
    }
    // "SPAM" in config matches the "spam" queue for end users.
    store
        .act(&s.spool, &user, &spam[0], LinkAction::Delete, None, now)
        .await
        .unwrap();
    let admin = principal("root", Role::PlatformAdmin, None);
    let err = store
        .act(&s.spool, &admin, &pspf[0], LinkAction::Release, None, now)
        .await
        .unwrap_err();
    assert!(matches!(err, QuarantineError::BadRequest(_)), "{err:?}");
    store
        .act(
            &s.spool,
            &admin,
            &pspf[0],
            LinkAction::Release,
            Some("cleared"),
            now,
        )
        .await
        .unwrap();
    // Not a spam release, so it does not train the classifier.
    let released = s.spool.list(SpoolState::Incoming).await.unwrap();
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].pipeline, RELEASE_PIPELINE);
    let actions: Vec<String> = store
        .audit_table()
        .events()
        .unwrap()
        .into_iter()
        .map(|e| e.action)
        .collect();
    assert_eq!(
        actions,
        [
            "denied:release",
            "denied:delete",
            "denied:release",
            "denied:delete",
            "delete_started",
            "delete",
            "release_started",
            "release"
        ]
    );
}

fn digest_text(body: &[u8]) -> String {
    mail_parser::MessageParser::default()
        .parse(body)
        .unwrap()
        .body_text(0)
        .unwrap()
        .into_owned()
}

fn numbered(n: usize) -> String {
    format!("01ARZ3NDEKTSV4RRFFQ6{n:06}")
}

#[tokio::test]
async fn digests_are_capped_and_the_rest_wait_for_the_next_run() {
    let s = setup().await;
    let now = OffsetDateTime::now_utc();
    for n in 0..MAX_ENTRIES + 5 {
        s.store
            .hold(&hold(&numbered(n), "spam", None), RAW, now)
            .await
            .unwrap();
    }
    assert_eq!(
        send_digests(&s.store, &s.spool, &s.links, &settings(), now)
            .await
            .unwrap(),
        1
    );
    let first = s.spool.list(SpoolState::Incoming).await.unwrap();
    let text = digest_text(&s.spool.read_body(&first[0].id).await.unwrap());
    assert_eq!(text.matches("Release: ").count(), MAX_ENTRIES);
    assert!(
        text.contains("5 more held messages are not listed"),
        "{text}"
    );

    let later = now + Duration::hours(25);
    assert_eq!(
        send_digests(&s.store, &s.spool, &s.links, &settings(), later)
            .await
            .unwrap(),
        1
    );
    let all = s.spool.list(SpoolState::Incoming).await.unwrap();
    let second = all.iter().find(|env| env.id != first[0].id).unwrap();
    let text = digest_text(&s.spool.read_body(&second.id).await.unwrap());
    assert_eq!(text.matches("Release: ").count(), 5);
    assert!(!text.contains("more held messages"), "{text}");
}

#[tokio::test]
async fn an_unknown_direction_is_treated_as_outbound() {
    let s = setup().await;
    let now = OffsetDateTime::now_utc();
    let ids = s
        .store
        .hold(&hold(SPAM_ID, "spam", None), RAW, now)
        .await
        .unwrap();
    let conn = rusqlite::Connection::open(s._dir.path().join("held/quarantine.sqlite")).unwrap();
    conn.execute("UPDATE quarantine SET direction = 'relay'", [])
        .unwrap();
    assert_eq!(
        s.store.get(&ids[0]).unwrap().unwrap().direction,
        Direction::Outbound
    );
    let user = principal("user@example.test", Role::EndUser, None);
    let err = s
        .store
        .act(&s.spool, &user, &ids[0], LinkAction::Release, None, now)
        .await
        .unwrap_err();
    assert!(matches!(err, QuarantineError::Forbidden), "{err:?}");
}

#[tokio::test]
async fn null_sender_outbound_holds_get_no_notice() {
    let s = setup().await;
    let now = OffsetDateTime::now_utc();
    for (id, sender) in [(SPAM_ID, ""), (VIRUS_ID, "<>")] {
        let mut out = hold(id, "spam", Some("t1"));
        out.direction = Direction::Outbound;
        out.sender = sender.into();
        s.store.hold(&out, RAW, now).await.unwrap();
    }
    assert_eq!(
        send_digests(&s.store, &s.spool, &s.links, &settings(), now)
            .await
            .unwrap(),
        0
    );
    let later = now + Duration::hours(25);
    assert_eq!(
        send_digests(&s.store, &s.spool, &s.links, &settings(), later)
            .await
            .unwrap(),
        0
    );
    assert!(s.spool.list(SpoolState::Incoming).await.unwrap().is_empty());
}

#[tokio::test]
async fn one_failing_digest_does_not_stop_the_others() {
    use sha2::Digest;
    let s = setup().await;
    let now = OffsetDateTime::now_utc();
    let broken = s
        .store
        .hold(&hold(SPAM_ID, "spam", Some("a-tenant")), RAW, now)
        .await
        .unwrap();
    let mut other = hold(VIRUS_ID, "spam", Some("b-tenant"));
    other.recipients = vec!["other@example.test".into()];
    s.store.hold(&other, RAW, now).await.unwrap();
    // A corrupt spool envelope under the first group's digest id makes that
    // group fail.
    let id =
        hex::encode_upper(sha2::Sha256::digest(format!("{}\ndigest", broken[0])))[..26].to_string();
    let incoming = s.spool.root().join("incoming");
    std::fs::write(incoming.join(format!("{id}.json")), b"not json").unwrap();
    std::fs::write(incoming.join(format!("{id}.eml")), RAW).unwrap();

    assert_eq!(
        send_digests(&s.store, &s.spool, &s.links, &settings(), now)
            .await
            .unwrap(),
        1
    );
    let queued: Vec<_> = s
        .spool
        .list(SpoolState::Incoming)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|env| env.rcpt_to == ["other@example.test"])
        .collect();
    assert_eq!(queued.len(), 1);
}

#[tokio::test]
async fn lists_show_held_items_unless_asked_for_all() {
    let s = setup().await;
    let now = OffsetDateTime::now_utc();
    let ids = s
        .store
        .hold(&hold(SPAM_ID, "spam", None), RAW, now)
        .await
        .unwrap();
    s.store
        .hold(&hold(VIRUS_ID, "spam", None), RAW, now)
        .await
        .unwrap();
    let admin = principal("root", Role::PlatformAdmin, None);
    s.store
        .act(&s.spool, &admin, &ids[0], LinkAction::Delete, None, now)
        .await
        .unwrap();
    assert_eq!(
        s.store
            .list(&admin, &ListQuery::default())
            .unwrap()
            .items
            .len(),
        1
    );
    let all = ListQuery {
        all: true,
        ..ListQuery::default()
    };
    assert_eq!(s.store.list(&admin, &all).unwrap().items.len(), 2);
}

#[tokio::test]
async fn release_keeps_the_policy_tls_and_encryption_requirements() {
    let s = setup().await;
    let now = OffsetDateTime::now_utc();
    let held = Hold {
        tls: TlsRequirement::Required,
        encrypt: Some(EncryptMode::Portal),
        ..hold(SPAM_ID, "dlp", None)
    };
    let ids = s.store.hold(&held, RAW, now).await.unwrap();
    let item = s.store.get(&ids[0]).unwrap().unwrap();
    assert_eq!(item.tls, TlsRequirement::Required);
    assert_eq!(item.encrypt, Some(EncryptMode::Portal));
    let admin = principal("admin@example.test", Role::PlatformAdmin, None);
    let released = s
        .store
        .act(&s.spool, &admin, &ids[0], LinkAction::Release, None, now)
        .await
        .unwrap()
        .unwrap();
    let env = s.spool.load(&released).await.unwrap();
    assert_eq!(env.tls, TlsRequirement::Required);
    assert_eq!(env.pipeline, RELEASE_PIPELINE);
    // The scheduler finds the requirements from the released message.
    let found = s.store.released_item(&env).unwrap().unwrap();
    assert_eq!(found.id, ids[0]);
    assert_eq!(found.encrypt, Some(EncryptMode::Portal));
    let mut other = env.clone();
    other.id = MessageId("01ARZ3NDEKTSV4RRFFQ69G5FAX".into());
    assert!(s.store.released_item(&other).unwrap().is_none());
}

#[test]
fn old_rows_migrate_with_safe_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("quarantine.sqlite");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(include_str!("../migrations/0001_quarantine.sql"))
            .unwrap();
        conn.pragma_update(None, "user_version", 1).unwrap();
        for (id, reason) in [
            ("plain", "spam-test (queue spam)"),
            (
                "smime",
                "encrypt_smime: no S/MIME certificate for a@b.test (queue policy)",
            ),
            (
                "portal",
                "encrypt: the encryption portal is not enabled (queue policy)",
            ),
        ] {
            conn.execute(
                "INSERT INTO quarantine (id, tenant_id, message_id, queue, recipient, sender,
                 subject, score, reason, reasons_json, direction, headers_json, created_at,
                 expires_at) VALUES (?1, NULL, ?2, 'policy', 'a@b.test', 's@c.test', '', NULL,
                 ?3, '[]', 'outbound', '[]', 0, 9999999999)",
                rusqlite::params![id, SPAM_ID, reason],
            )
            .unwrap();
        }
    }
    let store = QuarantineStore::open(dir.path()).unwrap();
    let get = |id: &str| store.get(id).unwrap().unwrap();
    for id in ["plain", "smime", "portal"] {
        assert_eq!(get(id).tls, TlsRequirement::None, "{id}");
    }
    assert_eq!(get("plain").encrypt, None);
    assert_eq!(get("smime").encrypt, Some(EncryptMode::Smime));
    // Either form will do; it is never sent in clear.
    assert_eq!(get("portal").encrypt, Some(EncryptMode::Auto));
    let conn = rusqlite::Connection::open(&path).unwrap();
    let version: u32 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 2);
    // Opening again runs nothing twice.
    drop(store);
    QuarantineStore::open(dir.path()).unwrap();
}

#[test]
fn a_migration_that_stops_part_way_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let conn = rusqlite::Connection::open(dir.path().join("quarantine.sqlite")).unwrap();
    conn.execute_batch(include_str!("../migrations/0001_quarantine.sql"))
        .unwrap();
    // The second step adds `tls`, then fails on this column.
    conn.execute_batch("ALTER TABLE quarantine ADD COLUMN encrypt TEXT; PRAGMA user_version = 1;")
        .unwrap();
    QuarantineStore::open(dir.path()).unwrap_err();
    let (version, tls): (u32, bool) = conn
        .query_row(
            "SELECT (SELECT user_version FROM pragma_user_version),
             EXISTS (SELECT 1 FROM pragma_table_info('quarantine') WHERE name = 'tls')",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!((version, tls), (1, false));
    // With the obstacle gone, the step runs in full.
    conn.execute_batch("ALTER TABLE quarantine DROP COLUMN encrypt")
        .unwrap();
    QuarantineStore::open(dir.path()).unwrap();
}

#[tokio::test]
async fn digests_and_link_pages_carry_the_tenants_brand() {
    use currawong_store::{branding::check_logo, Branding, NewTenant, State, TenantKind};
    let mut s = setup().await;
    let state = State::in_memory().unwrap();
    let new = NewTenant {
        id: "t1".into(),
        parent_id: None,
        kind: TenantKind::Customer,
        name: "T1".into(),
        trusted_cidrs: Vec::new(),
    };
    state.tenants.create(&new).unwrap();
    let brand = Branding {
        display_name: "Banksia Shire".into(),
        primary_colour: "#7a1f5c".into(),
        support_email: "help@banksia.example".into(),
        logo: Some(check_logo(b"\x89PNG\r\n\x1a\nrest".to_vec()).unwrap()),
    };
    state.branding.set("t1", &brand).unwrap();
    s.store = s
        .store
        .with_brands(currawong_quarantine::brand::Brands::new(state.branding));
    let app = router(HttpState {
        store: s.store.clone(),
        spool: Arc::clone(&s.spool),
        links: s.links.clone(),
    });
    let now = OffsetDateTime::now_utc();
    s.store
        .hold(&hold(SPAM_ID, "spam", Some("t1")), RAW, now)
        .await
        .unwrap();
    send_digests(&s.store, &s.spool, &s.links, &settings(), now)
        .await
        .unwrap();
    let digest = s.spool.list(SpoolState::Incoming).await.unwrap().remove(0);
    let body = s.spool.read_body(&digest.id).await.unwrap();
    let mail = mail_parser::MessageParser::default()
        .parse(&body[..])
        .unwrap();
    let from = mail.from().unwrap().first().unwrap();
    assert_eq!(from.name(), Some("Banksia Shire"));
    assert_eq!(from.address(), Some("quarantine@mx.example.test"));
    let html = mail.body_html(0).unwrap().into_owned();
    for part in [
        "Banksia Shire",
        "#7a1f5c",
        "cid:logo",
        "help@banksia.example",
    ] {
        assert!(html.contains(part), "{part}: {html}");
    }
    assert!(mail.body_text(0).unwrap().contains("Banksia Shire"));
    let logo = mail.parts().find(|p| p.content_id() == Some("logo"));
    assert!(logo.is_some(), "the logo travels with the mail");

    let link = html.split("/quarantine/link/").nth(1).unwrap();
    let path = format!("/quarantine/link/{}", link.split('"').next().unwrap());
    let get = Request::get(&path).body(Body::empty()).unwrap();
    let (status, page) = send(&app, get).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Banksia Shire") && page.contains("Release and deliver"));
    let bad = Request::get("/quarantine/link/nonsense")
        .body(Body::empty())
        .unwrap();
    let (_, page) = send(&app, bad).await;
    assert!(page.contains("Currawong") && !page.contains("Banksia"));
}

/// Somebody waits for an answer to mail that never left. They hear of it soon,
/// not with the next morning's digests, and not for each message.
#[tokio::test]
async fn a_sender_hears_soon_of_held_mail_and_once_an_hour() {
    let s = setup().await;
    // Not over seven in the morning, when digests go.
    let start = time::macros::datetime!(2026-12-28 10:00 +11);
    let send = async |at: OffsetDateTime| {
        send_digests(&s.store, &s.spool, &s.links, &settings(), at)
            .await
            .unwrap()
    };
    // The digests of the day are out.
    assert_eq!(send(start).await, 0);
    for n in 0..3 {
        let mut out = hold(&numbered(n), "dlp", Some("t1"));
        out.direction = Direction::Outbound;
        out.sender = "staff@example.test".into();
        out.recipients = vec!["partner@outside.test".into()];
        let at = start + Duration::minutes(5 * n as i64);
        s.store.hold(&out, RAW, at).await.unwrap();
        s.store
            .hold(&hold(&numbered(n + 10), "spam", Some("t1")), RAW, at)
            .await
            .unwrap();
        // The first at once, the others together an hour later.
        assert_eq!(send(at).await, usize::from(n == 0), "{n}");
    }
    assert_eq!(send(start + Duration::minutes(59)).await, 0);
    assert_eq!(send(start + Duration::minutes(61)).await, 1);
    let sent = s.spool.list(SpoolState::Incoming).await.unwrap();
    assert_eq!(sent.len(), 2);
    assert!(sent.iter().all(|env| env.rcpt_to == ["staff@example.test"]));
}
