//! Gmail and Directory API provider against in-process services.
mod support;

use aws_lc_rs::{
    encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der},
    rsa::KeySize,
    signature::{KeyPair, RsaKeyPair, UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256},
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use currawong_core::config::{GoogleWorkspaceConfig, RemovalMode};
use currawong_integrations::{
    credentials::google_secret,
    gworkspace::GoogleWorkspace,
    mailbox::{MailboxProvider, ProviderError},
};
use currawong_store::State;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use support::{guard, Reply, Request, Server};

const ID: &str = "<CAF+1&b=2@mail.example.net>";

/// `(id, user, Message-ID, labels)`
type Mail = (String, String, String, Vec<&'static str>);

struct Google {
    public_key: Vec<u8>,
    mail: Vec<Mail>,
    /// Users whose tokens are refused.
    suspended: Vec<&'static str>,
}

struct Setup {
    server: Server,
    google: Arc<Mutex<Google>>,
    state: State,
    key: String,
    _dir: tempfile::TempDir,
}

/// Check the assertion as Google does, and issue a token naming its subject.
fn token(google: &Google, request: &Request) -> Reply {
    let form: std::collections::BTreeMap<String, String> =
        url::form_urlencoded::parse(request.body.as_bytes())
            .into_owned()
            .collect();
    assert_eq!(
        form["grant_type"],
        "urn:ietf:params:oauth:grant-type:jwt-bearer"
    );
    let (signed, signature) = form["assertion"].rsplit_once('.').unwrap();
    let valid = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &google.public_key).verify(
        signed.as_bytes(),
        &URL_SAFE_NO_PAD.decode(signature).unwrap(),
    );
    if valid.is_err() {
        return Reply::json(400, json!({ "error": "invalid_grant" }));
    }
    let part = |n: usize| -> Value {
        let text = signed.split('.').nth(n).unwrap();
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(text).unwrap()).unwrap()
    };
    let (header, claims) = (part(0), part(1));
    assert_eq!(
        (&header["alg"], &header["kid"]),
        (&json!("RS256"), &json!("key-1"))
    );
    assert_eq!(claims["iss"], "currawong@project.iam.gserviceaccount.com");
    assert!(claims["aud"].as_str().unwrap().ends_with("/token"));
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        3600
    );
    let subject = claims["sub"].as_str().unwrap();
    if google.suspended.contains(&subject) {
        return Reply::json(
            400,
            json!({ "error": "invalid_grant", "error_description": "Invalid email" }),
        );
    }
    let scope = claims["scope"].as_str().unwrap();
    let kind = if scope.contains("gmail.modify") {
        "gmail"
    } else {
        "directory"
    };
    Reply::json(
        200,
        json!({ "access_token": format!("{kind}:{subject}"), "expires_in": 3599 }),
    )
}

fn users() -> Vec<Value> {
    vec![
        json!({ "id": "1", "primaryEmail": "sam@agency.example", "name": { "fullName": "Sam Lee" },
                "aliases": ["s.lee@agency.example"],
                "nonEditableAliases": ["sam@alias.example"] }),
        json!({ "id": "2", "primaryEmail": "kim@agency.example", "name": { "fullName": "Kim Tran" } }),
        json!({ "id": "3", "primaryEmail": "ana@agency.example", "name": { "fullName": "Ana Diaz" } }),
    ]
}

fn list(request: &Request, name: &str, all: Vec<Value>) -> Reply {
    let skip: usize = request.query("pageToken").parse().unwrap_or(0);
    let mut body = json!({ "kind": "admin#directory" });
    if !all.is_empty() {
        body[name] = json!(all.iter().skip(skip).take(2).collect::<Vec<_>>());
    }
    if skip + 2 < all.len() {
        body["nextPageToken"] = json!((skip + 2).to_string());
    }
    Reply::json(200, body)
}

fn answer(google: &mut Google, request: &Request) -> Reply {
    if request.segments() == ["token"] {
        return token(google, request);
    }
    let bearer = request.header("authorization").to_string();
    let missing = || Reply::json(404, json!({ "error": { "message": "Not Found" } }));
    match (request.method.as_str(), request.segments().as_slice()) {
        ("GET", ["admin", "directory", "v1", rest @ ..]) => {
            assert_eq!(bearer, "Bearer directory:admin@agency.example");
            match rest {
                ["users"] => list(request, "users", users()),
                ["users", key] => users()
                    .into_iter()
                    .find(|user| {
                        user["primaryEmail"] == *key
                            || user["aliases"]
                                .as_array()
                                .is_some_and(|all| all.contains(&json!(key)))
                    })
                    .map_or_else(missing, |user| Reply::json(200, user)),
                ["groups"] => list(
                    request,
                    "groups",
                    vec![json!({ "email": "exec@agency.example",
                                 "aliases": ["board@agency.example"] })],
                ),
                ["groups", "exec@agency.example", "members"] => {
                    assert_eq!(request.query("includeDerivedMembership"), "true");
                    list(
                        request,
                        "members",
                        vec![
                            json!({ "id": "9", "email": "nested@agency.example", "type": "GROUP" }),
                            json!({ "id": "2", "email": "kim@agency.example", "type": "USER" }),
                            json!({ "id": "3", "email": "ana@agency.example", "type": "USER" }),
                        ],
                    )
                }
                _ => missing(),
            }
        }
        (method, ["gmail", "v1", "users", user, "messages", rest @ ..]) => {
            assert_eq!(bearer, format!("Bearer gmail:{user}"));
            match (method, rest) {
                ("GET", []) => {
                    assert_eq!(request.query("includeSpamTrash"), "true");
                    // Loose on purpose: the provider has to check each result.
                    assert!(request.query("q").starts_with("rfc822msgid:"));
                    let ids = google.mail.iter().filter(|mail| mail.1 == *user);
                    list(
                        request,
                        "messages",
                        ids.map(|mail| json!({ "id": mail.0, "threadId": "t" }))
                            .collect(),
                    )
                }
                ("GET", [id]) => {
                    let mail = google.mail.iter().find(|mail| mail.0 == *id).unwrap();
                    Reply::json(
                        200,
                        json!({
                            "id": mail.0, "labelIds": mail.3, "internalDate": "1792195200123",
                            "payload": { "headers": [{ "name": "Message-Id", "value": mail.2 }] },
                        }),
                    )
                }
                ("POST", [id, "trash"]) => {
                    assert_eq!(request.header("content-length"), "0");
                    match google.mail.iter_mut().find(|mail| mail.0 == *id) {
                        Some(mail) => {
                            mail.3 = vec!["TRASH"];
                            Reply::json(200, json!({ "id": id }))
                        }
                        None => missing(),
                    }
                }
                _ => missing(),
            }
        }
        _ => missing(),
    }
}

impl Setup {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let der: Pkcs8V1Der = pair.as_der().unwrap();
        let public: PublicKeyX509Der = pair.public_key().as_der().unwrap();
        let key = json!({
            "type": "service_account", "private_key_id": "key-1",
            "client_email": "currawong@project.iam.gserviceaccount.com",
            "private_key": format!(
                "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                STANDARD.encode(der.as_ref())
            ),
        })
        .to_string();
        let google = Arc::new(Mutex::new(Google {
            public_key: public.as_ref().to_vec(),
            mail: Vec::new(),
            suspended: Vec::new(),
        }));
        let shared = Arc::clone(&google);
        let server = Server::start(dir.path(), move |request| {
            answer(&mut shared.lock().unwrap(), request)
        })
        .await;
        let state = State::in_memory().unwrap();
        state
            .secrets
            .put(&google_secret("agency"), key.as_bytes())
            .unwrap();
        Self {
            server,
            google,
            state,
            key,
            _dir: dir,
        }
    }

    fn provider(&self) -> GoogleWorkspace {
        let cfg: GoogleWorkspaceConfig = toml::from_str(&format!(
            "tenant = \"agency\"\nadmin_user = \"admin@agency.example\"\n\
             vip_group = \"exec@agency.example\"\ntoken_url = {url:?}\ngmail_url = {url:?}\n\
             directory_url = {url:?}\nca_file = {ca:?}\n",
            url = self.server.url("/"),
            ca = self.server.ca_file,
        ))
        .unwrap();
        GoogleWorkspace::new(&cfg, &guard(), &self.state).unwrap()
    }

    fn mail(&self, all: &[(&str, &str, &str, &'static str)]) {
        self.google.lock().unwrap().mail = all
            .iter()
            .map(|(id, user, mid, label)| {
                (
                    id.to_string(),
                    user.to_string(),
                    mid.to_string(),
                    vec![*label],
                )
            })
            .collect();
    }
}

#[tokio::test]
async fn a_message_is_trashed_as_its_own_user_and_nothing_else_is() {
    let setup = Setup::new().await;
    setup.mail(&[
        ("a", "sam@agency.example", ID, "INBOX"),
        (
            "b",
            "sam@agency.example",
            "<other@mail.example.net>",
            "INBOX",
        ),
        ("c", "sam@agency.example", ID, "Projects"),
        ("d", "sam@agency.example", ID, "TRASH"),
        ("e", "kim@agency.example", ID, "INBOX"),
    ]);
    let provider = setup.provider();
    let found = provider.find("s.lee@agency.example", ID).await.unwrap();
    let ids: Vec<&str> = found.items.iter().map(|item| item.id.as_str()).collect();
    assert_eq!((ids, found.already_removed), (vec!["a", "c"], 1));
    assert_eq!(found.items[0].received_at, Some(1_792_195_200));
    for item in &found.items {
        provider
            .remove(item, RemovalMode::QuarantineFolder)
            .await
            .unwrap();
    }
    let again = provider.find("sam@agency.example", ID).await.unwrap();
    assert_eq!((again.items.len(), again.already_removed), (0, 3));
    let trashed: Vec<String> = setup
        .google
        .lock()
        .unwrap()
        .mail
        .iter()
        .filter(|mail| mail.3 == ["TRASH"])
        .map(|mail| mail.0.clone())
        .collect();
    assert_eq!(trashed, ["a", "c", "d"]);
    // One token for the directory and one for the mailbox.
    assert_eq!(setup.server.count(|r| r.segments() == ["token"]), 2);
}

#[tokio::test]
async fn a_message_id_cannot_widen_the_search() {
    let setup = Setup::new().await;
    let provider = setup.provider();
    provider
        .find("sam@agency.example", "<x@y> OR in:inbox")
        .await
        .unwrap();
    assert_eq!(
        setup
            .server
            .count(|r| r.query("q") == "rfc822msgid:\"<x@y> OR in:inbox\""),
        1
    );
    let err = provider
        .find("sam@agency.example", "<x\" OR in:inbox \"@y>")
        .await
        .unwrap_err();
    assert!(err.is_final(), "{err}");
}

#[tokio::test]
async fn missing_and_suspended_users_do_not_look_like_an_outage() {
    let setup = Setup::new().await;
    setup.google.lock().unwrap().suspended = vec!["kim@agency.example"];
    let provider = setup.provider();
    let err = provider
        .find("nobody@agency.example", ID)
        .await
        .unwrap_err();
    assert!(matches!(err, ProviderError::NoMailbox), "{err}");
    let err = provider.find("kim@agency.example", ID).await.unwrap_err();
    assert!(matches!(err, ProviderError::Retry(_)), "{err}");
}

#[tokio::test]
async fn a_bad_key_is_reported_without_quoting_it() {
    let setup = Setup::new().await;
    let provider = setup.provider();
    let bad = setup.key.replace("BEGIN PRIVATE", "BEGIN PUBLIC");
    for key in ["{\"private_key\": \"do-not-print\"", bad.as_str()] {
        setup
            .state
            .secrets
            .put(&google_secret("agency"), key.as_bytes())
            .unwrap();
        let err = provider.sync_directory().await.unwrap_err();
        let text = format!("{err} {provider:?}");
        assert!(matches!(err, ProviderError::Auth(_)), "{text}");
        assert!(
            !text.contains("do-not-print") && !text.contains("MII"),
            "{text}"
        );
    }
}

#[tokio::test]
async fn a_sync_lists_users_aliases_and_groups_and_marks_vips() {
    let setup = Setup::new().await;
    let provider = setup.provider();
    let mut all = provider.sync_directory().await.unwrap();
    all.sort_by(|a, b| a.address.cmp(&b.address));
    let shown: Vec<_> = all
        .iter()
        .map(|r| {
            (
                r.address.as_str(),
                r.mailbox.as_str(),
                r.name.as_str(),
                r.vip,
            )
        })
        .collect();
    assert_eq!(
        shown,
        [
            ("ana@agency.example", "ana@agency.example", "Ana Diaz", true),
            ("board@agency.example", "exec@agency.example", "", false),
            ("exec@agency.example", "exec@agency.example", "", false),
            ("kim@agency.example", "kim@agency.example", "Kim Tran", true),
            (
                "s.lee@agency.example",
                "sam@agency.example",
                "Sam Lee",
                false
            ),
            ("sam@agency.example", "sam@agency.example", "Sam Lee", false),
            ("sam@alias.example", "sam@agency.example", "Sam Lee", false),
        ]
    );
    let group = provider.members("exec@agency.example").await.unwrap();
    assert_eq!(
        group.unwrap().addresses,
        ["kim@agency.example", "ana@agency.example"]
    );
    assert!(provider
        .members("sam@agency.example")
        .await
        .unwrap()
        .is_none());
}
