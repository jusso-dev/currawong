//! Exchange Web Services provider against recorded-style SOAP replies.
#![cfg(feature = "ews")]
mod support;

use currawong_core::{
    config::{ExchangeEwsConfig, MailboxesConfig, RemovalMode, TenantConfig},
    VerdictSink,
};
use currawong_integrations::{
    credentials::ews_secret,
    exchange_ews::ExchangeEws,
    mailbox::{MailboxProvider, ProviderError, Router},
};
use currawong_store::State;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use support::{
    graph::received,
    guard,
    rig::{engine, finish, malicious, results, Logged},
    Reply, Request, Server,
};

const FOLDER: &str = "Currawong Quarantine";
const ID: &str = "<order-1&'x@mail.example.net>";
const PASSWORD: &str = "svc-password-value";

fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/ews")
        .join(name);
    std::fs::read_to_string(path)
        .unwrap()
        .replace("RECEIVED", &received(0))
}

#[derive(Default)]
struct Exchange {
    /// Mailboxes whose copy was moved, and the request that moved it.
    moved: HashMap<String, String>,
    /// Mailboxes that have our folder, and the request that made it.
    folders: HashMap<String, String>,
    /// A reply to give instead, by operation.
    instead: HashMap<&'static str, (u16, &'static str)>,
    page_folders: bool,
}

struct Setup {
    server: Server,
    exchange: Arc<Mutex<Exchange>>,
    state: State,
    _dir: tempfile::TempDir,
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    text.split_once(start)
        .and_then(|(_, rest)| rest.split_once(end))
        .map_or("", |(inside, _)| inside)
}

fn answer(exchange: &mut Exchange, request: &Request) -> Reply {
    use base64::Engine;
    let expected = format!("AGENCY\\svc-currawong:{PASSWORD}");
    let expected = base64::engine::general_purpose::STANDARD.encode(expected);
    if request.header("authorization") != format!("Basic {expected}") {
        return Reply::new(401, "");
    }
    assert_eq!(request.segments(), ["EWS", "Exchange.asmx"]);
    let body = request.body.as_str();
    let operation = between(body, "<soap:Body><m:", ">")
        .split(' ')
        .next()
        .unwrap()
        .to_string();
    if let Some((status, name)) = exchange.instead.get(operation.as_str()) {
        return Reply::new(*status, fixture(name));
    }
    let mailbox = between(body, "<t:SmtpAddress>", "<").to_string();
    let name = match operation.as_str() {
        "FindFolder" if body.contains("Traversal=\"Deep\"") => {
            let all = fixture("find_folder_deep.xml");
            // Two pages with the same folders on each.
            let first = exchange.page_folders && body.contains("Offset=\"0\"");
            return Reply::new(
                200,
                if first {
                    all.replace("InRange=\"true\"", "InRange=\"false\"")
                } else {
                    all
                },
            );
        }
        "FindFolder" if exchange.folders.contains_key(&mailbox) => "find_folder_quarantine.xml",
        "FindFolder" => "find_folder_none.xml",
        "FindItem" => match (
            body.contains("AAMkQuarantine="),
            exchange.moved.contains_key(&mailbox),
        ) {
            (true, true) => "find_item_in_quarantine.xml",
            (false, false) => "find_item_in_subfolder.xml",
            _ => "find_item_none.xml",
        },
        "CreateFolder" => {
            exchange.folders.insert(mailbox, body.into());
            "create_folder.xml"
        }
        "MoveItem" => {
            exchange.moved.insert(mailbox, body.into());
            "move_item.xml"
        }
        "ExpandDL" => "expand_dl.xml",
        other => panic!("unexpected operation {other:?} in {body}"),
    };
    Reply::new(200, fixture(name))
}

impl Setup {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let exchange: Arc<Mutex<Exchange>> = Arc::default();
        let shared = Arc::clone(&exchange);
        let server = Server::start(dir.path(), move |request| {
            answer(&mut shared.lock().unwrap(), request)
        })
        .await;
        let state = State::in_memory().unwrap();
        state
            .secrets
            .put(&ews_secret("agency"), PASSWORD.as_bytes())
            .unwrap();
        Self {
            server,
            exchange,
            state,
            _dir: dir,
        }
    }

    fn config(&self) -> ExchangeEwsConfig {
        ExchangeEwsConfig {
            tenant: "agency".into(),
            url: self.server.url("/EWS/Exchange.asmx"),
            username: "AGENCY\\svc-currawong".into(),
            password_file: None,
            ca_file: Some(self.server.ca_file.clone()),
        }
    }

    fn provider(&self) -> ExchangeEws {
        ExchangeEws::new(&self.config(), FOLDER, &guard(), &self.state).unwrap()
    }

    fn instead(&self, operation: &'static str, status: u16, name: &'static str) {
        self.exchange
            .lock()
            .unwrap()
            .instead
            .insert(operation, (status, name));
    }
}

#[tokio::test]
async fn exchange_ews_moves_the_message_for_each_recipient() {
    let setup = Setup::new().await;
    let mailboxes = MailboxesConfig {
        exchange_ews: vec![setup.config()],
        ..MailboxesConfig::default()
    };
    let tenants = [TenantConfig {
        id: "agency".into(),
        domains: vec!["agency.example".into()],
        trusted_cidrs: Vec::new(),
        ..Default::default()
    }];
    let router = Router::from_config(&mailboxes, &tenants, &guard(), &setup.state).unwrap();
    let engine = engine(&setup.state, router);
    Logged {
        recipients: &["sam@agency.example", "kim@agency.example"],
        message_id: ID,
        ..Logged::default()
    }
    .delivered(&setup.state);
    engine.verdict_changed(malicious("M1")).await;
    finish(&engine).await;
    let done = |who: &str| (who.into(), "removed".into(), "exchange_ews".into());
    assert_eq!(
        results(&engine),
        [done("kim@agency.example"), done("sam@agency.example")]
    );
    let exchange = setup.exchange.lock().unwrap();
    for mailbox in ["sam@agency.example", "kim@agency.example"] {
        // Found in a nested folder by PidTagInternetMessageId, as the user.
        let moved = &exchange.moved[mailbox];
        assert!(moved.contains(
            "<m:ToFolderId><t:FolderId Id=\"AAMkQuarantine=\"/></m:ToFolderId>\
             <m:ItemIds><t:ItemId Id=\"AAMkAGItem1+/a=\" ChangeKey=\"CQAAABYAAAB1\"/>"
        ));
        let created = &exchange.folders[mailbox];
        assert!(
            created.contains("<t:DisplayName>Currawong Quarantine<")
                && created.contains("PropertyTag=\"0x10F4\"")
        );
    }
    drop(exchange);
    let searched = setup.server.count(|r| {
        r.body.contains("<m:FindItem")
            && r.body.contains("PropertyTag=\"0x1035\"")
            && r.body
                .contains("Value=\"&lt;order-1&amp;&apos;x@mail.example.net&gt;\"")
            && r.body.contains("AAMkProjects2026=")
    });
    assert_eq!(searched, 2);
    assert_eq!(setup.server.count(|r| r.body.contains("DeleteItem")), 0);
}

#[tokio::test]
async fn exchange_ews_finds_an_already_removed_copy_and_reuses_the_folder() {
    let setup = Setup::new().await;
    let provider = setup.provider();
    let found = provider.find("sam@agency.example", ID).await.unwrap();
    assert_eq!((found.items.len(), found.already_removed), (1, 0));
    assert!(found.items[0].received_at.is_some());
    // Someone else made the folder in between.
    setup.instead("CreateFolder", 200, "create_folder_exists.xml");
    let first = provider
        .remove(&found.items[0], RemovalMode::QuarantineFolder)
        .await;
    assert!(!first.unwrap_err().is_final());
    let sam = "sam@agency.example".to_string();
    setup
        .exchange
        .lock()
        .unwrap()
        .folders
        .insert(sam, String::new());
    provider
        .remove(&found.items[0], RemovalMode::QuarantineFolder)
        .await
        .unwrap();
    let again = provider.find("sam@agency.example", ID).await.unwrap();
    assert_eq!((again.items.len(), again.already_removed), (0, 1));
}

#[tokio::test]
async fn exchange_ews_recoverable_items_and_folder_pages() {
    let setup = Setup::new().await;
    setup.exchange.lock().unwrap().page_folders = true;
    let provider = setup.provider();
    let found = provider.find("sam@agency.example", ID).await.unwrap();
    assert_eq!(setup.server.count(|r| r.body.contains("Offset=\"4\"")), 1);
    provider
        .remove(&found.items[0], RemovalMode::RecoverableItems)
        .await
        .unwrap();
    let exchange = setup.exchange.lock().unwrap();
    assert!(exchange.moved["sam@agency.example"]
        .contains("<t:DistinguishedFolderId Id=\"recoverableitemsdeletions\"/>"));
    assert!(exchange.folders.is_empty());
}

#[tokio::test]
async fn exchange_ews_escapes_every_value() {
    let setup = Setup::new().await;
    let provider = setup.provider();
    let hostile = "<a\"/></t:IsEqualTo><m:DeleteItem x='&@evil.test>";
    let found = provider
        .find("o'b<x>&@agency.example", hostile)
        .await
        .unwrap();
    // The reply's item has another Message-ID, so it is not ours to touch.
    assert!(found.items.is_empty());
    let safe = |r: &Request| {
        r.body.contains("o&apos;b&lt;x&gt;&amp;@agency.example")
            && !r.body.contains("<m:DeleteItem")
    };
    assert_eq!(setup.server.count(safe), setup.server.count(|_| true));
    let err = provider
        .find("sam@agency.example", "<a\u{1}b@evil.test>")
        .await
        .unwrap_err();
    assert!(err.is_final(), "{err}");
}

#[tokio::test]
async fn exchange_ews_refuses_exchange_online() {
    let setup = Setup::new().await;
    for url in [
        "https://outlook.office365.com/EWS/Exchange.asmx",
        "https://outlook.office.com/EWS/Exchange.asmx",
    ] {
        let cfg = ExchangeEwsConfig {
            url: url.into(),
            ..setup.config()
        };
        let err = ExchangeEws::new(&cfg, FOLDER, &guard(), &setup.state)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("is Exchange Online") && err.contains("Microsoft Graph"),
            "{err}"
        );
    }
}

#[tokio::test]
async fn exchange_ews_faults_are_told_apart() {
    let setup = Setup::new().await;
    let provider = setup.provider();
    let find = || provider.find("sam@agency.example", ID);
    setup.instead("FindFolder", 500, "no_mailbox.xml");
    let err = find().await.unwrap_err();
    assert!(matches!(err, ProviderError::NoMailbox), "{err}");
    setup.instead("FindFolder", 500, "server_busy.xml");
    let err = find().await.unwrap_err();
    assert!(
        matches!(err, ProviderError::Busy(wait) if wait.as_millis() == 297_749),
        "{err}"
    );
    setup.instead("FindFolder", 500, "impersonation_denied.xml");
    let err = find().await.unwrap_err();
    assert!(
        err.to_string().contains("management scope") && !err.is_final() && !err.is_outage(),
        "{err}"
    );
    setup.exchange.lock().unwrap().instead.clear();
    // One folder that could not be searched is not "no copy found".
    setup.instead("FindItem", 200, "find_item_folder_denied.xml");
    let err = find().await.unwrap_err();
    assert!(err.to_string().contains("ErrorAccessDenied"), "{err}");
    setup.exchange.lock().unwrap().instead.clear();
    let item = find().await.unwrap().items.remove(0);
    setup.instead("MoveItem", 200, "move_item_not_found.xml");
    let err = provider
        .remove(&item, RemovalMode::RecoverableItems)
        .await
        .unwrap_err();
    assert!(!err.is_final() && !err.is_outage(), "{err}");
}

#[tokio::test]
async fn exchange_ews_password_and_certificate_failures_are_clear_and_quiet() {
    let setup = Setup::new().await;
    setup
        .state
        .secrets
        .put(&ews_secret("agency"), b"wrong-password-value")
        .unwrap();
    let provider = setup.provider();
    let err = provider.find("sam@agency.example", ID).await.unwrap_err();
    assert!(matches!(err, ProviderError::Auth(_)), "{err}");
    let text = format!("{err} {provider:?}");
    assert!(
        text.contains("Basic authentication") && !text.contains("wrong-password-value"),
        "{text}"
    );
    let before = setup.server.count(|_| true);
    let cfg = ExchangeEwsConfig {
        ca_file: None,
        ..setup.config()
    };
    let untrusting = ExchangeEws::new(&cfg, FOLDER, &guard(), &setup.state).unwrap();
    let err = untrusting.find("sam@agency.example", ID).await.unwrap_err();
    assert!(matches!(err, ProviderError::Unreachable(_)), "{err}");
    assert_eq!(setup.server.count(|_| true), before);
}

#[tokio::test]
async fn exchange_ews_expands_a_distribution_list() {
    let setup = Setup::new().await;
    let provider = setup.provider();
    let members = provider.members("all@agency.example").await.unwrap();
    assert_eq!(
        members.unwrap().addresses,
        ["sam@agency.example", "nights@agency.example"]
    );
    setup.instead("ExpandDL", 200, "expand_dl_not_a_group.xml");
    let members = provider.members("sam@agency.example").await.unwrap();
    assert!(members.is_none());
}
