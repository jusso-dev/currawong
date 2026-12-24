//! Microsoft Graph provider against an in-process Graph.
mod support;

use currawong_core::{
    config::{M365Config, RemovalMode, ResidencyConfig},
    ResidencyGuard,
};
use currawong_integrations::{
    credentials::m365_secret,
    m365::M365,
    mailbox::{MailboxProvider, ProviderError},
};
use currawong_store::{Recipient, RecipientLocation, State};
use serde_json::json;
use std::{sync::Arc, time::Duration};
use support::{
    graph::{user, FakeGraph, SECRET},
    guard, Reply, Server,
};

const FOLDER: &str = "Currawong Quarantine";
const ID: &str = "<CAF+o'brien&co=1#x@mail.example.net>";

struct Setup {
    graph: FakeGraph,
    state: State,
    dir: tempfile::TempDir,
}

impl Setup {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let graph = FakeGraph::start(dir.path()).await;
        graph.tenant.lock().unwrap().users = vec![
            user("sam@agency.example", "Sam Lee", &["s.lee@agency.example"]),
            user("kim@agency.example", "Kim Tran", &[]),
        ];
        Self {
            graph,
            state: State::in_memory().unwrap(),
            dir,
        }
    }

    fn config(&self) -> M365Config {
        self.graph.config("agency", self.dir.path())
    }

    fn provider(&self) -> M365 {
        self.provider_with(self.config(), false)
    }

    fn provider_with(&self, cfg: M365Config, hybrid: bool) -> M365 {
        M365::new(&cfg, FOLDER, hybrid, &guard(), &self.state).unwrap()
    }
}

#[tokio::test]
async fn a_message_is_found_wherever_it_is_and_only_by_its_exact_id() {
    let setup = Setup::new().await;
    {
        let mut tenant = setup.graph.tenant.lock().unwrap();
        tenant.deliver("id-sam", "inbox", ID);
        // The user copied it to a folder of their own.
        tenant.deliver("id-sam", "projects/2026", ID);
        // Graph matches without regard to case; this is another message.
        tenant.deliver("id-sam", "inbox", &ID.to_uppercase());
        tenant.deliver("id-kim", "inbox", ID);
    }
    let provider = setup.provider();
    // By alias: Graph only knows ids and sign-in names.
    let found = provider.find("S.Lee@agency.example", ID).await.unwrap();
    assert_eq!((found.items.len(), found.already_removed), (2, 0));
    assert!(found.items.iter().all(|item| item.received_at.is_some()));
    for item in &found.items {
        provider
            .remove(item, RemovalMode::QuarantineFolder)
            .await
            .unwrap();
    }
    {
        let tenant = setup.graph.tenant.lock().unwrap();
        assert_eq!(
            tenant.places(ID),
            [
                ("id-kim".into(), "inbox".into()),
                ("id-sam".into(), "folder-id-sam".into()),
                ("id-sam".into(), "folder-id-sam".into()),
            ]
        );
        assert_eq!(tenant.places(&ID.to_uppercase()).len(), 1);
        // One hidden folder, made once.
        assert_eq!(tenant.folders.len(), 1);
        let (_, _, name, hidden) = &tenant.folders[0];
        assert_eq!((name.as_str(), *hidden), (FOLDER, true));
    }
    let again = provider.find("sam@agency.example", ID).await.unwrap();
    assert_eq!((again.items.len(), again.already_removed), (0, 2));
    // Every request above shared one token.
    assert_eq!(setup.graph.tokens_issued(), 1);
}

#[tokio::test]
async fn recoverable_items_mode_makes_no_folder() {
    let setup = Setup::new().await;
    setup
        .graph
        .tenant
        .lock()
        .unwrap()
        .deliver("id-kim", "inbox", ID);
    let provider = setup.provider();
    let found = provider.find("kim@agency.example", ID).await.unwrap();
    provider
        .remove(&found.items[0], RemovalMode::RecoverableItems)
        .await
        .unwrap();
    let tenant = setup.graph.tenant.lock().unwrap();
    assert_eq!(
        tenant.places(ID),
        [("id-kim".into(), "recoverableitemsdeletions".into())]
    );
    assert!(tenant.folders.is_empty());
}

#[tokio::test]
async fn a_message_moved_during_removal_is_worth_another_try() {
    let setup = Setup::new().await;
    setup
        .graph
        .tenant
        .lock()
        .unwrap()
        .deliver("id-kim", "inbox", ID);
    let provider = setup.provider();
    let found = provider.find("kim@agency.example", ID).await.unwrap();
    setup.graph.tenant.lock().unwrap().mail[0].id = "AAMkNew=".into();
    let err = provider
        .remove(&found.items[0], RemovalMode::QuarantineFolder)
        .await
        .unwrap_err();
    assert!(!err.is_final() && !err.is_outage(), "{err}");
}

#[tokio::test]
async fn a_mailbox_that_is_not_there_is_told_from_a_fault() {
    let setup = Setup::new().await;
    setup.graph.tenant.lock().unwrap().on_premises = vec!["id-kim".into()];
    let provider = setup.provider();
    for address in ["nobody@agency.example", "kim@agency.example"] {
        let err = provider.find(address, ID).await.unwrap_err();
        assert!(matches!(err, ProviderError::NoMailbox), "{address}: {err}");
    }
    setup.graph.tenant.lock().unwrap().outage = Some(Reply::json(
        500,
        json!({ "error": { "code": "InternalServerError" } }),
    ));
    let err = provider.find("sam@agency.example", ID).await.unwrap_err();
    assert!(err.is_outage(), "{err}");
}

#[tokio::test]
async fn throttling_is_waited_out_when_short_and_passed_on_when_long() {
    let setup = Setup::new().await;
    let slow = |secs: &str| Reply::new(429, "").with("retry-after", secs);
    {
        let mut tenant = setup.graph.tenant.lock().unwrap();
        tenant.deliver("id-sam", "inbox", ID);
        tenant.fail = vec![
            ("users", slow("1")),
            ("messages", Reply::new(503, "").with("retry-after", "0")),
        ];
    }
    let provider = setup.provider();
    let started = std::time::Instant::now();
    let found = provider.find("sam@agency.example", ID).await.unwrap();
    assert_eq!(found.items.len(), 1);
    assert!(started.elapsed() >= Duration::from_secs(1));
    setup.graph.tenant.lock().unwrap().fail = vec![("users", slow("600"))];
    let err = provider.find("sam@agency.example", ID).await.unwrap_err();
    assert!(
        matches!(err, ProviderError::Busy(wait) if wait.as_secs() == 600),
        "{err}"
    );
}

#[tokio::test]
async fn a_token_graph_stops_accepting_is_replaced_once() {
    let setup = Setup::new().await;
    let provider = setup.provider();
    provider.find("sam@agency.example", ID).await.unwrap();
    // Revoked: only a newer token works.
    setup.graph.tenant.lock().unwrap().token += 1;
    provider.find("sam@agency.example", ID).await.unwrap();
    assert_eq!(setup.graph.tokens_issued(), 2);
    let refused = Reply::json(
        401,
        json!({ "error": { "code": "InvalidAuthenticationToken" } }),
    );
    setup.graph.tenant.lock().unwrap().outage = Some(refused);
    let err = provider.find("sam@agency.example", ID).await.unwrap_err();
    assert!(matches!(err, ProviderError::Auth(_)), "{err}");
    assert_eq!(setup.graph.tokens_issued(), 3);
}

#[tokio::test]
async fn secrets_and_tokens_stay_out_of_errors_and_debug_output() {
    let setup = Setup::new().await;
    let cfg = M365Config {
        client_secret_file: None,
        ..setup.config()
    };
    let provider = setup.provider_with(cfg, false);
    let failure = || async {
        provider
            .find("sam@agency.example", ID)
            .await
            .unwrap_err()
            .to_string()
    };
    assert!(failure().await.contains("has not been entered"));
    // Entered later, without a restart. The service quotes a wrong one back.
    setup
        .state
        .secrets
        .put(&m365_secret("agency"), b"wrong-secret-value")
        .unwrap();
    let err = failure().await;
    assert!(
        err.contains("invalid_client") && err.contains("AADSTS7000215"),
        "{err}"
    );
    assert!(!err.contains("wrong-secret-value"), "{err}");
    setup
        .state
        .secrets
        .put(&m365_secret("agency"), SECRET.as_bytes())
        .unwrap();
    provider.find("sam@agency.example", ID).await.unwrap();
    let shown = format!("{provider:?}");
    assert!(shown.contains("agency") && !shown.contains(SECRET) && !shown.contains("token-"));
}

#[tokio::test]
async fn redirects_and_foreign_page_links_are_not_followed() {
    let setup = Setup::new().await;
    let elsewhere = Server::start(setup.dir.path(), |_| Reply::json(200, json!({}))).await;
    let provider = setup.provider();
    setup.graph.tenant.lock().unwrap().fail = vec![(
        "users",
        Reply::new(302, "").with("location", elsewhere.url("/users")),
    )];
    let err = provider.find("sam@agency.example", ID).await.unwrap_err();
    assert!(err.to_string().contains("redirect"), "{err}");
    {
        let mut tenant = setup.graph.tenant.lock().unwrap();
        tenant
            .users
            .push(user("ana@agency.example", "Ana Diaz", &[]));
        tenant.next_link = Some(elsewhere.url("/v1.0/users"));
    }
    let err = provider.sync_directory().await.unwrap_err();
    assert!(err.to_string().contains("another host"), "{err}");
    assert_eq!(elsewhere.count(|_| true), 0);
}

#[tokio::test]
async fn the_base_url_goes_through_the_residency_guard() {
    let setup = Setup::new().await;
    // The configuration may allow a name that DNS points off the premises.
    let residency = ResidencyConfig {
        allowed_cidrs: vec!["10.0.0.0/8".into()],
        ..ResidencyConfig::default()
    };
    let strict = Arc::new(ResidencyGuard::from_config(&residency).unwrap());
    let provider = M365::new(&setup.config(), FOLDER, false, &strict, &setup.state).unwrap();
    let err = provider.find("sam@agency.example", ID).await.unwrap_err();
    assert!(err.to_string().contains("Australia"), "{err}");
    assert_eq!(setup.graph.server.count(|_| true), 0);
    let cfg = M365Config {
        graph_url: "https://graph.microsoft.com".into(),
        ..setup.config()
    };
    let err = M365::new(&cfg, FOLDER, false, &guard(), &setup.state).unwrap_err();
    assert!(matches!(err, ProviderError::Residency(_)), "{err}");
}

fn entry<'a>(all: &'a [Recipient], address: &str) -> &'a Recipient {
    all.iter()
        .find(|entry| entry.address == address)
        .unwrap_or_else(|| panic!("{address} is missing"))
}

#[tokio::test]
async fn a_sync_reads_every_page_of_users_groups_and_contacts() {
    let setup = Setup::new().await;
    {
        let mut tenant = setup.graph.tenant.lock().unwrap();
        let mut shared = user("accounts@agency.example", "Accounts Payable", &[]);
        shared["accountEnabled"] = json!(false);
        shared["onPremisesSyncEnabled"] = json!(true);
        let mut guest = user("pat@partner.example", "Pat Jones", &[]);
        guest["userType"] = json!("Guest");
        tenant.users.extend([shared, guest]);
        tenant.groups = vec![json!({
            "id": "g-exec", "displayName": "Executive", "mail": "exec@agency.example",
            "proxyAddresses": ["SMTP:exec@agency.example", "smtp:board@agency.example"],
        })];
        tenant.contacts = vec![json!({
            "id": "c-1", "displayName": "Auditor", "mail": "audit@agency.example",
            "proxyAddresses": ["SMTP:audit@agency.example"],
        })];
        tenant.members = vec![(
            "g-exec".into(),
            vec![
                json!({ "@odata.type": "#microsoft.graph.group", "id": "g-nested" }),
                json!({ "@odata.type": "#microsoft.graph.user", "id": "id-kim",
                        "mail": "kim@agency.example" }),
            ],
        )];
    }
    let cfg = M365Config {
        vip_group: Some("Exec@agency.example".into()),
        ..setup.config()
    };
    let all = setup
        .provider_with(cfg, true)
        .sync_directory()
        .await
        .unwrap();
    let alias = entry(&all, "s.lee@agency.example");
    assert_eq!(
        (alias.mailbox.as_str(), alias.name.as_str(), alias.vip),
        ("sam@agency.example", "Sam Lee", false)
    );
    assert_eq!(alias.location, RecipientLocation::Cloud);
    assert!(entry(&all, "kim@agency.example").vip);
    // Only people are named. In a hybrid tenant a synced mailbox may be on
    // either side.
    let shared = entry(&all, "accounts@agency.example");
    assert_eq!(
        (shared.name.as_str(), shared.location),
        ("", RecipientLocation::Auto)
    );
    assert!(entry(&all, "pat@partner.example").name.is_empty());
    assert_eq!(
        entry(&all, "board@agency.example").mailbox,
        "exec@agency.example"
    );
    entry(&all, "audit@agency.example");
    assert_eq!(all.len(), 8);
}

#[tokio::test]
async fn a_sync_that_cannot_see_aliases_or_every_page_fails() {
    let setup = Setup::new().await;
    let provider = setup.provider();
    let hidden = user("ana@agency.example", "Ana Diaz", &[]);
    setup.graph.tenant.lock().unwrap().users.push(hidden);
    provider.sync_directory().await.unwrap();
    // What Graph sends when the app lacks User.Read.All.
    setup.graph.tenant.lock().unwrap().users[2]
        .as_object_mut()
        .unwrap()
        .remove("proxyAddresses");
    let err = provider.sync_directory().await.unwrap_err();
    assert!(err.to_string().contains("User.Read.All"), "{err}");
    setup.graph.tenant.lock().unwrap().users.pop();
    let denied = Reply::json(
        403,
        json!({ "error": { "code": "Authorization_RequestDenied", "message": "no" } }),
    );
    setup.graph.tenant.lock().unwrap().fail = vec![("contacts", denied)];
    let err = provider.sync_directory().await.unwrap_err();
    assert!(err.to_string().contains("RequestDenied"), "{err}");
}

#[tokio::test]
async fn a_group_lists_the_people_in_it() {
    let setup = Setup::new().await;
    {
        let mut tenant = setup.graph.tenant.lock().unwrap();
        tenant.groups = vec![json!({
            "id": "g-1", "groupTypes": ["Unified"],
            "proxyAddresses": ["SMTP:team@agency.example"],
        })];
        let member = |id: &str| {
            json!({ "@odata.type": "#microsoft.graph.user", "id": id,
                    "mail": format!("{id}@agency.example") })
        };
        tenant.members = vec![("g-1".into(), ["a", "b", "c"].map(member).to_vec())];
    }
    let provider = setup.provider();
    let group = provider
        .members("team@agency.example")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        group.addresses,
        ["a@agency.example", "b@agency.example", "c@agency.example"]
    );
    assert!(group.keeps_copy);
    assert!(provider
        .members("sam@agency.example")
        .await
        .unwrap()
        .is_none());
}
