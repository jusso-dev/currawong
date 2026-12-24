//! The removal queue, the router and directory sync, end to end against an
//! in-process Microsoft Graph and scripted platforms.
mod support;

use currawong_core::{
    config::{MailboxesConfig, RemovalMode, StateConfig, TenantConfig},
    directory::{CsvDirectory, Directory, StaffDirectory},
    Direction, VerdictSink,
};
use currawong_integrations::{
    directory_sync::DirectorySync,
    mailbox::{Found, Item, MailboxProvider, Members, ProviderError, Router},
    remediation::{Options, Queued, Remediator, SearchError},
};
use currawong_store::{
    AuditQuery, Lookup, MessageQuery, Recipient, RecipientLocation, Scope, State,
};
use serde_json::json;
use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use support::{
    collect_events,
    graph::{received, user, FakeGraph},
    guard, removals,
    rig::{engine, finish, malicious, options, results, Logged},
    verdict_changes, Reply,
};

const ID: &str = "<m1@mail.example.net>";

fn tenant(id: &str, domain: &str) -> TenantConfig {
    TenantConfig {
        id: id.into(),
        domains: vec![domain.into()],
        trusted_cidrs: Vec::new(),
        ..Default::default()
    }
}

fn agency() -> TenantConfig {
    tenant("agency", "agency.example")
}

async fn graph(dir: &Path) -> FakeGraph {
    let graph = FakeGraph::start(dir).await;
    graph.tenant.lock().unwrap().users = ["sam", "kim", "ana"]
        .map(|who| user(&format!("{who}@agency.example"), who, &[]))
        .to_vec();
    graph
}

fn graph_router(graph: &FakeGraph, dir: &Path, state: &State) -> Router {
    let mailboxes = MailboxesConfig {
        m365: vec![graph.config("agency", dir)],
        ..MailboxesConfig::default()
    };
    let tenants = [agency(), tenant("other", "other.example")];
    Router::from_config(&mailboxes, &tenants, &guard(), state).unwrap()
}

/// A platform that does what the test says and notes what it was asked.
#[derive(Default)]
struct Scripted {
    name: &'static str,
    /// Copies per mailbox. A mailbox that is not listed does not exist.
    mailboxes: Mutex<HashMap<String, usize>>,
    groups: HashMap<&'static str, Members>,
    down: Mutex<bool>,
    asked: Mutex<Vec<String>>,
}

impl Scripted {
    fn new(name: &'static str, mailboxes: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            name,
            mailboxes: Mutex::new(mailboxes.iter().map(|m| (m.to_string(), 1)).collect()),
            ..Self::default()
        })
    }

    fn asked(&self) -> Vec<String> {
        let mut asked = self.asked.lock().unwrap().clone();
        asked.sort();
        asked
    }
}

#[async_trait::async_trait]
impl MailboxProvider for Scripted {
    fn name(&self) -> &'static str {
        self.name
    }

    async fn find(&self, mailbox: &str, _: &str) -> Result<Found, ProviderError> {
        self.asked.lock().unwrap().push(mailbox.into());
        if *self.down.lock().unwrap() {
            return Err(ProviderError::Unreachable("connection refused".into()));
        }
        let mailboxes = self.mailboxes.lock().unwrap();
        let copies = *mailboxes.get(mailbox).ok_or(ProviderError::NoMailbox)?;
        let item = Item {
            mailbox: mailbox.into(),
            id: "1".into(),
            change_key: String::new(),
            received_at: None,
        };
        Ok(Found {
            items: vec![item; copies],
            already_removed: 0,
        })
    }

    async fn remove(&self, item: &Item, _: RemovalMode) -> Result<(), ProviderError> {
        self.mailboxes
            .lock()
            .unwrap()
            .insert(item.mailbox.clone(), 0);
        Ok(())
    }

    async fn members(&self, address: &str) -> Result<Option<Members>, ProviderError> {
        Ok(self.groups.get(address).cloned())
    }

    async fn sync_directory(&self) -> Result<Vec<Recipient>, ProviderError> {
        Err(ProviderError::Refused("not scripted".into()))
    }
}

fn row(who: &str, state: &str, provider: &str) -> (String, String, String) {
    (
        format!("{who}@agency.example"),
        state.into(),
        provider.into(),
    )
}

fn audit(state: &State, action: &str) -> Vec<currawong_store::AuditRow> {
    let query = AuditQuery {
        action: Some(action.into()),
        ..AuditQuery::default()
    };
    state.audit.list(&Scope::All, &query).unwrap()
}

#[tokio::test]
async fn clawback_removes_the_message_from_every_recipient() {
    collect_events();
    let dir = tempfile::tempdir().unwrap();
    let graph = graph(dir.path()).await;
    let state = State::in_memory().unwrap();
    let engine = engine(&state, graph_router(&graph, dir.path(), &state));
    let everyone = [
        "sam@agency.example",
        "kim@agency.example",
        "ana@agency.example",
    ];
    Logged {
        id: "CLAW",
        recipients: &everyone,
        ..Logged::default()
    }
    .delivered(&state);
    {
        let mut tenant = graph.tenant.lock().unwrap();
        for who in ["id-sam", "id-kim", "id-ana"] {
            tenant.deliver(who, "inbox", ID);
        }
        tenant.deliver("id-sam", "inbox", "<unrelated@mail.example.net>");
    }
    engine.verdict_changed(malicious("CLAW")).await;
    finish(&engine).await;
    let removed = [
        row("ana", "removed", "m365"),
        row("kim", "removed", "m365"),
        row("sam", "removed", "m365"),
    ];
    assert_eq!(results(&engine), removed);
    {
        let tenant = graph.tenant.lock().unwrap();
        assert!(tenant
            .places(ID)
            .iter()
            .all(|(user, folder)| *folder == format!("folder-{user}")));
        assert_eq!(tenant.places("<unrelated@mail.example.net>")[0].1, "inbox");
    }
    let rows = state
        .messages
        .list(&Scope::tenant("agency"), &MessageQuery::default())
        .unwrap();
    assert!(rows
        .iter()
        .all(|row| row.verdict == "quarantine" && row.remediated_at.is_some()));
    assert_eq!(removals("CLAW", 3).await, removed);
    assert_eq!(
        verdict_changes("CLAW"),
        [("deliver".to_string(), "quarantine".to_string())]
    );
    let entries = audit(&state, "remediation.remove");
    assert_eq!(entries.len(), 3);
    assert!(entries.iter().all(|row| row.entry.actor == "sandbox"
        && row.entry.tenant_id.as_deref() == Some("agency")
        && row.entry.details["outcome"] == "removed"));
    assert!(state.audit.verify_chain().is_ok());

    // Doing it again asks nothing of the platform.
    let before = graph.server.count(|_| true);
    engine.verdict_changed(malicious("CLAW")).await;
    finish(&engine).await;
    assert_eq!(graph.server.count(|_| true), before);
    assert_eq!(results(&engine).len(), 3);
}

#[tokio::test]
async fn only_delivered_copies_in_our_own_mailboxes_are_touched() {
    let state = State::in_memory().unwrap();
    let cloud = Scripted::new("m365", &["sam@agency.example"]);
    let router = Router::new(state.recipients.clone()).with_tenant(
        &agency(),
        Some(cloud.clone()),
        None,
        false,
    );
    let engine = engine(&state, router);
    let log = |id, verdict, monitor| Logged {
        id,
        verdict,
        monitor,
        ..Logged::default()
    };
    log("SPOOLED", "deliver", false).record(&state);
    state
        .messages
        .delivery("SPOOLED", "sam@agency.example", "temp", "451 later")
        .unwrap();
    log("HELD", "quarantine", false).record(&state);
    log("TRIAL", "deliver", true).delivered(&state);
    log("FINE", "deliver", false).delivered(&state);
    Logged {
        id: "SENT",
        direction: Direction::Outbound,
        recipients: &["someone@partner.example"],
        ..Logged::default()
    }
    .delivered(&state);
    for id in ["SPOOLED", "HELD", "TRIAL", "SENT", "NOT-IN-THE-LOG"] {
        engine.verdict_changed(malicious(id)).await;
    }
    let mut change = malicious("FINE");
    change.to = "deliver".into();
    engine.verdict_changed(change).await;
    finish(&engine).await;
    assert_eq!(results(&engine), []);
    assert!(cloud.asked().is_empty());
}

#[tokio::test]
async fn only_the_named_recipients_are_changed() {
    let state = State::in_memory().unwrap();
    let cloud = Scripted::new("m365", &["sam@agency.example", "kim@agency.example"]);
    let router = Router::new(state.recipients.clone()).with_tenant(
        &agency(),
        Some(cloud.clone()),
        None,
        false,
    );
    let engine = engine(&state, router);
    Logged {
        recipients: &["sam@agency.example", "kim@agency.example"],
        ..Logged::default()
    }
    .delivered(&state);
    let mut change = malicious("M1");
    change.recipients = vec!["Kim@Agency.example".into()];
    engine.verdict_changed(change).await;
    finish(&engine).await;
    assert_eq!(cloud.asked(), ["kim@agency.example"]);
    let verdicts: Vec<_> = state
        .messages
        .list(&Scope::All, &MessageQuery::default())
        .unwrap()
        .into_iter()
        .map(|row| (row.recipient, row.verdict))
        .collect();
    assert!(verdicts.contains(&("sam@agency.example".into(), "deliver".into())));
    assert!(verdicts.contains(&("kim@agency.example".into(), "quarantine".into())));
}

#[tokio::test]
async fn jobs_survive_an_outage_and_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let graph = graph(dir.path()).await;
    let cfg = StateConfig {
        database: dir.path().join("state.sqlite"),
        key_path: dir.path().join("state.key"),
        ..StateConfig::default()
    };
    let down = Reply::json(500, json!({ "error": { "code": "InternalServerError" } }));
    graph.tenant.lock().unwrap().outage = Some(down);
    graph.tenant.lock().unwrap().deliver("id-sam", "inbox", ID);
    {
        let state = State::open(&cfg).unwrap();
        let engine = engine(&state, graph_router(&graph, dir.path(), &state));
        Logged::default().delivered(&state);
        engine.verdict_changed(malicious("M1")).await;
        assert_eq!(engine.run_due().await.unwrap(), 1);
        let job = engine.job("M1", "sam@agency.example").unwrap().unwrap();
        assert_eq!((job.state.as_str(), job.attempts), ("pending", 1));
        assert!(job.detail.contains("500"), "{}", job.detail);
    }
    graph.tenant.lock().unwrap().outage = None;
    let state = State::open(&cfg).unwrap();
    let engine = engine(&state, graph_router(&graph, dir.path(), &state));
    finish(&engine).await;
    assert_eq!(results(&engine), [row("sam", "removed", "m365")]);
    assert_eq!(
        graph.tenant.lock().unwrap().places(ID)[0].1,
        "folder-id-sam"
    );
}

#[tokio::test]
async fn waits_grow_and_a_job_is_given_up_in_the_end() {
    collect_events();
    let state = State::in_memory().unwrap();
    let cloud = Scripted::new("m365", &["sam@agency.example"]);
    *cloud.down.lock().unwrap() = true;
    let router = || {
        Arc::new(Router::new(state.recipients.clone()).with_tenant(
            &agency(),
            Some(cloud.clone()),
            None,
            false,
        ))
    };
    let slow = Options {
        retry_initial: Duration::from_secs(60),
        retry_max: Duration::from_secs(150),
        ..options()
    };
    let engine = Remediator::new(state.clone(), router(), slow).unwrap();
    Logged {
        id: "SLOW",
        ..Logged::default()
    }
    .delivered(&state);
    engine.verdict_changed(malicious("SLOW")).await;
    let mut waits = Vec::new();
    for _ in 0..3 {
        // A new engine has forgotten that the platform is down.
        let engine = Remediator::new(
            state.clone(),
            router(),
            Options {
                retry_initial: Duration::from_secs(60),
                retry_max: Duration::from_secs(150),
                ..options()
            },
        )
        .unwrap();
        engine.run_due().await.unwrap();
        let job = engine.job("SLOW", "sam@agency.example").unwrap().unwrap();
        waits.push(job.next_at - time::OffsetDateTime::now_utc().unix_timestamp());
        state
            .db
            .with(|c| Ok(c.execute("UPDATE remediation_jobs SET next_at = 0", [])?))
            .unwrap();
    }
    for (wait, expected) in waits.iter().zip([60, 120, 150]) {
        assert!((expected - 2..=expected).contains(wait), "{waits:?}");
    }
    let hasty = Options {
        give_up: Duration::ZERO,
        ..options()
    };
    let engine = Remediator::new(state.clone(), router(), hasty).unwrap();
    Logged {
        id: "GONE",
        ..Logged::default()
    }
    .delivered(&state);
    engine.verdict_changed(malicious("GONE")).await;
    engine.run_due().await.unwrap();
    let job = engine.job("GONE", "sam@agency.example").unwrap().unwrap();
    assert_eq!(job.state, "failed");
    assert!(job.detail.contains("given up after 1 attempts"), "{job:?}");
    assert_eq!(removals("GONE", 1).await, [row("sam", "failed", "m365")]);
    let entries = audit(&state, "remediation.remove");
    assert_eq!(entries[0].entry.details["outcome"], "failed");
}

#[tokio::test]
async fn one_platform_being_down_costs_one_round_and_holds_up_nobody_else() {
    let state = State::in_memory().unwrap();
    let people: Vec<String> = (0..30).map(|n| format!("p{n}@agency.example")).collect();
    let people: Vec<&str> = people.iter().map(String::as_str).collect();
    let broken = Scripted::new("m365", &people);
    *broken.down.lock().unwrap() = true;
    let working = Scripted::new("google_workspace", &["lee@other.example"]);
    let router = Router::new(state.recipients.clone())
        .with_tenant(&agency(), Some(broken.clone()), None, false)
        .with_tenant(
            &tenant("other", "other.example"),
            Some(working.clone()),
            None,
            false,
        );
    let engine = engine(&state, router);
    Logged {
        recipients: &people,
        ..Logged::default()
    }
    .delivered(&state);
    Logged {
        id: "M2",
        tenant: Some("other"),
        recipients: &["lee@other.example"],
        ..Logged::default()
    }
    .delivered(&state);
    engine.verdict_changed(malicious("M1")).await;
    engine.verdict_changed(malicious("M2")).await;
    engine.run_due().await.unwrap();
    let lee = engine.job("M2", "lee@other.example").unwrap().unwrap();
    assert_eq!(lee.state, "removed");
    // The rest of the tenant's jobs wait without a timeout or an attempt each.
    assert!(broken.asked().len() <= 4, "{:?}", broken.asked());
    let attempts: u32 = engine
        .jobs(&Scope::tenant("agency"), Some("pending"), None, 500)
        .unwrap()
        .iter()
        .map(|job| job.attempts)
        .sum();
    assert!(attempts <= 4);
    *broken.down.lock().unwrap() = false;
    finish(&engine).await;
    let done = engine
        .jobs(&Scope::tenant("agency"), Some("removed"), None, 500)
        .unwrap();
    assert_eq!(done.len(), 30);
}

#[tokio::test]
async fn cloud_mailboxes_use_graph_and_on_premises_ones_use_ews() {
    let state = State::in_memory().unwrap();
    let place = |who: &str, location| Recipient {
        location,
        ..Recipient::new(&format!("{who}@agency.example"))
    };
    let cloud_only = ["cloud", "gone", "moved"].map(|who| format!("{who}@agency.example"));
    state
        .recipients
        .replace(
            "agency",
            "csv",
            &[
                place("cloud", RecipientLocation::Cloud),
                place("gone", RecipientLocation::Cloud),
                place("onprem", RecipientLocation::OnPrem),
                place("both", RecipientLocation::Auto),
                place("moved", RecipientLocation::Auto),
            ],
        )
        .unwrap();
    let graph = Scripted::new("m365", &[&cloud_only[0], &cloud_only[2]]);
    // `gone` would be found here, but a cloud mailbox never goes to EWS.
    let ews = Scripted::new(
        "exchange_ews",
        &[
            "onprem@agency.example",
            "both@agency.example",
            &cloud_only[1],
        ],
    );
    let router = Router::new(state.recipients.clone()).with_tenant(
        &agency(),
        Some(graph.clone()),
        Some(ews.clone()),
        false,
    );
    let engine = engine(&state, router);
    let everyone =
        ["cloud", "gone", "onprem", "both", "moved"].map(|who| format!("{who}@agency.example"));
    Logged {
        recipients: &everyone.each_ref().map(String::as_str),
        ..Logged::default()
    }
    .delivered(&state);
    engine.verdict_changed(malicious("M1")).await;
    finish(&engine).await;
    assert_eq!(
        results(&engine),
        [
            row("both", "removed", "exchange_ews"),
            row("cloud", "removed", "m365"),
            row("gone", "failed", "m365"),
            row("moved", "removed", "m365"),
            row("onprem", "removed", "exchange_ews"),
        ]
    );
    assert_eq!(graph.asked(), cloud_only);
    // Only a mailbox that may be on either side is asked for on both.
    assert_eq!(
        ews.asked(),
        ["both", "moved", "onprem"].map(|who| format!("{who}@agency.example"))
    );
}

#[tokio::test]
async fn graph_failing_never_sends_a_cloud_mailbox_to_ews() {
    let state = State::in_memory().unwrap();
    state
        .recipients
        .replace(
            "agency",
            "csv",
            &[Recipient {
                location: RecipientLocation::Cloud,
                ..Recipient::new("sam@agency.example")
            }],
        )
        .unwrap();
    let graph = Scripted::new("m365", &[]);
    *graph.down.lock().unwrap() = true;
    let ews = Scripted::new("exchange_ews", &["sam@agency.example"]);
    let router = Router::new(state.recipients.clone()).with_tenant(
        &agency(),
        Some(graph.clone()),
        Some(ews.clone()),
        false,
    );
    let engine = engine(&state, router);
    Logged::default().delivered(&state);
    engine.verdict_changed(malicious("M1")).await;
    engine.run_due().await.unwrap();
    let job = engine.job("M1", "sam@agency.example").unwrap().unwrap();
    assert_eq!(
        (job.state.as_str(), job.provider.as_str()),
        ("pending", "m365")
    );
    assert!(ews.asked().is_empty());
}

#[tokio::test]
async fn mail_to_a_group_is_removed_from_its_members() {
    let state = State::in_memory().unwrap();
    let people = ["sam@agency.example", "kim@agency.example"];
    let mut platform = Scripted::new("m365", &people);
    let group = |addresses: &[&str]| Members {
        addresses: addresses.iter().map(|a| a.to_string()).collect(),
        keeps_copy: false,
    };
    // Each group is a member of the other.
    Arc::get_mut(&mut platform).unwrap().groups = HashMap::from([
        (
            "all@agency.example",
            group(&[
                "Sam@agency.example",
                "team@agency.example",
                "x@partner.example",
            ]),
        ),
        (
            "team@agency.example",
            group(&["kim@agency.example", "all@agency.example"]),
        ),
    ]);
    let router = Router::new(state.recipients.clone()).with_tenant(
        &agency(),
        Some(platform.clone()),
        None,
        false,
    );
    let engine = engine(&state, router);
    Logged {
        recipients: &["all@agency.example"],
        ..Logged::default()
    }
    .delivered(&state);
    engine.verdict_changed(malicious("M1")).await;
    finish(&engine).await;
    assert_eq!(
        results(&engine),
        [
            row("all", "expanded", "m365"),
            row("kim", "removed", "m365"),
            row("sam", "removed", "m365"),
            row("team", "expanded", "m365"),
        ]
    );
    let expanded = audit(&state, "remediation.expand");
    let detail = expanded.last().unwrap().entry.details["detail"].to_string();
    assert!(detail.contains("1 members are outside"), "{detail}");
}

#[tokio::test]
async fn an_older_message_with_the_same_id_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let graph = graph(dir.path()).await;
    let state = State::in_memory().unwrap();
    let engine = engine(&state, graph_router(&graph, dir.path(), &state));
    // Mail from last week whose Message-ID an attacker reused.
    graph
        .tenant
        .lock()
        .unwrap()
        .deliver_at("id-sam", "inbox", ID, received(-7 * 86_400));
    Logged::default().delivered(&state);
    engine.verdict_changed(malicious("M1")).await;
    finish(&engine).await;
    assert_eq!(results(&engine), [row("sam", "not_found", "m365")]);
    assert_eq!(graph.tenant.lock().unwrap().places(ID)[0].1, "inbox");
    let job = engine.job("M1", "sam@agency.example").unwrap().unwrap();
    assert!(job.detail.contains("left 1 older"), "{}", job.detail);
}

#[tokio::test]
async fn a_copy_that_has_not_arrived_yet_is_looked_for_again() {
    let dir = tempfile::tempdir().unwrap();
    let graph = graph(dir.path()).await;
    let state = State::in_memory().unwrap();
    let router = Arc::new(graph_router(&graph, dir.path(), &state));
    let patient = Options {
        settle: Duration::from_secs(900),
        ..options()
    };
    let engine = Remediator::new(state.clone(), router, patient).unwrap();
    Logged::default().delivered(&state);
    engine.verdict_changed(malicious("M1")).await;
    engine.run_due().await.unwrap();
    let job = engine.job("M1", "sam@agency.example").unwrap().unwrap();
    assert_eq!(job.state, "pending");
    graph.tenant.lock().unwrap().deliver("id-sam", "inbox", ID);
    finish(&engine).await;
    assert_eq!(results(&engine), [row("sam", "removed", "m365")]);
}

#[tokio::test]
async fn what_cannot_be_removed_is_reported_as_failed() {
    collect_events();
    let state = State::in_memory().unwrap();
    let router = Router::new(state.recipients.clone()).with_tenant(&agency(), None, None, false);
    let engine = engine(&state, router);
    let long = format!("<{}@x>", "a".repeat(600));
    for (id, tenant, message_id) in [
        ("NOID", Some("agency"), ""),
        ("LONG", Some("agency"), long.as_str()),
        ("NOTENANT", None, ID),
        ("NOPLATFORM", Some("agency"), ID),
    ] {
        Logged {
            id,
            tenant,
            message_id,
            ..Logged::default()
        }
        .delivered(&state);
        engine.verdict_changed(malicious(id)).await;
        engine.run_due().await.unwrap();
        assert_eq!(
            removals(id, 1).await,
            [row("sam", "failed", "none")],
            "{id}"
        );
    }
}

#[tokio::test]
async fn an_administrators_search_stays_in_scope_and_needs_a_filter() {
    let state = State::in_memory().unwrap();
    let ours = Scripted::new("m365", &["sam@agency.example"]);
    let theirs = Scripted::new("m365", &["lee@other.example"]);
    let router = Router::new(state.recipients.clone())
        .with_tenant(&agency(), Some(ours.clone()), None, false)
        .with_tenant(
            &tenant("other", "other.example"),
            Some(theirs.clone()),
            None,
            false,
        );
    let engine = engine(&state, router);
    Logged {
        monitor: true,
        ..Logged::default()
    }
    .delivered(&state);
    Logged {
        id: "M2",
        tenant: Some("other"),
        recipients: &["lee@other.example"],
        ..Logged::default()
    }
    .delivered(&state);
    Logged {
        id: "M3",
        verdict: "quarantine",
        ..Logged::default()
    }
    .record(&state);
    Logged {
        id: "M4",
        ..Logged::default()
    }
    .record(&state);
    let by_sender = || MessageQuery {
        sender: Some("billing@example.net".into()),
        ..MessageQuery::default()
    };
    let scope = || Scope::tenant("agency");
    let actor = "admin@agency.example";
    for (query, reason) in [
        (MessageQuery::default(), "phish"),
        (
            MessageQuery {
                subject: Some("  ".into()),
                since: Some(0),
                ..MessageQuery::default()
            },
            "phish",
        ),
        (by_sender(), " "),
    ] {
        let err = engine
            .search_and_remove(scope(), query, actor, reason)
            .await
            .unwrap_err();
        assert!(matches!(err, SearchError::Invalid(_)), "{err}");
    }
    let (expected, copies) = engine.preview(scope(), by_sender()).await.unwrap();
    assert_eq!(copies.len(), 2);
    assert!(engine.jobs(&Scope::All, None, None, 10).unwrap().is_empty());
    let counts = engine
        .search_and_remove(scope(), by_sender(), actor, "phish")
        .await
        .unwrap();
    assert_eq!(counts, expected);
    assert_eq!(
        counts,
        Queued {
            queued: 1,
            held_back: 1,
            not_delivered: 1,
            ..Queued::default()
        }
    );
    finish(&engine).await;
    assert_eq!(ours.asked(), ["sam@agency.example"]);
    // The deliverer reads this before it sends M4.
    let waiting = MessageQuery {
        id: Some("M4".into()),
        ..MessageQuery::default()
    };
    let rows = state.messages.list(&Scope::All, &waiting).unwrap();
    assert_eq!(rows[0].verdict, "quarantine");
    assert!(engine.job("M4", &rows[0].recipient).unwrap().is_none());
    assert!(theirs.asked().is_empty());
    let nobody = engine
        .search_and_remove(Scope::Tenants(Vec::new()), by_sender(), actor, "phish")
        .await
        .unwrap();
    assert_eq!(nobody, Queued::default());
    // The other tenant can see neither the search nor its result.
    assert!(engine
        .jobs(&Scope::tenant("other"), None, None, 10)
        .unwrap()
        .is_empty());
    let searches = audit(&state, "remediation.search");
    let first = &searches.last().unwrap().entry;
    assert_eq!(
        (first.actor.as_str(), first.tenant_id.as_deref()),
        (actor, Some("agency"))
    );
    assert_eq!(first.details["reason"], "phish");
    assert_eq!(first.details["counts"]["queued"], 1);
    // The held message keeps its verdict and the reason for it.
    let held = MessageQuery {
        id: Some("M3".into()),
        ..MessageQuery::default()
    };
    assert_eq!(
        state.messages.list(&Scope::All, &held).unwrap()[0].reason,
        ""
    );
}

#[tokio::test]
async fn a_failed_sync_keeps_what_was_there() {
    let dir = tempfile::tempdir().unwrap();
    let graph = graph(dir.path()).await;
    let state = State::in_memory().unwrap();
    {
        let mut tenant = graph.tenant.lock().unwrap();
        tenant.users[0]["displayName"] = json!("Sam Lee");
        let mut guest = user("lee@other.example", "Lee Wong", &[]);
        guest["userType"] = json!("Guest");
        tenant.users.push(guest);
    }
    let csv = CsvDirectory::parse("jo@agency.example,Jo Park\n").unwrap();
    let staff = Arc::new(StaffDirectory::new(csv));
    let router = Arc::new(graph_router(&graph, dir.path(), &state));
    let sync = DirectorySync::new(state.clone(), router.clone(), Some(staff.clone())).unwrap();
    assert_eq!(sync.sync_now("agency").await.unwrap(), 3);
    let known = |address: &str| state.recipients.lookup(address).unwrap();
    assert!(matches!(known("sam@agency.example"), Lookup::Known { .. }));
    assert_eq!(known("nobody@agency.example"), Lookup::Unknown);
    // The guest belongs to another tenant's domain, whose mail must not be
    // refused on this directory's word.
    assert_eq!(known("someone@other.example"), Lookup::NoData);
    assert_eq!(staff.by_name("Sam Lee")[0].email, "sam@agency.example");
    assert_eq!(staff.by_name("Jo Park").len(), 1);

    // The second page fails.
    let denied = Reply::json(403, json!({ "error": { "code": "AccessDenied" } }));
    graph.tenant.lock().unwrap().fail = vec![("contacts", denied)];
    graph.tenant.lock().unwrap().users.remove(0);
    assert!(sync.sync_now("agency").await.is_err());
    assert!(matches!(known("sam@agency.example"), Lookup::Known { .. }));
    let status = sync.status(&Scope::tenant("agency")).unwrap();
    assert_eq!((status.len(), status[0].addresses), (1, 3));
    assert!(status[0].error.contains("AccessDenied") && status[0].succeeded_at.is_some());
    assert!(sync.status(&Scope::tenant("other")).unwrap().is_empty());

    // An answer with nobody in our domains is not believed either.
    let kept = graph.tenant.lock().unwrap().users.split_off(0);
    assert!(sync.sync_now("agency").await.is_err());
    assert!(matches!(known("sam@agency.example"), Lookup::Known { .. }));
    graph.tenant.lock().unwrap().users = kept;
    assert_eq!(sync.sync_now("agency").await.unwrap(), 2);
    assert_eq!(known("sam@agency.example"), Lookup::Unknown);
    assert!(staff.by_name("Sam Lee").is_empty());
    assert!(sync.sync_now("other").await.is_err());

    // After a restart the people are there before the first sync.
    let staff = Arc::new(StaffDirectory::default());
    graph.tenant.lock().unwrap().users[0]["displayName"] = json!("Kim Tran");
    sync.sync_now("agency").await.unwrap();
    DirectorySync::new(state.clone(), router, Some(staff.clone())).unwrap();
    assert_eq!(staff.by_name("Kim Tran").len(), 1);
}

#[cfg(not(feature = "ews"))]
#[test]
fn a_build_without_ews_says_so_when_it_is_configured() {
    let mailboxes: MailboxesConfig = toml::from_str(
        "[[exchange_ews]]\ntenant = \"agency\"\nurl = \"https://10.0.0.5/EWS/Exchange.asmx\"\n\
         username = \"svc@agency.example\"\n",
    )
    .unwrap();
    let state = State::in_memory().unwrap();
    let err = Router::from_config(&mailboxes, &[agency()], &guard(), &state)
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("no EWS support"), "{err}");
}
