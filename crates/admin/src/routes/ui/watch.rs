//! Health, mailbox removals and the trial report.
use super::{
    back_to, day, grouped, page, segment, tenant_choices, text, verdict_label, when, Ctx, For,
    Page, When,
};
use crate::{
    auth::Actor,
    rbac::Permission,
    routes::{health, removals, reports},
    state::AppState,
};
use askama::Template;
use axum::{
    extract::{Path, Query, State},
    Form,
};
use currawong_integrations::remediation::Queued;
use currawong_store::Tenant;
use serde::Deserialize;

// ------------------------------------------------------------------ health

pub struct ServerLine {
    pub check: health::ServerCheck,
    pub at: When,
    /// `90 days left`, or empty when no certificate was seen.
    pub certificate: String,
}

pub fn server_line(check: health::ServerCheck) -> ServerLine {
    ServerLine {
        at: when(check.checked_at),
        certificate: match check.certificate_days_left {
            Some(days) if days < 0 => "Expired".into(),
            Some(1) => "1 day left".into(),
            Some(days) => format!("{} days left", grouped(days)),
            None => String::new(),
        },
        check,
    }
}

struct FlowLine {
    tenant: String,
    direction: &'static str,
    last: Option<When>,
    stalled: bool,
}

struct FeedLine {
    name: String,
    path: String,
    indicators: String,
    last: Option<When>,
    error: String,
}

struct SyncLine {
    tenant: String,
    source: &'static str,
    at: When,
    addresses: String,
    error: String,
}

#[derive(Template)]
#[template(path = "ui/health.html")]
struct HealthPage {
    ctx: Ctx,
    servers: Vec<ServerLine>,
    flows: Vec<FlowLine>,
    syncs: Vec<SyncLine>,
    feeds: Option<Vec<FeedLine>>,
    sandbox: Option<String>,
    checked: bool,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct At {
    tenant: String,
    done: Option<String>,
}

pub async fn health(State(state): State<AppState>, actor: Actor, Query(at): Query<At>) -> Page {
    let scope = actor.narrow(text(&Some(at.tenant)).as_deref()).on(&actor)?;
    let found = health::look(&state, &actor, scope).await.on(&actor)?;
    Ok(page(&HealthPage {
        ctx: Ctx::new(&actor, "Health", "/health").done(at.done.as_deref()),
        servers: found.servers.into_iter().map(server_line).collect(),
        flows: found
            .flows
            .into_iter()
            .map(|flow| FlowLine {
                direction: if flow.direction == "inbound" {
                    "Into Exchange"
                } else {
                    "Out of Exchange"
                },
                tenant: flow.tenant_id,
                last: flow.last.map(when),
                stalled: flow.stalled,
            })
            .collect(),
        syncs: found
            .directories
            .into_iter()
            .map(|sync| SyncLine {
                tenant: sync.tenant_id,
                source: super::manage::platform_label(&sync.source),
                at: when(sync.attempted_at),
                addresses: grouped(sync.addresses as i64),
                error: sync.error,
            })
            .collect(),
        feeds: found.feeds.map(|feeds| {
            feeds
                .into_iter()
                .map(|feed| FeedLine {
                    path: format!("/feeds/{}/import", segment(&feed.name)),
                    name: feed.name,
                    indicators: grouped(feed.indicators as i64),
                    last: feed.last_success.map(when),
                    error: feed.last_error.unwrap_or_default(),
                })
                .collect()
        }),
        sandbox: found.sandbox_pending.map(|pending| grouped(pending as i64)),
        checked: state.cfg.exchange.health.enabled,
    }))
}

pub async fn import_feed(
    State(state): State<AppState>,
    actor: Actor,
    Path(name): Path<String>,
) -> Page {
    health::import_feed(&state, &actor, &name)
        .await
        .on(&actor)?;
    Ok(back_to("/health", "imported"))
}

// ---------------------------------------------------------------- removals

#[derive(Default, Clone, Deserialize)]
#[serde(default)]
pub struct RemovalForm {
    pub tenant: String,
    pub sender: String,
    pub recipient: String,
    pub subject: String,
    pub internet_message_id: String,
    pub since: String,
    pub until: String,
    pub reason: String,
    pub state: String,
    pub before: Option<i64>,
    pub done: Option<String>,
}

struct JobLine {
    href: String,
    at: When,
    recipient: String,
    sender: String,
    reason: String,
    by: String,
    label: &'static str,
    kind: &'static str,
    detail: String,
}

#[derive(Template)]
#[template(path = "ui/removals.html")]
struct RemovalsPage {
    ctx: Ctx,
    search: RemovalForm,
    tenants: Vec<Tenant>,
    rows: Vec<JobLine>,
    next: Option<String>,
    can_remove: bool,
    outcome: Option<String>,
}

const JOBS: usize = 50;

fn job_label(state: &str) -> (&'static str, &'static str) {
    match state {
        "pending" => ("Waiting", "wait"),
        "removed" => ("Removed", "good"),
        "not_found" => ("Not in the mailbox", "quiet"),
        "expanded" => ("Group", "quiet"),
        _ => ("Failed", "bad"),
    }
}

async fn show(
    state: &AppState,
    actor: &Actor,
    search: RemovalForm,
    outcome: Option<String>,
) -> Page {
    let scope = actor
        .narrow(text(&Some(search.tenant.clone())).as_deref())
        .on(actor)?;
    let filter = removals::Filter {
        state: text(&Some(search.state.clone())),
        before: search.before,
        limit: Some(JOBS),
        ..removals::Filter::default()
    };
    let jobs = removals::jobs(state, scope, filter).await.on(actor)?;
    let next = (jobs.len() == JOBS)
        .then(|| jobs.last().map(|job| job.id.to_string()))
        .flatten()
        .map(|before| {
            super::link(
                "/removals",
                &[
                    ("tenant", &search.tenant),
                    ("state", &search.state),
                    ("before", &before),
                ],
            )
        });
    Ok(page(&RemovalsPage {
        ctx: Ctx::new(actor, "Remove mail", "/messages").done(search.done.as_deref()),
        tenants: tenant_choices(state, actor).await.on(actor)?,
        rows: jobs
            .into_iter()
            .map(|job| {
                let (label, kind) = job_label(&job.state);
                JobLine {
                    href: format!("/messages/{}", segment(&job.message_id)),
                    at: when(job.created_at),
                    recipient: job.recipient,
                    sender: job.mail_from,
                    reason: job.reason,
                    by: job.requested_by,
                    label,
                    kind,
                    detail: job.detail,
                }
            })
            .collect(),
        next,
        can_remove: actor.can(Permission::MessagesRemove),
        search,
        outcome,
    }))
}

pub async fn removals(
    State(state): State<AppState>,
    actor: Actor,
    Query(search): Query<RemovalForm>,
) -> Page {
    show(&state, &actor, search, None).await
}

fn count(number: usize, one: &str, many: &str) -> String {
    format!(
        "{} {}",
        grouped(number as i64),
        if number == 1 { one } else { many }
    )
}

/// What a search did, in a sentence or two.
fn outcome(found: &Queued) -> String {
    let mut parts = Vec::new();
    if found.queued > 0 {
        parts.push(format!(
            "Removing {}.",
            count(found.queued, "delivered copy", "delivered copies")
        ));
    }
    if found.held_back > 0 {
        parts.push(format!(
            "Holding {} before delivery.",
            count(found.held_back, "copy", "copies")
        ));
    }
    if parts.is_empty() {
        parts.push("No copy to remove was found.".into());
    }
    for (number, what) in [
        (found.already_removed, "removed earlier"),
        (found.not_delivered, "never delivered"),
        (found.outside, "sent to outside addresses"),
    ] {
        if number > 0 {
            parts.push(format!(
                "{} {what}.",
                count(number, "copy was", "copies were")
            ));
        }
    }
    parts.join(" ")
}

pub async fn remove(
    State(state): State<AppState>,
    actor: Actor,
    Form(form): Form<RemovalForm>,
) -> Page {
    let search = removals::Search {
        sender: text(&Some(form.sender.clone())),
        recipient: text(&Some(form.recipient.clone())),
        subject: text(&Some(form.subject.clone())),
        internet_message_id: text(&Some(form.internet_message_id.clone())),
        since: day(Some(&form.since), false).on(&actor)?,
        until: day(Some(&form.until), true).on(&actor)?,
        tenant: text(&Some(form.tenant.clone())),
        reason: form.reason.clone(),
    };
    let found = removals::search(&state, &actor, search).await.on(&actor)?;
    let kept = RemovalForm {
        tenant: form.tenant,
        ..RemovalForm::default()
    };
    show(&state, &actor, kept, Some(outcome(&found))).await
}

// ------------------------------------------------------------------- trial

struct Would {
    label: &'static str,
    kind: String,
    direction: &'static str,
    messages: String,
    recipients: String,
}

struct ExampleLine {
    kind: String,
    label: &'static str,
    reason: String,
    sender: String,
    subject: String,
}

#[derive(Template)]
#[template(path = "ui/trial.html")]
struct TrialPage {
    ctx: Ctx,
    search: TrialSearch,
    tenants: Vec<Tenant>,
    messages: String,
    none: bool,
    unreadable: String,
    verdicts: Vec<Would>,
    threats: Vec<(String, String)>,
    targets: Vec<(String, String)>,
    examples: Vec<ExampleLine>,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default)]
pub struct TrialSearch {
    pub tenant: String,
    pub since: String,
    pub until: String,
}

/// What enforcing would have done.
fn would(verdict: &str) -> &'static str {
    match verdict {
        "deliver" => "Would be delivered",
        "quarantine" => "Would be quarantined",
        "reject" => "Would be rejected",
        "discard" => "Would be discarded",
        "defer" => "Not scanned in time",
        other => verdict_label(other),
    }
}

pub async fn trial(
    State(state): State<AppState>,
    actor: Actor,
    Query(search): Query<TrialSearch>,
) -> Page {
    let scope = actor
        .narrow(text(&Some(search.tenant.clone())).as_deref())
        .on(&actor)?;
    let since = day(Some(&search.since), false).on(&actor)?;
    let until = day(Some(&search.until), true).on(&actor)?;
    let found = reports::trial_of(&state, scope, since, until)
        .await
        .on(&actor)?;
    let number = |count: u64| grouped(count as i64);
    Ok(page(&TrialPage {
        ctx: Ctx::new(&actor, "Trial report", "/reports"),
        tenants: tenant_choices(&state, &actor).await.on(&actor)?,
        search,
        messages: number(found.messages),
        none: found.messages == 0,
        unreadable: if found.unreadable > 0 {
            number(found.unreadable)
        } else {
            String::new()
        },
        verdicts: found
            .verdicts
            .into_iter()
            .filter(|row| row.verdict != "unreadable")
            .map(|row| Would {
                label: would(&row.verdict),
                kind: row.verdict,
                direction: if row.direction == "outbound" {
                    "Outbound"
                } else {
                    "Inbound"
                },
                messages: number(row.messages),
                recipients: number(row.recipients),
            })
            .collect(),
        threats: found
            .threats
            .into_iter()
            .map(|row| (row.reason, number(row.messages)))
            .collect(),
        targets: found
            .targets
            .into_iter()
            .map(|row| (row.recipient, number(row.messages)))
            .collect(),
        examples: found
            .examples
            .into_iter()
            .map(|row| ExampleLine {
                label: would(&row.verdict),
                kind: row.verdict,
                reason: row.reason,
                sender: row.sender,
                subject: if row.subject.trim().is_empty() {
                    "(no subject)".into()
                } else {
                    row.subject
                },
            })
            .collect(),
    }))
}
