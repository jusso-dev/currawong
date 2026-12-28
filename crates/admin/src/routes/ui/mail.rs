//! Overview, message tracking, quarantine and reports.
use super::{
    back_to, day, grouped, link, names, page, segment, tenant_choices, text, verdict_label, when,
    Ctx, For, Names, Page, When,
};
use crate::{
    auth::Actor,
    rbac::Permission,
    routes::{certificates, domains, health, messages, policies, quarantine, refusals},
    state::AppState,
};
use askama::Template;
use axum::{
    extract::{Path, Query, State},
    response::{IntoResponse, Redirect},
    Form,
};
use currawong_core::Direction;
use currawong_quarantine::{Item, LinkAction, QuarantineStore, Role};
use currawong_store::{AuditQuery, MessageRow, RefusalRow, Scope, Tenant};
use serde::Deserialize;

#[derive(Default, Deserialize)]
pub struct Done {
    pub done: Option<String>,
}

// ---------------------------------------------------------------- overview

struct Tally {
    label: &'static str,
    kind: String,
    count: String,
    href: String,
    /// Width of the bar, in whole per cent.
    share: i64,
}

/// Things that need attention on the overview.
const MOST: usize = 8;

struct Attention {
    /// Something is broken, rather than waiting for somebody.
    failed: bool,
    text: String,
    href: String,
}

struct AuditLine {
    at: When,
    /// The target means something to a reader: not a message id.
    shown: bool,
    actor: String,
    action: String,
    target: String,
}

#[derive(Template)]
#[template(path = "ui/home.html")]
struct HomePage {
    ctx: Ctx,
    inbound: Vec<Tally>,
    outbound: Vec<Tally>,
    held: String,
    attention: Vec<Attention>,
    /// How many more there are than fit.
    more: usize,
    recent: Vec<AuditLine>,
}

/// Those of the tenants' own, for people who do not get [`health::gateway`].
fn certificates_due(all: &[certificates::Certificate]) -> Vec<Attention> {
    let due = |state: &str, one: &str, many: &str| {
        let mut found = all.iter().filter(|one| one.state == state);
        let first = found.next()?;
        Some(Attention {
            failed: state == "expired",
            text: match found.count() {
                0 => format!("The S/MIME certificate of {} {one}", first.row.address),
                others => format!("{} S/MIME certificates of recipients {many}", others + 1),
            },
            href: "/certificates".into(),
        })
    };
    let expired = due("expired", "has expired", "have expired");
    let soon = due("soon", "expires within 30 days", "expire within 30 days");
    expired.into_iter().chain(soon).collect()
}

pub async fn home(State(state): State<AppState>, actor: Actor) -> Page {
    if !actor.can(Permission::MessagesRead) {
        return Ok(Redirect::to("/quarantine").into_response());
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let since = now - 86_400;
    let (scope, principal) = (actor.scope.clone(), actor.principal());
    let (counts, held, recent) = state
        .run(move |s| {
            let query = currawong_quarantine::ListQuery {
                limit: Some(500),
                ..Default::default()
            };
            let recent = AuditQuery {
                limit: Some(6),
                ..AuditQuery::default()
            };
            Ok((
                s.store.messages.counts(&scope, since, now)?,
                s.quarantine.list(&principal, &query)?,
                s.store.audit.list(&scope, &recent)?,
            ))
        })
        .await
        .on(&actor)?;
    let tallies = |direction: &str| -> Vec<Tally> {
        let mine: Vec<_> = counts
            .iter()
            .filter(|count| count.direction == direction && !count.monitor)
            .collect();
        let total: i64 = mine.iter().map(|count| count.recipients).sum();
        mine.into_iter()
            .map(|count| Tally {
                label: verdict_label(&count.verdict),
                kind: count.verdict.clone(),
                count: grouped(count.recipients),
                href: link(
                    "/messages",
                    &[
                        ("verdict", &count.verdict),
                        ("direction", direction),
                        ("since_at", &since.to_string()),
                        ("mail", "handled"),
                    ],
                ),
                share: (count.recipients * 100 / total.max(1)).max(1),
            })
            .collect()
    };
    let names = names(&state, &actor).await.on(&actor)?;
    let mut attention = Vec::new();
    for check in health::gateway(&state, &actor).unwrap_or_default() {
        // What to do about it is on the Health page.
        if let Some(advice) = &check.advice {
            let first = advice.split(". ").next().unwrap_or(advice);
            attention.push(Attention {
                failed: check.level == "failed",
                text: first.trim_end_matches('.').into(),
                href: "/health".into(),
            });
        }
    }
    let domains = domains::all(&state, actor.scope.clone()).await.on(&actor)?;
    if !actor.can(Permission::PlatformRead) {
        let all = certificates::all(&state, actor.scope.clone()).await;
        attention.extend(certificates_due(&all.on(&actor)?));
        let dkim = currawong_core::vitals::read().dkim.unwrap_or_default();
        for domain in &domains {
            let record = format!("._domainkey.{}", domain.domain);
            if dkim.missing.iter().any(|name| name.ends_with(&record)) {
                attention.push(Attention {
                    failed: true,
                    text: format!(
                        "DNS does not have the DKIM key that mail from {} is signed with",
                        domain.domain
                    ),
                    href: format!("/domains/{}/records#records", segment(&domain.domain)),
                });
            }
        }
    }
    match policies::unseen(&state, &actor).await {
        Ok(new) if new.is_empty() || !actor.can(Permission::PlatformWrite) => {}
        Ok(new) => attention.push(Attention {
            failed: false,
            text: match new.len() {
                1 => "1 default policy is waiting for your decision".into(),
                count => format!("{count} default policies are waiting for your decision"),
            },
            href: "/policies".into(),
        }),
        // The Policies page says what is wrong with them.
        Err(err) => tracing::warn!(err = %err.message(), "new default policies not looked for"),
    }
    for host in state.exchange.hosts() {
        if actor.scope.allows(host.tenant_id.as_deref()) && !host.result.passed() {
            attention.push(Attention {
                failed: true,
                text: format!("{} failed its last check", host.result.host),
                href: "/health".into(),
            });
        }
    }
    for flow in state.exchange.flows() {
        if actor.scope.allows(Some(&flow.tenant_id)) && flow.stalled {
            let tenant = names.of(&flow.tenant_id);
            attention.push(Attention {
                failed: true,
                text: match flow.direction {
                    Direction::Inbound => {
                        format!("No mail is reaching Exchange for {tenant}")
                    }
                    Direction::Outbound => {
                        format!("No mail is coming from Exchange for {tenant}")
                    }
                },
                href: "/health".into(),
            });
        }
    }
    for domain in domains {
        if domain.active {
            continue;
        }
        let state = if domain.source == "file" {
            "belongs to a suspended tenant"
        } else if domain.verified_at.is_none() {
            "is waiting for its ownership record"
        } else if domain.route.is_none() {
            "needs a mail server"
        } else {
            "is ready to activate"
        };
        attention.push(Attention {
            failed: domain.source == "file",
            text: format!("{} {state}", domain.domain),
            href: link(
                &format!("/domains/{}", segment(&domain.domain)),
                &[("tenant", domain.tenant_id.as_deref().unwrap_or_default())],
            ),
        });
    }
    // What is broken comes first, so that it is not what is left out.
    attention.sort_by_key(|item| !item.failed);
    let more = attention.len().saturating_sub(MOST);
    attention.truncate(MOST);
    let page_of = held.items.len();
    Ok(page(&HomePage {
        ctx: Ctx::new(&actor, "Overview", "/"),
        inbound: tallies("inbound"),
        outbound: tallies("outbound"),
        held: if held.next.is_some() {
            format!("{page_of}+")
        } else {
            page_of.to_string()
        },
        attention,
        more,
        recent: recent
            .into_iter()
            .map(|row| AuditLine {
                shown: !matches!(
                    row.entry.action.split('.').next(),
                    Some("remediation" | "verdict" | "message" | "quarantine" | "login")
                ),
                at: when(row.ts),
                actor: row.entry.actor,
                action: super::action_text(&row.entry.action),
                target: row.entry.target,
            })
            .collect(),
    }))
}

// ---------------------------------------------------------------- messages

/// The search form. Every field is text, as browsers send empty ones too.
#[derive(Default, Clone, Deserialize)]
#[serde(default)]
pub struct Search {
    pub tenant: String,
    pub sender: String,
    pub recipient: String,
    pub subject: String,
    pub verdict: String,
    pub direction: String,
    pub queue: String,
    pub since: String,
    pub until: String,
    /// The same as moments: see [`day`].
    pub since_at: String,
    pub until_at: String,
    /// `handled` or `watched`; everything by default.
    pub mail: String,
    pub cursor: String,
    pub all: Option<String>,
}

impl Search {
    fn next(&self, path: &str, cursor: &str) -> String {
        link(
            path,
            &[
                ("tenant", &self.tenant),
                ("sender", &self.sender),
                ("recipient", &self.recipient),
                ("subject", &self.subject),
                ("verdict", &self.verdict),
                ("direction", &self.direction),
                ("queue", &self.queue),
                ("since", &self.since),
                ("until", &self.until),
                ("since_at", &self.since_at),
                ("until_at", &self.until_at),
                ("mail", &self.mail),
                ("all", self.all.as_deref().unwrap_or_default()),
                ("cursor", cursor),
            ],
        )
    }
}

fn some(value: &str) -> Option<String> {
    text(&Some(value.to_string()))
}

pub struct MessageLine {
    pub href: String,
    pub at: When,
    pub sender: String,
    pub recipient: String,
    pub subject: String,
    pub verdict: String,
    pub verdict_label: &'static str,
    pub reason: String,
    /// The reason in words, when it is known.
    pub why: &'static str,
    pub delivery: String,
    /// Condemned after it was delivered, and not taken out yet.
    pub exposed: bool,
}

fn exposed(row: &MessageRow) -> bool {
    row.delivery.as_deref() == Some("delivered")
        && row.remediated_at.is_none()
        && !row.monitor
        && matches!(row.verdict.as_str(), "quarantine" | "reject" | "discard")
}

/// The delivery result in a word or two.
fn delivery_text(row: &MessageRow) -> String {
    if row.remediated_at.is_some() {
        return "Removed from mailbox".into();
    }
    if exposed(row) {
        return "Still in mailbox".into();
    }
    if row.monitor && row.delivery.is_none() {
        return "Only watched".into();
    }
    match (row.verdict.as_str(), row.delivery.as_deref()) {
        (_, Some("delivered")) => "Accepted by mail server".into(),
        (_, Some("temp")) => "Retrying".into(),
        (_, Some("perm" | "bounced")) => "Refused by mail server".into(),
        (_, Some("recalled")) => "Held before delivery".into(),
        ("deliver", None) => "Queued".into(),
        ("quarantine", None) => "Held in quarantine".into(),
        _ => String::new(),
    }
}

pub fn message_line(row: MessageRow) -> MessageLine {
    MessageLine {
        href: format!("/messages/{}", segment(&row.id)),
        at: when(row.received_at),
        verdict_label: if row.monitor {
            super::would(&row.verdict)
        } else {
            verdict_label(&row.verdict)
        },
        delivery: delivery_text(&row),
        exposed: exposed(&row),
        sender: if row.mail_from.is_empty() {
            "(bounce)".into()
        } else {
            row.mail_from
        },
        recipient: row.recipient,
        subject: if row.subject.trim().is_empty() {
            "(no subject)".into()
        } else {
            row.subject
        },
        verdict: row.verdict,
        why: currawong_policy::cause(&row.reason).unwrap_or_default(),
        reason: row.reason,
    }
}

#[derive(Template)]
#[template(path = "ui/messages.html")]
struct MessagesPage {
    ctx: Ctx,
    search: Search,
    tenants: Vec<Tenant>,
    rows: Vec<MessageLine>,
    next: Option<String>,
    /// Some tenant's mail is only watched, so it can be told apart.
    watches: bool,
    /// The start of the period, when a link set it and no date shows it.
    from: Option<When>,
    clear: String,
}

pub async fn messages(
    State(state): State<AppState>,
    actor: Actor,
    Query(search): Query<Search>,
) -> Page {
    let scope = actor.narrow(some(&search.tenant).as_deref()).on(&actor)?;
    let since = day(&search.since, &search.since_at, false).on(&actor)?;
    let filter = messages::Filter {
        sender: some(&search.sender),
        recipient: some(&search.recipient),
        subject: some(&search.subject),
        verdict: some(&search.verdict),
        direction: some(&search.direction),
        since,
        until: day(&search.until, &search.until_at, true).on(&actor)?,
        monitor: match search.mail.as_str() {
            "handled" => Some(false),
            "watched" => Some(true),
            _ => None,
        },
        cursor: some(&search.cursor),
        limit: Some(50),
        ..messages::Filter::default()
    };
    let found = messages::find(&state, scope, filter).await.on(&actor)?;
    let tenants = tenant_choices(&state, &actor).await.on(&actor)?;
    Ok(page(&MessagesPage {
        ctx: Ctx::new(&actor, "Messages", "/messages"),
        next: found.next.map(|cursor| search.next("/messages", &cursor)),
        rows: found.items.into_iter().map(message_line).collect(),
        watches: state.cfg.relay.tenants.iter().any(|t| t.monitors()),
        from: since.filter(|_| search.since.is_empty()).map(when),
        clear: Search {
            since_at: String::new(),
            ..search.clone()
        }
        .next("/messages", ""),
        search,
        tenants,
    }))
}

#[derive(Template)]
#[template(path = "ui/refused.html")]
struct RefusedPage {
    ctx: Ctx,
    search: RefusedSearch,
    tenants: Vec<Tenant>,
    rows: Vec<RefusedLine>,
    next: Option<String>,
    /// Sees what belongs to no tenant too.
    everything: bool,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default)]
pub struct RefusedSearch {
    tenant: String,
    sender: String,
    recipient: String,
    ip: String,
    since: String,
    until: String,
    since_at: String,
    until_at: String,
    cursor: String,
}

struct RefusedLine {
    at: When,
    /// `4 times`, and since when. `None` for once.
    times: Option<(String, When)>,
    sender: String,
    recipient: String,
    ip: String,
    helo: String,
    reply: String,
    /// It was asked to come back.
    later: bool,
    /// The messages of this sender to this recipient since: whether it came
    /// after all. Empty when either is not known.
    since: String,
}

fn refused_line(row: RefusalRow) -> RefusedLine {
    let known = |address: &str| address.contains('@');
    let since = match known(&row.mail_from) && known(&row.recipient) {
        true => link(
            "/messages",
            &[
                ("tenant", row.tenant_id.as_deref().unwrap_or_default()),
                ("sender", &row.mail_from),
                ("recipient", &row.recipient),
                ("since_at", &row.first_at.to_string()),
            ],
        ),
        false => String::new(),
    };
    RefusedLine {
        since,
        at: when(row.last_at),
        times: (row.times > 1)
            .then(|| (format!("{} times", grouped(row.times)), when(row.first_at))),
        later: row.reply.starts_with('4'),
        sender: match row.mail_from.as_str() {
            "" => "Sender not given".into(),
            "<>" => "A mail system (bounce or notice)".into(),
            _ => row.mail_from,
        },
        recipient: row.recipient,
        ip: row.ip,
        helo: row.helo,
        reply: row.reply,
    }
}

pub async fn refused(
    State(state): State<AppState>,
    actor: Actor,
    Query(search): Query<RefusedSearch>,
) -> Page {
    let scope = actor.narrow(some(&search.tenant).as_deref()).on(&actor)?;
    let everything = scope == Scope::All;
    let filter = refusals::Filter {
        tenant: None,
        sender: some(&search.sender),
        recipient: some(&search.recipient),
        ip: some(&search.ip),
        since: day(&search.since, &search.since_at, false).on(&actor)?,
        until: day(&search.until, &search.until_at, true).on(&actor)?,
        cursor: some(&search.cursor),
        limit: Some(50),
    };
    let found = refusals::find(&state, scope, filter).await.on(&actor)?;
    let next = found.next.map(|cursor| {
        link(
            "/refused",
            &[
                ("tenant", &search.tenant),
                ("sender", &search.sender),
                ("recipient", &search.recipient),
                ("ip", &search.ip),
                ("since", &search.since),
                ("until", &search.until),
                ("since_at", &search.since_at),
                ("until_at", &search.until_at),
                ("cursor", &cursor),
            ],
        )
    });
    Ok(page(&RefusedPage {
        ctx: Ctx::new(&actor, "Refused mail", "/messages"),
        rows: found.items.into_iter().map(refused_line).collect(),
        tenants: tenant_choices(&state, &actor).await.on(&actor)?,
        next,
        search,
        everything,
    }))
}

struct Copy {
    line: MessageLine,
    /// The held item, when this person may see it.
    held: Option<String>,
    /// How its removal is going.
    removal: Option<String>,
    policy: Option<PolicyLink>,
}

/// The policy that decided about a message.
struct PolicyLink {
    id: String,
    /// `None` when it is one of the platform's that this person cannot open.
    href: Option<String>,
}

/// One for each tenant and reason, in the same order.
async fn policy_links(
    state: &AppState,
    actor: &Actor,
    reasons: Vec<(Option<String>, String)>,
) -> Result<Vec<Option<PolicyLink>>, crate::error::ApiError> {
    let named = policies::named(state, actor, reasons.clone()).await?;
    let link = |(named, (_, id)): (Option<policies::Named>, (_, String))| {
        let policy = named?;
        let owner = policy.owner.unwrap_or_default();
        let href = link("/policies/edit", &[("id", &id), ("tenant", &owner)]);
        Some(PolicyLink {
            href: policy.open.then_some(href),
            id,
        })
    };
    Ok(named.into_iter().zip(reasons).map(link).collect())
}

#[derive(Template)]
#[template(path = "ui/message.html")]
struct MessagePage {
    ctx: Ctx,
    id: String,
    internet_id: String,
    direction: String,
    score: Option<String>,
    first: MessageLine,
    rows: Vec<Copy>,
    can_remove: bool,
    portal: Vec<PortalLine>,
    can_withdraw: bool,
    /// More than one copy can still be withdrawn.
    several: bool,
}

/// One recipient's copy in the secure portal.
struct PortalLine {
    recipient: String,
    label: &'static str,
    tag: &'static str,
    /// What `at` is the time of.
    note: &'static str,
    at: When,
    /// Says whether it was ever opened, unless the label does.
    says_opened: bool,
    opened: Option<When>,
    there: bool,
    locked: bool,
}

fn portal_line(copy: messages::PortalCopy) -> PortalLine {
    let (label, tag, note, at) = match copy.state.as_str() {
        "withdrawn" => ("Withdrawn", "", "", copy.withdrawn_at),
        "expired" => ("Expired", "", "", None),
        "locked" => ("Locked", "wait", "After five wrong codes. Kept until", None),
        "opened" => ("Opened", "", "", copy.opened_at),
        _ => ("Not opened yet", "wait", "Can be opened until", None),
    };
    PortalLine {
        there: copy.there(),
        locked: copy.state == "locked",
        at: when(at.unwrap_or(copy.expires_at)),
        says_opened: !matches!(copy.state.as_str(), "opened" | "waiting"),
        opened: copy.opened_at.map(when),
        recipient: copy.recipient,
        label,
        tag,
        note,
    }
}

/// Follow each copy to where it is now.
async fn follow(
    state: &AppState,
    actor: &Actor,
    rows: Vec<MessageRow>,
) -> Result<Vec<Copy>, crate::error::ApiError> {
    let principal = actor.principal();
    let reasons = rows
        .iter()
        .map(|row| (row.tenant_id.clone(), row.reason.clone()));
    let policies = policy_links(state, actor, reasons.collect()).await?;
    state
        .run(move |s| {
            rows.into_iter()
                .zip(policies)
                .map(|(row, policy)| {
                    let held = if row.verdict == "quarantine" && row.delivery.is_none() {
                        let id = QuarantineStore::item_id(&row.id, &row.recipient);
                        let item = s.quarantine.get(&id)?;
                        item.filter(|item| s.quarantine.can_see(&principal, item) && item.held())
                            .map(|item| format!("/quarantine/{}", segment(&item.id)))
                    } else {
                        None
                    };
                    let job = if exposed(&row) {
                        s.remediator.job(&row.id, &row.recipient)?
                    } else {
                        None
                    };
                    let removal = job.map(|job| match job.state.as_str() {
                        "pending" => "Removal waiting".to_string(),
                        "expanded" => "Being removed from each member of the group".into(),
                        "not_found" => "Removal did not find it in the mailbox".into(),
                        _ => format!("Removal failed: {}", job.detail),
                    });
                    Ok(Copy {
                        line: message_line(row),
                        held,
                        removal,
                        policy,
                    })
                })
                .collect()
        })
        .await
}

pub async fn message(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Query(done): Query<Done>,
) -> Page {
    let rows = messages::rows(&state, actor.scope.clone(), id.clone())
        .await
        .on(&actor)?;
    let can_remove = actor.can(Permission::MessagesRemove)
        && rows.iter().any(|row| match row.delivery.as_deref() {
            Some("delivered") => row.remediated_at.is_none(),
            None | Some("temp") => row.verdict == "deliver" && !row.monitor,
            _ => false,
        });
    let Some(head) = rows.first().cloned() else {
        return Err(super::Failed(
            Box::new(actor),
            crate::error::ApiError::NotFound,
        ));
    };
    let portal: Vec<PortalLine> = messages::in_portal(&state, &rows)
        .await
        .on(&actor)?
        .into_iter()
        .map(portal_line)
        .collect();
    Ok(page(&MessagePage {
        ctx: Ctx::new(&actor, "Message", "/messages").done(done.done.as_deref()),
        id,
        internet_id: head.internet_message_id.clone(),
        direction: head.direction.clone(),
        score: head.score.map(|score| format!("{score:.1}")),
        first: message_line(head),
        rows: follow(&state, &actor, rows).await.on(&actor)?,
        can_remove,
        several: portal.iter().filter(|copy| copy.there).count() > 1,
        can_withdraw: actor.can(Permission::MessagesRemove) && portal.iter().any(|copy| copy.there),
        portal,
    }))
}

#[derive(Deserialize)]
pub struct ReasonForm {
    #[serde(default)]
    pub reason: String,
}

pub async fn remove_message(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Form(form): Form<ReasonForm>,
) -> Page {
    let removal = messages::Removal {
        reason: form.reason,
        recipient: None,
    };
    messages::claw_back(&state, &actor, actor.scope.clone(), id.clone(), removal)
        .await
        .on(&actor)?;
    Ok(back_to(&format!("/messages/{}", segment(&id)), "removal"))
}

#[derive(Deserialize)]
pub struct WithdrawForm {
    #[serde(default)]
    reason: String,
    /// `*` for every recipient.
    #[serde(default)]
    recipient: String,
}

pub async fn withdraw_message(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Form(form): Form<WithdrawForm>,
) -> Page {
    let recipient = match form.recipient.trim() {
        "" => {
            return Err(crate::error::ApiError::Invalid(
                "choose whose copy to withdraw".into(),
            ))
            .on(&actor)
        }
        "*" => None,
        one => Some(one.to_string()),
    };
    let asked = messages::Withdrawal {
        reason: form.reason,
        recipient,
    };
    messages::take_back(&state, &actor, actor.scope.clone(), id.clone(), asked)
        .await
        .on(&actor)?;
    Ok(back_to(&format!("/messages/{}", segment(&id)), "withdrawn"))
}

#[derive(Deserialize)]
pub struct UnlockForm {
    #[serde(default)]
    recipient: String,
}

pub async fn unlock_message(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Form(form): Form<UnlockForm>,
) -> Page {
    let scope = actor.scope.clone();
    messages::let_in(&state, &actor, scope, id.clone(), form.recipient.trim())
        .await
        .on(&actor)?;
    Ok(back_to(&format!("/messages/{}", segment(&id)), "unlocked"))
}

// -------------------------------------------------------------- quarantine

struct HeldLine {
    id: String,
    href: String,
    at: When,
    expires: When,
    queue: String,
    sender: String,
    recipient: String,
    subject: String,
    reason: String,
    why: &'static str,
    reasons: Vec<String>,
    tenant: String,
    outbound: bool,
    score: Option<String>,
    held: bool,
    outcome: String,
    needs_reason: bool,
    /// Worth a look before it goes: not a queue people release from
    /// themselves.
    review: bool,
}

fn held_line(state: &AppState, names: &Names, item: Item) -> HeldLine {
    let outcome = match (&item.released_by, &item.deleted_by) {
        (Some(by), _) => format!("Released by {by}"),
        (_, Some(by)) => format!("Deleted by {by}"),
        _ => String::new(),
    };
    HeldLine {
        href: format!("/quarantine/{}", segment(&item.id)),
        at: when(item.created_at),
        expires: when(item.expires_at),
        needs_reason: currawong_core::config::admin_release_queue(&item.queue),
        review: !state.quarantine.user_queue(&item.queue),
        held: item.held(),
        outbound: item.direction == Direction::Outbound,
        score: item.score.map(|score| format!("{score:.1}")),
        tenant: names.of(&item.tenant_id.unwrap_or_default()),
        subject: if item.subject.trim().is_empty() {
            "(no subject)".into()
        } else {
            item.subject
        },
        id: item.id,
        queue: super::queue_label(&item.queue),
        sender: item.sender,
        recipient: item.recipient,
        why: currawong_policy::cause(&item.reason).unwrap_or_default(),
        reason: item.reason,
        reasons: item.reasons,
        outcome,
    }
}

#[derive(Template)]
#[template(path = "ui/quarantine.html")]
struct QuarantinePage {
    ctx: Ctx,
    search: Search,
    tenants: Vec<Tenant>,
    rows: Vec<HeldLine>,
    next: Option<String>,
    can_act: bool,
    /// An end user sees their own mail and simpler words.
    own: bool,
}

pub async fn quarantine(
    State(state): State<AppState>,
    actor: Actor,
    Query(search): Query<Search>,
    Query(done): Query<Done>,
) -> Page {
    let filter = quarantine::Filter {
        tenant: some(&search.tenant),
        queue: some(&search.queue),
        sender: some(&search.sender),
        recipient: some(&search.recipient),
        subject: some(&search.subject),
        since: day(&search.since, &search.since_at, false).on(&actor)?,
        until: day(&search.until, &search.until_at, true).on(&actor)?,
        cursor: some(&search.cursor),
        limit: Some(50),
        all: search.all.is_some(),
    };
    let found = quarantine::find(&state, &actor, filter).await.on(&actor)?;
    let own = actor.role == Role::EndUser;
    let names = names(&state, &actor).await.on(&actor)?;
    let tenants = if own {
        Vec::new()
    } else {
        tenant_choices(&state, &actor).await.on(&actor)?
    };
    Ok(page(&QuarantinePage {
        ctx: Ctx::new(&actor, "Quarantine", "/quarantine").done(done.done.as_deref()),
        next: found.next.map(|cursor| search.next("/quarantine", &cursor)),
        rows: found
            .items
            .into_iter()
            .map(|item| held_line(&state, &names, item))
            .collect(),
        search,
        tenants,
        can_act: actor.can(Permission::QuarantineAct),
        own,
    }))
}

#[derive(Template)]
#[template(path = "ui/held.html")]
struct HeldPage {
    ctx: Ctx,
    item: HeldLine,
    policy: Option<PolicyLink>,
    can_act: bool,
}

pub async fn held(State(state): State<AppState>, actor: Actor, Path(id): Path<String>) -> Page {
    let item = quarantine::item(&state, &actor, id).await.on(&actor)?;
    let names = names(&state, &actor).await.on(&actor)?;
    let reason = vec![(item.tenant_id.clone(), item.reason.clone())];
    let mut policy = policy_links(&state, &actor, reason).await.on(&actor)?;
    Ok(page(&HeldPage {
        policy: policy.pop().flatten(),
        ctx: Ctx::new(&actor, "Held message", "/quarantine"),
        item: held_line(&state, &names, item),
        can_act: actor.can(Permission::QuarantineAct),
    }))
}

async fn act(
    state: AppState,
    actor: Actor,
    id: String,
    action: LinkAction,
    reason: String,
    done: &str,
) -> Page {
    quarantine::act(&state, &actor, id, action, some(&reason))
        .await
        .on(&actor)?;
    Ok(back_to("/quarantine", done))
}

pub async fn release(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Form(form): Form<ReasonForm>,
) -> Page {
    act(
        state,
        actor,
        id,
        LinkAction::Release,
        form.reason,
        "released",
    )
    .await
}

pub async fn delete_held(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Form(form): Form<ReasonForm>,
) -> Page {
    act(state, actor, id, LinkAction::Delete, form.reason, "deleted").await
}

// ----------------------------------------------------------------- reports

struct UsageLine {
    tenant: String,
    month: String,
    recipients: String,
    inbound: String,
    outbound: String,
}

#[derive(Template)]
#[template(path = "ui/reports.html")]
struct ReportsPage {
    ctx: Ctx,
    usage: Vec<UsageLine>,
}

pub async fn reports(State(state): State<AppState>, actor: Actor) -> Page {
    let scope = actor.scope.clone();
    let usage = state
        .run(move |s| Ok(s.store.usage.list(&scope, None)?))
        .await
        .on(&actor)?;
    let names = names(&state, &actor).await.on(&actor)?;
    Ok(page(&ReportsPage {
        ctx: Ctx::new(&actor, "Reports", "/reports"),
        usage: usage
            .into_iter()
            .map(|row| UsageLine {
                tenant: names.of(&row.tenant_id),
                month: row.month,
                recipients: grouped(row.active_recipients),
                inbound: grouped(row.messages_in),
                outbound: grouped(row.messages_out),
            })
            .collect(),
    }))
}
