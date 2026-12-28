//! Policies, domains and tenants.
use super::{
    answered, back_to, fixable, grouped, link, names, page, segment, tenant_choices, text, when,
    Ctx, For, Page, When,
};
use crate::{
    auth::Actor,
    error::ApiError,
    rbac::Permission,
    routes::{domains, mailboxes, policies, records, setup, tenants},
    state::AppState,
};
use askama::Template;
use axum::{
    extract::{Multipart, Path, Query, State},
    http::header,
    response::{IntoResponse, Redirect},
    Form,
};
use currawong_core::config::{DomainRoute, ExchangeVersion, MailboxPlatform};
use currawong_policy::{Decided, Policy, PolicySet};
use currawong_quarantine::Role;
use currawong_store::{Tenant, TenantKind};
use serde::Deserialize;

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct At {
    pub tenant: String,
    pub done: Option<String>,
}

impl At {
    fn owner(&self) -> policies::Owner {
        policies::Owner {
            tenant: text(&Some(self.tenant.clone())),
        }
    }

    pub fn tenant(&self) -> domains::Tenant {
        domains::Tenant {
            tenant: text(&Some(self.tenant.clone())),
        }
    }
}

// ---------------------------------------------------------------- policies

struct PolicyLine {
    id: String,
    href: String,
    scope: String,
    priority: i64,
    enabled: bool,
    dry_run: bool,
    /// How often it would have acted, in a dry run.
    matches: Option<String>,
    actions: String,
    /// Conditions that can never be true.
    warnings: Vec<String>,
    /// From the default of that name.
    differs: bool,
}

/// An action or scope as its TOML value reads.
fn words(value: &impl serde::Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => text.replace('_', " "),
        Ok(serde_json::Value::Object(map)) => map
            .iter()
            .map(|(name, value)| match value {
                serde_json::Value::String(text) => format!("{} {text}", name.replace('_', " ")),
                serde_json::Value::Object(inner) => {
                    let inner: Vec<String> = inner
                        .values()
                        .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string))
                        .collect();
                    format!("{} {}", name.replace('_', " "), inner.join(" "))
                }
                other => format!("{} {other}", name.replace('_', " ")),
            })
            .collect::<Vec<_>>()
            .join(", "),
        _ => String::new(),
    }
}

struct NewPolicy {
    id: String,
    path: String,
    /// What it does, for one of the built-in pack.
    about: &'static str,
    when: String,
    then: String,
    scope: String,
    priority: i64,
    enabled: bool,
    dry_run: bool,
    warnings: Vec<String>,
}

/// What a policy takes away, said wherever somebody decides about it.
fn lifts(policy: &Policy) -> Option<String> {
    let rules = policy.override_floor.join(", ");
    (!rules.is_empty()).then(|| format!("It lifts a built-in protection: {rules}"))
}

/// One thing that a policy and its default do not have in common.
struct Change {
    what: &'static str,
    here: String,
    default: String,
}

fn then(policy: &Policy) -> String {
    let actions: Vec<String> = policy.actions.iter().map(words).collect();
    actions.join("; ")
}

fn when_text(policy: &Policy) -> String {
    let all: Vec<String> = policy.conditions.iter().map(|c| c.text()).collect();
    match all.is_empty() {
        true => "always".into(),
        false => all.join(", and "),
    }
}

fn applies_to(policy: &Policy) -> String {
    match &policy.scope {
        currawong_policy::Scope::Global => "all mail".into(),
        scope => words(scope),
    }
}

fn changes(here: &Policy, default: &Policy) -> Vec<Change> {
    let on = |policy: &Policy| match (policy.enabled, policy.dry_run) {
        (false, _) => "Off".to_string(),
        (true, true) => "Dry run".into(),
        (true, false) => "On".into(),
    };
    let mandatory = |policy: &Policy| match policy.mandatory {
        true => "Yes".to_string(),
        false => "No".into(),
    };
    let floor = |policy: &Policy| match policy.override_floor.is_empty() {
        true => "None".to_string(),
        false => policy.override_floor.join(", "),
    };
    let mut all = Vec::new();
    let mut note = |differs: bool, what, text: &dyn Fn(&Policy) -> String| {
        if differs {
            all.push(Change {
                what,
                here: text(here),
                default: text(default),
            });
        }
    };
    note(
        (here.enabled, here.dry_run) != (default.enabled, default.dry_run),
        "State",
        &on,
    );
    note(here.scope != default.scope, "Applies to", &applies_to);
    note(here.priority != default.priority, "Priority", &|p| {
        p.priority.to_string()
    });
    note(here.conditions != default.conditions, "When", &when_text);
    note(here.actions != default.actions, "Then", &then);
    note(
        here.mandatory != default.mandatory,
        "Acts after another policy decided",
        &mandatory,
    );
    note(
        here.override_floor != default.override_floor,
        "Built-in protections it lifts",
        &floor,
    );
    all
}

/// Something else than whether it is on, off or tried, which people set to suit
/// themselves.
fn differs(here: &Policy, default: Option<Policy>) -> bool {
    default.is_some_and(|default| in_state_of(here, default) != *here)
}

/// `default`, on, off or tried as `here` is: taking a default is no reason for a
/// policy to begin or stop acting.
fn in_state_of(here: &Policy, default: Policy) -> Policy {
    Policy {
        enabled: here.enabled,
        dry_run: here.dry_run,
        ..default
    }
}

/// The defaults, or what to say when they cannot be read.
async fn compared(
    state: &AppState,
    policies: &[Policy],
) -> Result<(Vec<Option<Policy>>, Option<String>), ApiError> {
    match policies::defaults(state, policies).await {
        Ok(found) => Ok((found, None)),
        Err(err @ ApiError::Conflict(_)) => Ok((vec![None; policies.len()], Some(err.message()))),
        Err(err) => Err(err),
    }
}

fn new_policy((policy, mut warnings): (Policy, Vec<String>)) -> NewPolicy {
    warnings.extend(lifts(&policy));
    NewPolicy {
        path: format!("/policies/new/{}", segment(&policy.id)),
        about: currawong_policy::about(&policy).unwrap_or_default(),
        when: when_text(&policy),
        then: then(&policy),
        scope: applies_to(&policy),
        priority: policy.priority,
        enabled: policy.enabled,
        dry_run: policy.dry_run,
        warnings,
        id: policy.id,
    }
}

#[derive(Template)]
#[template(path = "ui/policies.html")]
struct PoliciesPage {
    ctx: Ctx,
    tenant: String,
    tenants: Vec<Tenant>,
    /// Platform policies are being shown.
    platform: bool,
    can_choose_platform: bool,
    rows: Vec<PolicyLine>,
    /// New in the default pack, and not here yet.
    unseen: Vec<NewPolicy>,
    can_settle: bool,
    editable: bool,
    can_write: bool,
    new_href: String,
    certificates_href: String,
    /// Why nothing is compared with the defaults.
    uncompared: Option<String>,
}

pub async fn policies(State(state): State<AppState>, actor: Actor, Query(at): Query<At>) -> Page {
    let owner = at.owner();
    let mut found = policies::all(&state, &actor, &owner).await.on(&actor)?;
    found.sort_by(|a, b| (a.priority, &a.id).cmp(&(b.priority, &b.id)));
    let warnings = policies::warnings(&state, found.clone()).await.on(&actor)?;
    let tried = policies::trial_counts(&state, &found).await.on(&actor)?;
    let (defaults, uncompared) = compared(&state, &found).await.on(&actor)?;
    let shown = owner.tenant.clone().or(actor.tenant_id.clone());
    let editable = policies::editable(&state);
    let unseen = match &shown {
        None => policies::unseen(&state, &actor).await.on(&actor)?,
        Some(_) => Vec::new(),
    };
    let doubts = policies::warnings(&state, unseen.clone())
        .await
        .on(&actor)?;
    Ok(page(&PoliciesPage {
        ctx: Ctx::new(&actor, "Policies", "/policies").done(at.done.as_deref()),
        tenants: tenant_choices(&state, &actor).await.on(&actor)?,
        platform: shown.is_none(),
        can_choose_platform: actor.tenant_id.is_none(),
        rows: found
            .iter()
            .zip(warnings)
            .zip(tried)
            .zip(defaults)
            .map(|(((policy, warnings), tried), default)| PolicyLine {
                matches: tried.map(grouped),
                id: policy.id.clone(),
                href: link(
                    "/policies/edit",
                    &[("id", &policy.id), ("tenant", &at.tenant)],
                ),
                scope: words(&policy.scope),
                priority: policy.priority,
                enabled: policy.enabled,
                dry_run: policy.dry_run,
                actions: then(policy),
                differs: differs(policy, default),
                warnings,
            })
            .collect(),
        can_settle: actor.can(Permission::PlatformWrite),
        unseen: unseen.into_iter().zip(doubts).map(new_policy).collect(),
        editable,
        can_write: editable && actor.can(Permission::PoliciesWrite),
        new_href: link("/policies/edit", &[("tenant", &at.tenant)]),
        certificates_href: link("/certificates", &[("tenant", &at.tenant)]),
        tenant: at.tenant,
        uncompared,
    }))
}

pub async fn settle_policy(
    State(state): State<AppState>,
    actor: Actor,
    Path((id, decision)): Path<(String, String)>,
) -> Page {
    let (decision, done) = match decision.as_str() {
        "add" => (Decided::Add, "added"),
        "try" => (Decided::Try, "trying"),
        "leave-out" => (Decided::LeaveOut, "dismissed"),
        _ => return Err(ApiError::NotFound).on(&actor),
    };
    policies::settle(&state, &actor, &id, decision)
        .await
        .on(&actor)?;
    Ok(back_to("/policies", done))
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct EditQuery {
    pub id: String,
    pub tenant: String,
    /// Put the default of that name into the editor.
    pub default: Option<String>,
}

/// What a policy in a dry run would have acted on.
struct Trial {
    matches: String,
    since: Option<When>,
    then: String,
    lifts: Option<String>,
    rows: Vec<super::mail::MessageLine>,
}

#[derive(Template)]
#[template(path = "ui/policy.html")]
struct PolicyPage {
    ctx: Ctx,
    id: String,
    tenant: String,
    toml: String,
    new: bool,
    can_write: bool,
    error: Option<String>,
    /// Conditions of the policy in the editor that can never be true.
    warnings: Vec<String>,
    trial: Option<Trial>,
    /// What is not as in the default of that name.
    changes: Vec<Change>,
    uncompared: Option<String>,
    /// The default has more to offer than another state.
    can_take: bool,
    /// The editor has the default, not the policy.
    from_default: bool,
    default_href: String,
}

const NEW_POLICY: &str = r#"id = "hold-one-sender"
scope = "tenant"
# The lowest number runs first.
priority = 100
# Try it first: matches are explained but nothing changes.
dry_run = true

# Every condition has to match.
conditions = [
  { direction = "inbound" },
  { sender = "*@sender.example" },
]
actions = [
  { quarantine = "policy" },
]
"#;

/// What is wrong and on which line of the text the person typed.
fn toml_error(pack: &str, err: &toml::de::Error) -> String {
    let message = err
        .message()
        .trim()
        .replace("expected i64", "expected a whole number")
        .replace("expected f64", "expected a number")
        .replace("expected a boolean", "expected true or false");
    // The first line is ours.
    let line = err
        .span()
        .and_then(|span| pack.get(..span.start))
        .map_or(0, |before| before.matches('\n').count());
    if line == 0 {
        message
    } else {
        format!("line {line}: {message}")
    }
}

fn one_policy(toml: &str) -> Result<Policy, ApiError> {
    // As a pack with one entry, so the errors name the field and line.
    let pack = format!("[[policy]]\n{toml}");
    let mut set: PolicySet =
        toml::from_str(&pack).map_err(|err| ApiError::Invalid(toml_error(&pack, &err)))?;
    if set.policies.len() != 1 {
        return Err(ApiError::Invalid("enter one policy at a time".into()));
    }
    Ok(set.policies.remove(0))
}

pub async fn edit_policy(
    State(state): State<AppState>,
    actor: Actor,
    Query(query): Query<EditQuery>,
) -> Page {
    let owner = policies::Owner {
        tenant: text(&Some(query.tenant.clone())),
    };
    let new = query.id.is_empty();
    let (mut warnings, mut trial) = (Vec::new(), None);
    let (mut differences, mut uncompared) = (Vec::new(), None);
    let (mut can_take, mut from_default) = (false, false);
    let toml = if new {
        match owner.tenant.is_none() && actor.tenant_id.is_none() {
            true => NEW_POLICY.replace("scope = \"tenant\"", "scope = \"global\""),
            false => NEW_POLICY.to_string(),
        }
    } else {
        let mut policy = policies::one(&state, &actor, &owner, &query.id)
            .await
            .on(&actor)?;
        let found = policies::trial_of(&state, &actor, &policy, 20)
            .await
            .on(&actor)?;
        if found.running {
            trial = Some(Trial {
                matches: grouped(found.matches),
                since: found.since.map(when),
                then: then(&policy),
                lifts: lifts(&policy),
                rows: found
                    .examples
                    .into_iter()
                    .map(super::mail::message_line)
                    .collect(),
            });
        }
        let (default, problem) = compared(&state, std::slice::from_ref(&policy))
            .await
            .on(&actor)?;
        uncompared = problem;
        if let Some(default) = default.into_iter().flatten().next() {
            differences = changes(&policy, &default);
            can_take = differs(&policy, Some(default.clone()));
            from_default = query.default.is_some() && can_take;
            if from_default {
                policy = in_state_of(&policy, default);
                // Of the one that is saved.
                trial = None;
            }
        }
        let checked = policies::warnings(&state, vec![policy.clone()]).await;
        warnings = checked.on(&actor)?.concat();
        // Implied by whose policy it is.
        policy.tenant_id = None;
        let text = toml::to_string_pretty(&policy).map_err(ApiError::internal);
        text.on(&actor)?
    };
    Ok(page(&PolicyPage {
        ctx: Ctx::new(
            &actor,
            if new { "New policy" } else { "Policy" },
            "/policies",
        ),
        default_href: link("/policies/edit", &[("id", &query.id), ("default", "1")]),
        changes: differences,
        uncompared,
        can_take,
        from_default,
        id: query.id,
        tenant: query.tenant,
        toml,
        new,
        can_write: policies::editable(&state) && actor.can(Permission::PoliciesWrite),
        error: None,
        warnings,
        trial,
    }))
}

#[derive(Deserialize)]
pub struct PolicyForm {
    toml: String,
    /// The policy being edited; empty for a new one.
    #[serde(default)]
    was: String,
    #[serde(default)]
    tenant: String,
}

pub async fn save_policy(
    State(state): State<AppState>,
    actor: Actor,
    Form(form): Form<PolicyForm>,
) -> Page {
    let owner = policies::Owner {
        tenant: text(&Some(form.tenant.clone())),
    };
    let saved = async {
        let policy = one_policy(&form.toml)?;
        let exists = policies::all(&state, &actor, &owner)
            .await?
            .iter()
            .any(|other| other.id == policy.id);
        if exists && form.was != policy.id {
            return Err(ApiError::Conflict(format!(
                "a policy called {} already exists",
                policy.id
            )));
        }
        let id = policy.id.clone();
        policies::save(&state, &actor, &owner, policy).await?;
        // A changed id is a rename: the old one goes once the new is saved.
        if !form.was.is_empty() && form.was != id {
            policies::erase(&state, &actor, &owner, form.was.clone()).await?;
        }
        Ok(())
    }
    .await;
    match saved {
        Ok(()) => Ok(back_to(
            &link("/policies", &[("tenant", &form.tenant)]),
            "saved",
        )),
        // Keep what was typed.
        Err(err @ (ApiError::Invalid(_) | ApiError::Conflict(_))) => Ok(super::with_status(
            err.status(),
            &PolicyPage {
                ctx: Ctx::new(&actor, "Policy", "/policies"),
                new: form.was.is_empty(),
                id: form.was,
                tenant: form.tenant,
                toml: form.toml,
                can_write: true,
                error: Some(err.message()),
                warnings: Vec::new(),
                trial: None,
                changes: Vec::new(),
                uncompared: None,
                can_take: false,
                from_default: false,
                default_href: String::new(),
            },
        )),
        Err(err) => Err(err).on(&actor),
    }
}

#[derive(Deserialize)]
pub struct DeletePolicy {
    id: String,
    #[serde(default)]
    tenant: String,
}

pub async fn delete_policy(
    State(state): State<AppState>,
    actor: Actor,
    Form(form): Form<DeletePolicy>,
) -> Page {
    let owner = policies::Owner {
        tenant: text(&Some(form.tenant.clone())),
    };
    policies::erase(&state, &actor, &owner, form.id)
        .await
        .on(&actor)?;
    Ok(back_to(
        &link("/policies", &[("tenant", &form.tenant)]),
        "deleted",
    ))
}

// ----------------------------------------------------------------- domains

struct DomainLine {
    domain: String,
    href: String,
    tenant: String,
    state: &'static str,
    kind: &'static str,
    route: String,
}

fn route_text(route: &DomainRoute) -> String {
    match &route.platform {
        Some(MailboxPlatform::ExchangeOnPrem {
            version,
            mailbox_hosts,
            ..
        }) => format!("{}: {}", version.label(), mailbox_hosts.join(", ")),
        Some(MailboxPlatform::M365) => format!("Microsoft 365: {}", route.next_hop),
        Some(MailboxPlatform::GoogleWorkspace) => format!("Google Workspace: {}", route.next_hop),
        None => route.next_hop.clone(),
    }
}

fn domain_state(info: &domains::DomainInfo) -> (&'static str, &'static str) {
    if info.active {
        ("Active", "good")
    } else if info.source == "file" {
        ("Suspended", "bad")
    } else if info.verified_at.is_none() {
        ("Unverified", "wait")
    } else if info.route.is_none() {
        ("Needs a mail server", "wait")
    } else {
        ("Ready to activate", "wait")
    }
}

#[derive(Template)]
#[template(path = "ui/domains.html")]
struct DomainsPage {
    ctx: Ctx,
    tenants: Vec<Tenant>,
    rows: Vec<DomainLine>,
    can_write: bool,
    /// What was typed, and what was wrong with it.
    typed: AddDomain,
    error: Option<String>,
}

pub async fn domains(State(state): State<AppState>, actor: Actor, Query(at): Query<At>) -> Page {
    show_domains(&state, &actor, at, AddDomain::default(), None).await
}

async fn show_domains(
    state: &AppState,
    actor: &Actor,
    at: At,
    typed: AddDomain,
    error: Option<String>,
) -> Page {
    let scope = actor.narrow(at.owner().tenant.as_deref()).on(actor)?;
    let rows = domains::all(state, scope).await.on(actor)?;
    let names = names(state, actor).await.on(actor)?;
    Ok(page(&DomainsPage {
        typed,
        error,
        ctx: Ctx::new(actor, "Domains", "/domains").done(at.done.as_deref()),
        tenants: tenant_choices(state, actor).await.on(actor)?,
        rows: rows
            .into_iter()
            .map(|info| {
                let (state, kind) = domain_state(&info);
                let tenant = info.tenant_id.unwrap_or_default();
                DomainLine {
                    href: link(
                        &format!("/domains/{}", segment(&info.domain)),
                        &[("tenant", &tenant)],
                    ),
                    domain: info.domain,
                    tenant: names.of(&tenant),
                    state,
                    kind,
                    route: info.route.as_ref().map(route_text).unwrap_or_default(),
                }
            })
            .collect(),
        can_write: actor.can(Permission::DomainsWrite),
    }))
}

#[derive(Default, Clone, Deserialize)]
pub struct AddDomain {
    domain: String,
    #[serde(default)]
    tenant: String,
}

fn domain_path(domain: &str, tenant: &str) -> String {
    link(
        &format!("/domains/{}", segment(domain)),
        &[("tenant", tenant)],
    )
}

pub async fn add_domain(
    State(state): State<AppState>,
    actor: Actor,
    Form(form): Form<AddDomain>,
) -> Page {
    let new = domains::NewDomain {
        domain: form.domain.clone(),
        tenant: text(&Some(form.tenant.clone())),
    };
    let made = match domains::claim(&state, &actor, new).await {
        Ok(made) => made,
        Err(err) => {
            let Some(text) = fixable(&err) else {
                return Err(err).on(&actor);
            };
            let shown = show_domains(&state, &actor, At::default(), form, Some(text)).await?;
            return Ok(answered(shown, &err));
        }
    };
    let tenant = made.tenant_id.unwrap_or_default();
    Ok(back_to(&domain_path(&made.domain, &tenant), "added"))
}

/// The route form, filled in from the current route.
#[derive(Default, Clone, Deserialize)]
#[serde(default)]
pub struct RouteForm {
    pub tenant: String,
    /// `smtp`, `m365`, `google_workspace` or `exchange_onprem`.
    pub platform: String,
    pub next_hop: String,
    pub exchange_version: String,
    /// One host per line.
    pub mailbox_hosts: String,
    pub tls_cert_name: String,
    /// Edge Transport servers, one per line.
    pub edge_hosts: String,
    /// Exchange Online's host name, for a hybrid organisation.
    pub exchange_online: String,
    /// Certificate pins, one per line.
    pub tls_pins: String,
}

/// One item per line, or separated by commas or spaces.
fn lines(text: &str) -> Vec<&str> {
    text.split(['\n', '\r', ',', ' '])
        .filter(|item| !item.is_empty())
        .collect()
}

impl RouteForm {
    fn from_route(route: Option<&DomainRoute>, tenant: &str) -> Self {
        let mut form = Self {
            tenant: tenant.into(),
            platform: "m365".into(),
            exchange_version: "2019".into(),
            ..Self::default()
        };
        let Some(route) = route else {
            return form;
        };
        form.next_hop = route.next_hop.clone();
        form.platform = match &route.platform {
            None => "smtp",
            Some(MailboxPlatform::M365) => "m365",
            Some(MailboxPlatform::GoogleWorkspace) => "google_workspace",
            Some(MailboxPlatform::ExchangeOnPrem { .. }) => "exchange_onprem",
        }
        .into();
        if let Some(MailboxPlatform::ExchangeOnPrem {
            version,
            mailbox_hosts,
            tls_cert_name,
            exchange_edge,
            tls_pins,
            ..
        }) = &route.platform
        {
            form.next_hop = String::new();
            form.exchange_online = route.exchange_online().unwrap_or_default().into();
            if let Some(edge) = exchange_edge {
                form.edge_hosts = edge.edge_hosts.join("\n");
            }
            let pins: Vec<String> = tls_pins.iter().map(ToString::to_string).collect();
            form.tls_pins = pins.join("\n");
            form.exchange_version = match version {
                ExchangeVersion::Ex2016 => "2016",
                ExchangeVersion::Ex2019 => "2019",
                ExchangeVersion::Se => "se",
            }
            .into();
            form.mailbox_hosts = mailbox_hosts.join("\n");
            form.tls_cert_name = tls_cert_name.clone();
        }
        form
    }

    /// The fields of `[[domains.routes]]`, keeping what this form does not
    /// show (certificate files, for example) from the current route.
    fn fields(&self, current: Option<&DomainRoute>) -> serde_json::Map<String, serde_json::Value> {
        let mut fields = current
            .filter(|_| self.platform == "exchange_onprem")
            .and_then(|route| serde_json::to_value(route).ok())
            .and_then(|value| value.as_object().cloned())
            .unwrap_or_default();
        if self.platform != "smtp" {
            fields.insert("mailbox_platform".into(), self.platform.clone().into());
        }
        if self.platform == "exchange_onprem" {
            fields.insert(
                "exchange_version".into(),
                self.exchange_version.clone().into(),
            );
            fields.insert("mailbox_hosts".into(), lines(&self.mailbox_hosts).into());
            fields.insert("tls_cert_name".into(), self.tls_cert_name.trim().into());
            let edge = lines(&self.edge_hosts);
            let pins = lines(&self.tls_pins);
            let online = self.exchange_online.trim();
            for (name, value) in [
                (
                    "exchange_edge",
                    (!edge.is_empty()).then(|| serde_json::json!({ "edge_hosts": edge })),
                ),
                ("tls_pins", (!pins.is_empty()).then(|| pins.into())),
                (
                    "exchange_online",
                    (!online.is_empty()).then(|| online.into()),
                ),
            ] {
                match value {
                    Some(value) => fields.insert(name.into(), value),
                    None => fields.remove(name),
                };
            }
            // Pins replace the check against a CA file.
            if fields.contains_key("tls_pins") {
                fields.remove("ca_file");
            }
        } else {
            fields.insert("next_hop".into(), self.next_hop.trim().into());
        }
        fields
    }
}

#[derive(Template)]
#[template(path = "ui/domain.html")]
struct DomainPage {
    ctx: Ctx,
    domain: String,
    tenant: String,
    state: &'static str,
    kind: &'static str,
    managed: bool,
    txt_name: String,
    txt_value: String,
    verified: Option<When>,
    active: bool,
    route: Option<String>,
    form: RouteForm,
    can_write: bool,
    path: String,
    gateway: String,
    /// The connector scripts, for platforms that have some.
    setup: Option<String>,
    /// Its servers can be checked.
    exchange: bool,
    check: Option<setup::Check>,
    servers: Vec<super::watch::ServerLine>,
    /// What went wrong, and in which step.
    problem: Option<(Step, String)>,
    /// The DNS records, once they were asked for.
    records: Option<Vec<records::Record>>,
    /// Signing keys can be made and activated.
    can_sign: bool,
}

impl DomainPage {
    fn problem_in(&self, step: Step) -> Option<&str> {
        let (at, text) = self.problem.as_ref()?;
        (*at == step).then_some(text.as_str())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Prove,
    Route,
    Activate,
    /// Not one of the numbered steps.
    Sign,
}

/// The part of the domain page that changes with what was just done.
#[derive(Default)]
pub struct Outcome {
    pub check: Option<setup::Check>,
    pub problem: Option<(Step, String)>,
    /// Keep what was typed.
    pub form: Option<RouteForm>,
    pub records: Option<Vec<records::Record>>,
}

/// The same page again with the problem in its step, if it can be put right
/// there.
async fn retry(
    state: &AppState,
    actor: &Actor,
    domain: &str,
    at: &At,
    step: Step,
    err: ApiError,
    form: Option<RouteForm>,
) -> Page {
    let Some(text) = fixable(&err) else {
        return Err(err).on(actor);
    };
    let outcome = Outcome {
        problem: Some((step, text)),
        form,
        ..Outcome::default()
    };
    let shown = show_domain(state, actor, domain, at, outcome).await?;
    Ok(answered(shown, &err))
}

pub async fn domain(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Query(at): Query<At>,
) -> Page {
    show_domain(&state, &actor, &domain, &at, Outcome::default()).await
}

/// The domain's page, with the result of a server check when there is one.
pub async fn show_domain(
    state: &AppState,
    actor: &Actor,
    domain: &str,
    at: &At,
    outcome: Outcome,
) -> Page {
    let Outcome {
        check,
        problem,
        form,
        records,
    } = outcome;
    let info = domains::one(state, actor, &at.tenant(), domain)
        .await
        .on(actor)?;
    let form = form.unwrap_or_else(|| {
        let tenant = info.tenant_id.as_deref().unwrap_or_default();
        RouteForm::from_route(info.route.as_ref(), tenant)
    });
    let scripted = matches!(
        info.route
            .as_ref()
            .and_then(|route| route.platform.as_ref()),
        Some(MailboxPlatform::ExchangeOnPrem { .. } | MailboxPlatform::M365)
    );
    let (label, kind) = domain_state(&info);
    let tenant = info.tenant_id.clone().unwrap_or_default();
    Ok(page(&DomainPage {
        ctx: Ctx::new(actor, info.domain.clone(), "/domains").done(at.done.as_deref()),
        state: label,
        kind,
        managed: info.source == "file",
        txt_name: info.txt_name.unwrap_or_default(),
        txt_value: info.txt_value.unwrap_or_default(),
        verified: info.verified_at.map(when),
        active: info.active,
        route: info.route.as_ref().map(route_text),
        can_write: actor.can(Permission::DomainsWrite) && info.source == "admin",
        path: format!("/domains/{}", segment(&info.domain)),
        gateway: state.cfg.gateway.hostname.clone(),
        setup: scripted.then(|| {
            link(
                &format!("/domains/{}/setup", segment(&info.domain)),
                &[("tenant", &tenant)],
            )
        }),
        exchange: matches!(
            info.route
                .as_ref()
                .and_then(|route| route.platform.as_ref()),
            Some(MailboxPlatform::ExchangeOnPrem { .. })
        ),
        problem,
        servers: check
            .iter()
            .flat_map(|check| check.servers.iter().cloned())
            .map(super::watch::server_line)
            .collect(),
        check,
        form,
        records,
        can_sign: actor.can(Permission::DomainsWrite)
            && info.tenant_id.is_some()
            && (info.source == "file" || info.verified_at.is_some())
            && state
                .sending
                .as_ref()
                .is_some_and(|sending| sending.signs()),
        domain: info.domain,
        tenant,
    }))
}

/// Back to the records of `domain`, with what was done.
fn records_path(domain: &str, tenant: &str, done: &str) -> axum::response::Response {
    let path = format!("/domains/{}/records", segment(domain));
    let path = link(&path, &[("tenant", tenant), ("done", done)]);
    Redirect::to(&format!("{path}#records")).into_response()
}

/// The records again, with what stopped a change to the key.
async fn key_problem(
    state: &AppState,
    actor: &Actor,
    domain: &str,
    at: &At,
    err: ApiError,
) -> Page {
    let Some(text) = fixable(&err) else {
        return Err(err).on(actor);
    };
    let found = records::check(state, actor, &at.tenant(), domain, false)
        .await
        .on(actor)?;
    let outcome = Outcome {
        problem: Some((Step::Sign, text)),
        records: Some(found),
        ..Outcome::default()
    };
    let shown = show_domain(state, actor, domain, at, outcome).await?;
    Ok(answered(shown, &err))
}

pub async fn make_key(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Form(at): Form<At>,
) -> Page {
    if let Err(err) = records::make_key(&state, &actor, &at.tenant(), &domain).await {
        return key_problem(&state, &actor, &domain, &at, err).await;
    }
    Ok(records_path(&domain, &at.tenant, "key"))
}

pub async fn activate_key(
    State(state): State<AppState>,
    actor: Actor,
    Path((domain, selector)): Path<(String, String)>,
    Form(at): Form<At>,
) -> Page {
    let done = records::activate(&state, &actor, &at.tenant(), &domain, &selector).await;
    if let Err(err) = done {
        return key_problem(&state, &actor, &domain, &at, err).await;
    }
    Ok(records_path(&domain, &at.tenant, "signing"))
}

pub async fn records(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Query(at): Query<At>,
) -> Page {
    // Nobody can have published a key that was made this moment.
    let look = at.done.as_deref() != Some("key");
    let found = records::check(&state, &actor, &at.tenant(), &domain, look)
        .await
        .on(&actor)?;
    let outcome = Outcome {
        records: Some(found),
        ..Outcome::default()
    };
    show_domain(&state, &actor, &domain, &at, outcome).await
}

pub async fn verify_domain(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Form(at): Form<At>,
) -> Page {
    if let Err(err) = domains::prove(&state, &actor, &at.tenant(), &domain).await {
        return retry(&state, &actor, &domain, &at, Step::Prove, err, None).await;
    }
    Ok(back_to(&domain_path(&domain, &at.tenant), "verified"))
}

pub async fn route_domain(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Form(form): Form<RouteForm>,
) -> Page {
    let at = At {
        tenant: form.tenant.clone(),
        done: None,
    };
    let current = domains::one(&state, &actor, &at.tenant(), &domain)
        .await
        .on(&actor)?;
    let fields = form.fields(current.route.as_ref());
    let saved = domains::route_to(&state, &actor, &at.tenant(), &domain, fields).await;
    if let Err(err) = saved {
        let typed = Some(form);
        return retry(&state, &actor, &domain, &at, Step::Route, err, typed).await;
    }
    Ok(back_to(&domain_path(&domain, &form.tenant), "routed"))
}

pub async fn activate_domain(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Form(at): Form<At>,
) -> Page {
    if let Err(err) = domains::switch(&state, &actor, &at.tenant(), &domain, true).await {
        return retry(&state, &actor, &domain, &at, Step::Activate, err, None).await;
    }
    Ok(back_to(&domain_path(&domain, &at.tenant), "active"))
}

pub async fn deactivate_domain(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Form(at): Form<At>,
) -> Page {
    domains::switch(&state, &actor, &at.tenant(), &domain, false)
        .await
        .on(&actor)?;
    Ok(back_to(&domain_path(&domain, &at.tenant), "inactive"))
}

pub async fn remove_domain(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Form(at): Form<At>,
) -> Page {
    domains::drop_claim(&state, &actor, &at.tenant(), &domain)
        .await
        .on(&actor)?;
    Ok(back_to("/domains", "removed"))
}

// ----------------------------------------------------------------- tenants

struct TenantLine {
    tenant: Tenant,
    /// The name of the MSP that manages it.
    parent: String,
    href: String,
}

#[derive(Template)]
#[template(path = "ui/tenants.html")]
struct TenantsPage {
    ctx: Ctx,
    rows: Vec<TenantLine>,
    msps: Vec<Tenant>,
    can_write: bool,
    platform: bool,
}

pub async fn tenants(State(state): State<AppState>, actor: Actor, Query(at): Query<At>) -> Page {
    let rows = tenants::all(&state, actor.scope.clone()).await.on(&actor)?;
    let names = names(&state, &actor).await.on(&actor)?;
    let msps = rows
        .iter()
        .filter(|tenant| tenant.kind == TenantKind::Msp)
        .cloned()
        .collect();
    Ok(page(&TenantsPage {
        ctx: Ctx::new(&actor, "Tenants", "/tenants").done(at.done.as_deref()),
        rows: rows
            .into_iter()
            .map(|tenant| TenantLine {
                href: format!("/tenants/{}", segment(&tenant.id)),
                parent: names.of(tenant.parent_id.as_deref().unwrap_or_default()),
                tenant,
            })
            .collect(),
        msps,
        can_write: actor.can(Permission::TenantsWrite),
        platform: actor.role == Role::PlatformAdmin,
    }))
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct TenantForm {
    id: String,
    name: String,
    kind: String,
    parent_id: String,
    /// One network per line.
    networks: String,
}

impl TenantForm {
    fn networks(&self) -> Vec<String> {
        self.networks
            .split(['\n', ',', ' '])
            .map(str::trim)
            .filter(|net| !net.is_empty())
            .map(str::to_string)
            .collect()
    }
}

pub async fn add_tenant(
    State(state): State<AppState>,
    actor: Actor,
    Form(form): Form<TenantForm>,
) -> Page {
    let new = tenants::CreateTenant {
        trusted_cidrs: form.networks(),
        kind: Some(match form.kind.as_str() {
            "msp" => TenantKind::Msp,
            _ => TenantKind::Customer,
        }),
        parent_id: text(&Some(form.parent_id)),
        id: form.id,
        name: form.name,
    };
    let made = tenants::add(&state, &actor, new).await.on(&actor)?;
    Ok(back_to(&format!("/tenants/{}", segment(&made.id)), "added"))
}

#[derive(Template)]
#[template(path = "ui/tenant.html")]
struct TenantPage {
    ctx: Ctx,
    tenant: Tenant,
    networks: String,
    branding: currawong_store::Branding,
    inherited: bool,
    has_logo: bool,
    can_write: bool,
    can_brand: bool,
    platform: bool,
    own: bool,
    created: When,
    mailboxes: mailboxes::Mailboxes,
    sources: Vec<SourceLine>,
    syncs: Vec<SyncLine>,
    can_sync: bool,
    export_command: &'static str,
    journaled: bool,
}

struct SourceLine {
    name: String,
    addresses: String,
    at: When,
}

struct SyncLine {
    source: &'static str,
    error: String,
}

pub fn platform_label(id: &str) -> &'static str {
    match id {
        "m365" => "Microsoft 365",
        "google_workspace" => "Google Workspace",
        "exchange_ews" => "Exchange Server",
        "csv" => "Imported file",
        _ => "Other",
    }
}

pub async fn tenant(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Query(at): Query<At>,
) -> Page {
    let tenant = tenants::one(&state, &actor, &id).await.on(&actor)?;
    let look = tenants::look(&state, &actor, &id).await.on(&actor)?;
    let mailboxes = mailboxes::look(&state, &actor, &id).await.on(&actor)?;
    let journaled = state
        .cfg
        .live()
        .tenant(&tenant.id)
        .is_some_and(|tenant| tenant.journal_address.is_some());
    Ok(page(&TenantPage {
        sources: mailboxes
            .recipients
            .iter()
            .map(|source| SourceLine {
                name: platform_label(&source.name).into(),
                addresses: grouped(source.addresses as i64),
                at: when(source.updated_at),
            })
            .collect(),
        syncs: mailboxes
            .syncs
            .iter()
            .map(|sync| SyncLine {
                source: platform_label(&sync.source),
                error: sync.error.clone(),
            })
            .collect(),
        can_sync: mailboxes.platforms.iter().any(|platform| platform.syncs),
        mailboxes,
        export_command: crate::onboarding::exchange::RECIPIENT_EXPORT_COMMAND,
        journaled,
        ctx: Ctx::new(&actor, tenant.name.clone(), "/tenants").done(at.done.as_deref()),
        networks: tenant.trusted_cidrs.join("\n"),
        has_logo: look.branding.logo.is_some(),
        branding: look.branding,
        inherited: look.inherited,
        can_write: actor.can(Permission::TenantsWrite),
        can_brand: actor.can(Permission::TenantSettings),
        platform: actor.role == Role::PlatformAdmin,
        own: actor.tenant_id.as_deref() == Some(tenant.id.as_str()),
        created: when(tenant.created_at),
        tenant,
    }))
}

pub async fn save_tenant(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Form(form): Form<TenantForm>,
) -> Page {
    let update = tenants::UpdateTenant {
        // Only the platform's form shows networks.
        trusted_cidrs: (actor.role == Role::PlatformAdmin).then(|| form.networks()),
        suspended: None,
        name: Some(form.name),
    };
    tenants::change(&state, &actor, &id, update)
        .await
        .on(&actor)?;
    Ok(back_to(&format!("/tenants/{}", segment(&id)), "saved"))
}

pub async fn suspend_tenant(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Form(form): Form<super::access::SwitchForm>,
) -> Page {
    let update = tenants::UpdateTenant {
        suspended: Some(form.off.is_some()),
        ..tenants::UpdateTenant::default()
    };
    tenants::change(&state, &actor, &id, update)
        .await
        .on(&actor)?;
    Ok(back_to(&format!("/tenants/{}", segment(&id)), "saved"))
}

pub async fn delete_tenant(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
) -> Page {
    tenants::erase(&state, &actor, &id).await.on(&actor)?;
    Ok(back_to("/tenants", "deleted"))
}

/// Colours, support address and an optional logo file in one form.
pub async fn save_branding(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    mut form: Multipart,
) -> Page {
    let mut body = tenants::BrandingBody {
        display_name: String::new(),
        primary_colour: String::new(),
        support_email: String::new(),
        remove_logo: false,
    };
    let mut logo = Vec::new();
    let read = async {
        let bad = |_| ApiError::Invalid("the form could not be read".into());
        while let Some(field) = form.next_field().await.map_err(bad)? {
            match field.name().unwrap_or_default() {
                "logo" => logo = field.bytes().await.map_err(bad)?.to_vec(),
                "display_name" => body.display_name = field.text().await.map_err(bad)?,
                "primary_colour" => body.primary_colour = field.text().await.map_err(bad)?,
                "support_email" => body.support_email = field.text().await.map_err(bad)?,
                "remove_logo" => body.remove_logo = true,
                _ => {}
            }
        }
        Ok(())
    };
    read.await.on(&actor)?;
    tenants::brand(&state, &actor, &id, body).await.on(&actor)?;
    if !logo.is_empty() {
        tenants::brand_logo(&state, &actor, &id, logo)
            .await
            .on(&actor)?;
    }
    Ok(back_to(&format!("/tenants/{}", segment(&id)), "saved"))
}

pub async fn logo(State(state): State<AppState>, actor: Actor, Path(id): Path<String>) -> Page {
    let look = tenants::look(&state, &actor, &id).await.on(&actor)?;
    let Some(logo) = look.branding.logo else {
        return Err(super::Failed(Box::new(actor), ApiError::NotFound));
    };
    Ok(([(header::CONTENT_TYPE, logo.media_type)], logo.bytes).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_policy_is_edited_as_toml_and_errors_say_what_is_wrong() {
        let policy = one_policy(&NEW_POLICY.replace("\"tenant\"", "\"global\"")).unwrap();
        assert_eq!(policy.id, "hold-one-sender");
        assert!(policy.dry_run);
        let err = one_policy("id = \"x\"\nactions = [\"explode\"]").unwrap_err();
        assert!(err.message().contains("explode"), "{}", err.message());
        let err = one_policy("id = \"x\"\nscope = \"tenant\"\npriority = \"high\"").unwrap_err();
        let text = err.message();
        assert!(text.starts_with("Line 3: "), "{text}");
        assert!(text.contains("expected a whole number"), "{text}");
        assert!(one_policy("id = \"x\"\n[[policy]]\nid = \"y\"").is_err());
        assert_eq!(words(&policy.actions[0]), "quarantine policy");
    }

    #[test]
    fn the_route_form_round_trips_and_keeps_fields_it_does_not_show() {
        let json = serde_json::json!({
            "domain": "a.example", "mailbox_platform": "exchange_onprem",
            "exchange_version": "se", "mailbox_hosts": ["ex1.a.example", "ex2.a.example"],
            "tls_cert_name": "mail.a.example", "ca_file": "/etc/currawong/ca.pem",
        });
        let route: DomainRoute = serde_json::from_value(json).unwrap();
        let form = RouteForm::from_route(Some(&route), "a");
        assert_eq!(form.mailbox_hosts, "ex1.a.example\nex2.a.example");
        let mut fields = form.fields(Some(&route));
        assert_eq!(fields["ca_file"], "/etc/currawong/ca.pem");
        fields.insert("domain".into(), "a.example".into());
        let again: DomainRoute = serde_json::from_value(fields.into()).unwrap();
        assert_eq!(again.platform, route.platform);

        let cloud = RouteForm {
            platform: "m365".into(),
            next_hop: " a-example.mail.protection.outlook.com ".into(),
            ..RouteForm::default()
        };
        let fields = cloud.fields(Some(&route));
        assert_eq!(fields.len(), 2, "{fields:?}");
        assert_eq!(fields["next_hop"], "a-example.mail.protection.outlook.com");
    }
}
