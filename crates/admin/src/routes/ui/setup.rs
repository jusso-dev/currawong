//! The Exchange and Microsoft 365 setup pages, and a tenant's mailbox access.
use super::{
    back_to, grouped, link,
    manage::{self, At},
    page, segment, Ctx, For, Page,
};
use crate::{
    auth::Actor,
    error::ApiError,
    onboarding::{bypass::BypassReport, bypass::BYPASS_COMMAND, edge::DEFAULT_SITE},
    rbac::Permission,
    routes::{mailboxes, setup},
    state::AppState,
};
use askama::Template;
use axum::{
    extract::{Multipart, Path, Query, State},
    Form,
};
use currawong_core::config::MailboxPlatform;
use serde::Deserialize;
use zeroize::Zeroizing;

#[derive(Template)]
#[template(path = "ui/setup.html")]
struct SetupPage {
    ctx: Ctx,
    domain: String,
    tenant: String,
    path: String,
    back: String,
    options: setup::Options,
    /// Which fields apply.
    onprem: bool,
    edge: bool,
    online: bool,
    cloud: bool,
    site: &'static str,
    scripts: Vec<setup::Script>,
    /// What still has to be filled in.
    problem: Option<String>,
    bypass_command: &'static str,
    pasted: String,
    bypass: Option<BypassReport>,
    can_write: bool,
}

async fn show(
    state: &AppState,
    actor: &Actor,
    domain: &str,
    mut options: setup::Options,
    pasted: String,
    bypass: Option<BypassReport>,
) -> Page {
    let (info, route) = setup::routed(state, actor, options.tenant.as_deref(), domain)
        .await
        .on(actor)?;
    let edge = matches!(
        route.platform,
        Some(MailboxPlatform::ExchangeOnPrem {
            exchange_edge: Some(_),
            ..
        })
    );
    let onprem = matches!(route.platform, Some(MailboxPlatform::ExchangeOnPrem { .. }));
    let cloud = matches!(route.platform, Some(MailboxPlatform::M365));
    let asked = !options.gateway_ips.trim().is_empty();
    if !asked {
        let known: Vec<String> = state
            .cfg
            .gateway
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect();
        options.gateway_ips = known.join(" ");
    }
    let (scripts, problem) = if !asked {
        (Vec::new(), None)
    } else {
        match setup::scripts(&state.cfg, &route, &options) {
            Ok(scripts) => (scripts, None),
            Err(err @ (ApiError::Invalid(_) | ApiError::Conflict(_))) => {
                (Vec::new(), Some(err.message()))
            }
            Err(err) => return Err(err).on(actor),
        }
    };
    let tenant = info.tenant_id.unwrap_or_default();
    let path = format!("/domains/{}", segment(&info.domain));
    Ok(page(&SetupPage {
        ctx: Ctx::new(actor, format!("Connect {}", info.domain), "/domains"),
        back: link(&path, &[("tenant", &tenant)]),
        path,
        domain: info.domain,
        tenant,
        online: cloud || route.exchange_online().is_some(),
        onprem,
        edge,
        cloud,
        site: DEFAULT_SITE,
        options,
        scripts,
        problem,
        bypass_command: BYPASS_COMMAND,
        pasted,
        bypass,
        can_write: actor.can(Permission::DomainsWrite),
    }))
}

pub async fn connectors(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Query(options): Query<setup::Options>,
) -> Page {
    show(&state, &actor, &domain, options, String::new(), None).await
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct BypassForm {
    tenant: String,
    gateway_ips: String,
    output: String,
}

pub async fn bypass(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Form(form): Form<BypassForm>,
) -> Page {
    let options = setup::Options {
        tenant: super::text(&Some(form.tenant)),
        gateway_ips: form.gateway_ips,
        ..setup::Options::default()
    };
    let body = setup::BypassBody {
        output: form.output.clone(),
        gateway_ips: options.gateway_ips.clone(),
    };
    let found = setup::bypass(&state, &actor, options.tenant.as_deref(), &domain, body)
        .await
        .on(&actor)?;
    show(&state, &actor, &domain, options, form.output, Some(found)).await
}

pub async fn check(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Form(at): Form<At>,
) -> Page {
    let found = setup::check(&state, &actor, at.tenant().tenant.as_deref(), &domain)
        .await
        .on(&actor)?;
    let outcome = manage::Outcome {
        check: Some(found),
        ..manage::Outcome::default()
    };
    manage::show_domain(&state, &actor, &domain, &at, outcome).await
}

// ----------------------------------------------------------- mailbox access

#[derive(Deserialize)]
pub struct SecretForm {
    #[serde(default)]
    secret: String,
}

pub async fn save_secret(
    State(state): State<AppState>,
    actor: Actor,
    Path((id, platform)): Path<(String, String)>,
    Form(form): Form<SecretForm>,
) -> Page {
    mailboxes::seal(&state, &actor, &id, &platform, Zeroizing::new(form.secret))
        .await
        .on(&actor)?;
    Ok(back_to(&format!("/tenants/{}", segment(&id)), "sealed"))
}

pub async fn sync_directory(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
) -> Page {
    mailboxes::sync(&state, &actor, &id).await.on(&actor)?;
    Ok(back_to(&format!("/tenants/{}", segment(&id)), "synced"))
}

#[derive(Template)]
#[template(path = "ui/imported.html")]
struct ImportedPage {
    ctx: Ctx,
    tenant: String,
    back: String,
    addresses: String,
    mailboxes: String,
    other: Vec<(String, usize)>,
    warnings: Vec<String>,
    validated: bool,
}

pub async fn import_recipients(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    mut form: Multipart,
) -> Page {
    let read = async {
        let bad = |_| ApiError::Invalid("the form could not be read".into());
        while let Some(field) = form.next_field().await.map_err(bad)? {
            if field.name() == Some("file") {
                return field.bytes().await.map_err(bad);
            }
        }
        Err(ApiError::Invalid("choose a file".into()))
    };
    let file = read.await.on(&actor)?;
    let report = mailboxes::import(&state, &actor, &id, file)
        .await
        .on(&actor)?;
    Ok(page(&ImportedPage {
        ctx: Ctx::new(&actor, "Recipients imported", "/tenants"),
        back: format!("/tenants/{}", segment(&id)),
        tenant: id,
        addresses: grouped(report.addresses as i64),
        mailboxes: grouped(report.mailboxes as i64),
        other: report.other_domains.into_iter().collect(),
        warnings: report.warnings,
        validated: state.cfg.recipients.validate,
    }))
}

// -------------------------------------------------------------- journaling

#[derive(Template)]
#[template(path = "ui/journal.html")]
struct JournalPage {
    ctx: Ctx,
    tenant: String,
    path: String,
    back: String,
    address: String,
    monitored: bool,
    options: setup::JournalOptions,
    scripts: Vec<setup::Script>,
    problem: Option<String>,
}

pub async fn journal(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Query(options): Query<setup::JournalOptions>,
) -> Page {
    let tenant = crate::routes::tenants::one(&state, &actor, &id)
        .await
        .on(&actor)?;
    let settings = state.cfg.live().tenant(&tenant.id);
    let address = settings
        .as_ref()
        .and_then(|tenant| tenant.journal_address.clone());
    let (scripts, problem) = if address.is_none() || options.ndr_address.trim().is_empty() {
        (Vec::new(), None)
    } else {
        match setup::journal_scripts(&state, &actor, &tenant.id, &options).await {
            Ok(scripts) => (scripts, None),
            Err(err @ (ApiError::Invalid(_) | ApiError::Conflict(_))) => {
                (Vec::new(), Some(err.message()))
            }
            Err(err) => return Err(err).on(&actor),
        }
    };
    Ok(page(&JournalPage {
        ctx: Ctx::new(&actor, "Trial through journaling", "/tenants"),
        path: format!("/tenants/{}", segment(&tenant.id)),
        back: format!("/tenants/{}", segment(&tenant.id)),
        tenant: tenant.name,
        address: address.unwrap_or_default(),
        monitored: settings.is_some_and(|tenant| tenant.monitors()),
        options,
        scripts,
        problem,
    }))
}
