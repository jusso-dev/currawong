//! Connecting a domain's mail servers: the PowerShell to run, a check of the
//! servers as they are now, and a look for mail that goes around the gateway.
use super::{
    domains::{self, DomainInfo, Tenant},
    health::ServerCheck,
};
use crate::{
    auth::Actor,
    error::ApiError,
    onboarding::{
        bypass::{check_bypass, BypassReport},
        edge::{self, EdgeOnboarding},
        exchange::{self, ExchangeOnboarding, OnboardingError},
        hybrid::{self, HybridOnboarding, Topology},
        journal::{self, JournalOnboarding, JournalSource},
        remediation,
    },
    openapi::Errors,
    state::AppState,
};
use axum::{
    extract::{Path, Query, State},
    Json,
};
use currawong_core::config::{Config, DomainRoute, MailboxPlatform};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, str::FromStr};
use utoipa::{IntoParams, ToSchema};

/// What the scripts need and the gateway does not know. Lists are separated
/// by spaces, commas or new lines.
#[derive(Debug, Default, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(default)]
pub struct Options {
    /// The tenant the domain belongs to. The caller's own by default.
    pub tenant: Option<String>,
    /// Addresses the gateway delivers from. `gateway.addresses` by default.
    pub gateway_ips: String,
    /// Exchange server names. Taken from the mail route by default.
    pub servers: String,
    /// Exchange signs in to the gateway on port 587 instead of relaying
    /// from a trusted address.
    pub smtp_auth: bool,
    /// Limits the Default Frontend connector to these networks, so that no
    /// other mail reaches Exchange directly. Left alone when empty.
    pub internal_ranges: String,
    /// Active Directory site of the Edge Transport subscription.
    pub site: String,
    /// `on_premises_first`, `exchange_online_first` or `centralised`.
    pub topology: String,
    /// `<organisation>.mail.onmicrosoft.com`, for Exchange Online.
    pub routing_domain: String,
    /// Exchange Online looks past the gateway to the sender's address.
    pub enhanced_filtering: bool,
    /// Account that may remove delivered mail from Exchange Server mailboxes,
    /// by its sAMAccountName. No script for it when empty.
    pub removal_account: String,
}

/// One file to run or publish.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Script {
    pub id: String,
    pub title: String,
    /// Where it runs.
    pub run_on: String,
    /// Takes the setup out again.
    pub undo: bool,
    pub text: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Setup {
    pub scripts: Vec<Script>,
}

impl From<OnboardingError> for ApiError {
    fn from(err: OnboardingError) -> Self {
        match err {
            OnboardingError::Invalid(text) => Self::Invalid(text),
            OnboardingError::Render(text) => Self::internal(text),
        }
    }
}

/// The items of a list someone typed.
pub fn items<T: FromStr>(text: &str, what: &str) -> Result<Vec<T>, ApiError> {
    text.split([',', ' ', '\n', '\r', '\t'])
        .filter(|item| !item.is_empty())
        .map(|item| {
            item.parse()
                .map_err(|_| ApiError::Invalid(format!("{item:?} is not {what}")))
        })
        .collect()
}

fn addresses(text: &str) -> Result<Vec<IpAddr>, ApiError> {
    items(text, "an IP address")
}

fn script(id: &str, title: &str, run_on: &str, text: String) -> Script {
    Script {
        id: id.into(),
        title: title.into(),
        run_on: run_on.into(),
        undo: id.starts_with("rollback"),
        text,
    }
}

const SHELL: &str = "Exchange Management Shell on one Mailbox server";
const EACH_MAILBOX: &str = "Exchange Management Shell; it covers every Mailbox server";
const EACH_EDGE: &str = "Exchange Management Shell on each Edge Transport server";
const ONLINE: &str = "Exchange Online PowerShell";
const DNS: &str = "Where the domain's DNS is managed";

/// The scripts for one route.
pub fn scripts(
    cfg: &Config,
    route: &DomainRoute,
    options: &Options,
) -> Result<Vec<Script>, ApiError> {
    let mut gateway_ips = addresses(&options.gateway_ips)?;
    if gateway_ips.is_empty() {
        gateway_ips.clone_from(&cfg.gateway.addresses);
    }
    let servers: Vec<String> = items(&options.servers, "a server name")?;
    let mut out = Vec::new();
    match &route.platform {
        Some(MailboxPlatform::ExchangeOnPrem {
            exchange_edge: Some(_),
            ..
        }) => {
            let mut form = EdgeOnboarding::from_route(cfg, route)?;
            form.gateway_ips = gateway_ips.clone();
            if !servers.is_empty() {
                form.edge_servers = servers;
            }
            if !options.site.trim().is_empty() {
                form.site = options.site.trim().into();
            }
            let made = edge::render_scripts(&form)?;
            out.extend([
                script(
                    "receive",
                    "Accept mail from Currawong",
                    EACH_EDGE,
                    made.receive,
                ),
                script(
                    "send",
                    "Send outbound mail through Currawong",
                    SHELL,
                    made.send,
                ),
                script("dns", "DNS changes", DNS, made.dns),
                script(
                    "rollback-edge",
                    "Undo the changes on the Edge servers",
                    EACH_EDGE,
                    made.rollback_edge,
                ),
                script(
                    "rollback-mailbox",
                    "Undo the changes on the Mailbox server",
                    SHELL,
                    made.rollback_mailbox,
                ),
            ]);
        }
        Some(MailboxPlatform::ExchangeOnPrem { .. }) => {
            let mut form = ExchangeOnboarding::from_route(cfg, route)?;
            form.gateway_ips = gateway_ips.clone();
            if !servers.is_empty() {
                form.servers = servers;
            }
            form.smtp_auth = options.smtp_auth;
            let ranges: Vec<IpNet> =
                items(&options.internal_ranges, "a network such as 10.0.0.0/8")?;
            form.lock_down_default_frontend = (!ranges.is_empty()).then_some(ranges);
            let made = exchange::render_scripts(&form)?;
            out.extend([
                script(
                    "receive",
                    "Accept mail from Currawong",
                    EACH_MAILBOX,
                    made.receive,
                ),
                script(
                    "send",
                    "Send outbound mail through Currawong",
                    SHELL,
                    made.send,
                ),
                script(
                    "transport",
                    "Match message sizes and TLS names",
                    SHELL,
                    made.transport,
                ),
                script("dns", "DNS changes", DNS, made.dns),
                script(
                    "rollback",
                    "Undo the Exchange Server changes",
                    EACH_MAILBOX,
                    made.rollback,
                ),
            ]);
        }
        Some(MailboxPlatform::M365) => {}
        _ => {
            return Err(ApiError::Conflict(
                "there are scripts for Exchange Server and Microsoft 365 only".into(),
            ))
        }
    }
    let cloud = matches!(route.platform, Some(MailboxPlatform::M365));
    if cloud || route.exchange_online().is_some() || !options.routing_domain.trim().is_empty() {
        let mut form = HybridOnboarding::from_route(cfg, route)?;
        form.gateway_ips = gateway_ips;
        form.routing_domain = options.routing_domain.trim().into();
        form.enhanced_filtering = options.enhanced_filtering;
        form.topology = match options.topology.as_str() {
            "" => form.topology,
            "on_premises_first" => Topology::OnPremisesFirst,
            "exchange_online_first" => Topology::ExchangeOnlineFirst,
            "centralised" => Topology::CentralisedTransport,
            other => {
                return Err(ApiError::Invalid(format!("{other:?} is not a topology")));
            }
        };
        let made = hybrid::render_scripts(&form)?;
        out.push(script(
            "online",
            "Exchange Online connector",
            ONLINE,
            made.exchange_online,
        ));
        if !cloud {
            out.push(script(
                "hybrid-check",
                "Check the hybrid connectors",
                SHELL,
                made.exchange_onprem,
            ));
        }
        if let Some(text) = made.rollback {
            out.push(script(
                "rollback-online",
                "Undo the Exchange Online changes",
                ONLINE,
                text,
            ));
        }
    }
    if let Some(MailboxPlatform::ExchangeOnPrem { version, .. }) = &route.platform {
        let account = options.removal_account.trim();
        if !account.is_empty() {
            out.push(script(
                "removal",
                "Let Currawong remove delivered mail",
                SHELL,
                remediation::render_impersonation(*version, account)?,
            ));
        }
        // Always there: the page does not remember that it was set up.
        out.push(script(
            "rollback-removal",
            "Stop Currawong removing delivered mail",
            SHELL,
            remediation::render_rollback()?,
        ));
    }
    // The order to do them in: DNS once the servers are ready, then what mail
    // flow does not need, and the way back after everything else.
    out.sort_by_key(|script| {
        let step = match script.id.as_str() {
            "dns" => 1,
            "removal" => 2,
            _ => 0,
        };
        (script.undo, step)
    });
    Ok(out)
}

/// The domain and its route, which has to be saved first.
pub async fn routed(
    state: &AppState,
    actor: &Actor,
    tenant: Option<&str>,
    domain: &str,
) -> Result<(DomainInfo, DomainRoute), ApiError> {
    let at = Tenant {
        tenant: tenant.map(str::to_string),
    };
    let info = domains::one(state, actor, &at, domain).await?;
    let route = info
        .route
        .clone()
        .ok_or_else(|| ApiError::Conflict("save the domain's mail server first".into()))?;
    Ok((info, route))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Check {
    /// Every server can take mail.
    pub ok: bool,
    /// One for each Exchange server. Empty for other platforms, which
    /// Currawong does not probe.
    pub servers: Vec<ServerCheck>,
}

/// Probe the route's servers now. No message is sent.
pub async fn check(
    state: &AppState,
    actor: &Actor,
    tenant: Option<&str>,
    domain: &str,
) -> Result<Check, ApiError> {
    let (info, route) = routed(state, actor, tenant, domain).await?;
    let found = match &state.route_check {
        Some(probe) => probe.check(&route, info.route_vetted).await,
        None => None,
    };
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    Ok(found.map_or(
        Check {
            ok: true,
            servers: Vec::new(),
        },
        |found| Check {
            ok: found.passed,
            servers: found
                .hosts
                .into_iter()
                .map(|host| ServerCheck::new(info.tenant_id.clone(), &info.domain, now, host))
                .collect(),
        },
    ))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct BypassBody {
    /// The output of the command on the setup page.
    pub output: String,
    /// Addresses the gateway delivers from.
    pub gateway_ips: String,
}

pub async fn bypass(
    state: &AppState,
    actor: &Actor,
    tenant: Option<&str>,
    domain: &str,
    body: BypassBody,
) -> Result<BypassReport, ApiError> {
    let (info, _) = routed(state, actor, tenant, domain).await?;
    let ours = addresses(&body.gateway_ips)?;
    let own: Vec<IpNet> = info
        .tenant_id
        .and_then(|id| state.cfg.live().tenant(&id))
        .iter()
        .flat_map(|tenant| &tenant.trusted_cidrs)
        .filter_map(|cidr| cidr.parse().ok())
        .collect();
    Ok(check_bypass(&body.output, &ours, &own))
}

#[derive(Debug, Default, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(default)]
pub struct JournalOptions {
    /// A mailbox of your own for journal reports Exchange could not deliver.
    pub ndr_address: String,
    /// Exchange server names. Taken from the tenant's mail routes by default.
    pub servers: String,
    /// Mailbox databases to journal, one per line. A journal rule for all
    /// mail when empty, which needs Enterprise licences.
    pub databases: String,
}

/// Scripts for a trial through journaling. The tenant's `journal_address`
/// and `mode` are in the configuration file.
pub async fn journal_scripts(
    state: &AppState,
    actor: &Actor,
    tenant: &str,
    options: &JournalOptions,
) -> Result<Vec<Script>, ApiError> {
    super::tenants::one(state, actor, tenant).await?;
    let mut form = JournalOnboarding::from_config(&state.cfg, tenant)?;
    form.ndr_address = options.ndr_address.trim().into();
    let servers: Vec<String> = items(&options.servers, "a server name")?;
    if !servers.is_empty() {
        form.servers = servers;
    }
    let databases: Vec<String> = options
        .databases
        .lines()
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .collect();
    if !databases.is_empty() {
        form.source = JournalSource::Databases(databases);
    }
    let made = journal::render_scripts(&form)?;
    Ok(vec![
        script(
            "journal",
            "Send journal copies to Currawong",
            SHELL,
            made.journal,
        ),
        script("rollback", "Stop the trial", SHELL, made.rollback),
    ])
}

/// Connector scripts for a domain
///
/// PowerShell for Exchange Server and Exchange Online, and the DNS changes,
/// filled in from the domain's mail route. Nothing is run or changed.
#[utoipa::path(get, path = "/api/v1/domains/{domain}/setup", tag = "domains",
    params(("domain" = String, Path, description = "Domain name"), Options),
    responses((status = 200, description = "In the order to run them", body = Setup), Errors))]
pub async fn get(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Query(options): Query<Options>,
) -> Result<Json<Setup>, ApiError> {
    let (_, route) = routed(&state, &actor, options.tenant.as_deref(), &domain).await?;
    scripts(&state.cfg, &route, &options).map(|scripts| Json(Setup { scripts }))
}

/// Check the mail servers now
///
/// Connects to each Exchange server as delivery would, up to `RCPT TO`. No
/// message is sent. Activating a domain runs the same check.
#[utoipa::path(post, path = "/api/v1/domains/{domain}/check", tag = "domains",
    params(("domain" = String, Path, description = "Domain name"), Tenant),
    responses((status = 200, description = "The result for each server", body = Check), Errors))]
pub async fn check_now(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Query(at): Query<Tenant>,
) -> Result<Json<Check>, ApiError> {
    check(&state, &actor, at.tenant.as_deref(), &domain)
        .await
        .map(Json)
}

/// Find mail that goes around the gateway
///
/// Reads message tracking output pasted from Exchange and sorts the addresses
/// that delivered to it.
#[utoipa::path(post, path = "/api/v1/domains/{domain}/bypass", tag = "domains",
    params(("domain" = String, Path, description = "Domain name"), Tenant), request_body = BypassBody,
    responses((status = 200, description = "Who delivered to Exchange", body = BypassReport), Errors))]
pub async fn check_pasted(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Query(at): Query<Tenant>,
    Json(body): Json<BypassBody>,
) -> Result<Json<BypassReport>, ApiError> {
    bypass(&state, &actor, at.tenant.as_deref(), &domain, body)
        .await
        .map(Json)
}

/// Journaling scripts for a trial
#[utoipa::path(get, path = "/api/v1/tenants/{id}/journal", tag = "tenants",
    params(("id" = String, Path, description = "Tenant id"), JournalOptions),
    responses((status = 200, description = "In the order to run them", body = Setup), Errors))]
pub async fn journal(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Query(options): Query<JournalOptions>,
) -> Result<Json<Setup>, ApiError> {
    journal_scripts(&state, &actor, &id, &options)
        .await
        .map(|scripts| Json(Setup { scripts }))
}
