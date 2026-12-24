//! Exchange Edge Transport onboarding: Currawong in front of the Edge servers
//! for inbound mail, and the Edge servers' outbound mail through Currawong.
//! Values are checked by the same rules as the Mailbox server scripts.
use super::exchange::{context, server_names, text, Ctx, Dns, ExchangeOnboarding, OnboardingError};
use askama::Template;
use currawong_core::config::{Config, DomainRoute, ExchangeVersion, MailboxPlatform};
use std::net::IpAddr;

/// The Active Directory site name Exchange setup starts with.
pub const DEFAULT_SITE: &str = "Default-First-Site-Name";

/// What the wizard collects for an organisation with Edge Transport servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeOnboarding {
    pub version: ExchangeVersion,
    /// Currawong's host name: the smart host, and the TLS name Exchange checks.
    pub gateway_fqdn: String,
    /// Addresses Currawong delivers from. The Receive connector accepts only these.
    pub gateway_ips: Vec<IpAddr>,
    pub domains: Vec<String>,
    /// Edge Transport server names.
    pub edge_servers: Vec<String>,
    /// The Active Directory site the Edge servers are subscribed to. It is in
    /// the name of the Send connector EdgeSync made.
    pub site: String,
    /// `limits.max_message_bytes`, so Exchange and Currawong agree on size.
    pub max_message_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeScripts {
    /// Run on each Edge server.
    pub receive: String,
    /// Run on a Mailbox server.
    pub send: String,
    /// Run on each Edge server.
    pub rollback_edge: String,
    /// Run on the Mailbox server that ran `send`.
    pub rollback_mailbox: String,
    /// The MX change and SPF mechanisms to publish.
    pub dns: String,
}

impl EdgeOnboarding {
    /// Wizard defaults for `domain` from the running config. The admin still
    /// enters the gateway addresses, and may correct the names and site.
    pub fn from_config(cfg: &Config, domain: &str) -> Result<Self, OnboardingError> {
        cfg.live()
            .route_for(domain)
            .ok_or_else(|| OnboardingError::Invalid(format!("no route for {domain}")))
            .and_then(|route| Self::from_route(cfg, &route))
    }

    /// As [`Self::from_config`], for a domain that is not active yet.
    pub fn from_route(cfg: &Config, route: &DomainRoute) -> Result<Self, OnboardingError> {
        let Some(MailboxPlatform::ExchangeOnPrem {
            version,
            exchange_edge: Some(edge),
            ..
        }) = &route.platform
        else {
            return Err(OnboardingError::Invalid(format!(
                "{} has no exchange_onprem route with exchange_edge",
                route.domain
            )));
        };
        Ok(Self {
            version: *version,
            gateway_fqdn: cfg.gateway.hostname.clone(),
            gateway_ips: Vec::new(),
            domains: vec![currawong_core::config::normalise_domain(&route.domain)],
            edge_servers: server_names(&edge.edge_hosts),
            site: DEFAULT_SITE.into(),
            max_message_bytes: cfg.limits.max_message_bytes,
        })
    }
}

#[derive(Template)]
#[template(path = "onboarding/edge/receive.ps1.j2", escape = "none")]
struct Receive<'a> {
    c: &'a Ctx,
}

#[derive(Template)]
#[template(path = "onboarding/edge/send.ps1.j2", escape = "none")]
struct Send<'a> {
    c: &'a Ctx,
    site: &'a str,
}

#[derive(Template)]
#[template(path = "onboarding/edge/rollback_edge.ps1.j2", escape = "none")]
struct RollbackEdge<'a> {
    c: &'a Ctx,
}

#[derive(Template)]
#[template(path = "onboarding/edge/rollback_mailbox.ps1.j2", escape = "none")]
struct RollbackMailbox<'a> {
    c: &'a Ctx,
    site: &'a str,
}

pub fn render_scripts(t: &EdgeOnboarding) -> Result<EdgeScripts, OnboardingError> {
    // Site names are DNS labels to Active Directory. Underscores are allowed
    // with a warning there, so they turn up.
    let site = t.site.as_str();
    if !(1..=63).contains(&site.len())
        || !site
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(OnboardingError::Invalid(format!(
            "Active Directory site {site:?} must be letters, digits, hyphens and underscores"
        )));
    }
    if t.edge_servers.is_empty() {
        return Err(OnboardingError::Invalid(
            "enter at least one Edge Transport server".into(),
        ));
    }
    let c = &context(&ExchangeOnboarding {
        version: t.version,
        gateway_fqdn: t.gateway_fqdn.clone(),
        gateway_ips: t.gateway_ips.clone(),
        domains: t.domains.clone(),
        servers: t.edge_servers.clone(),
        max_message_bytes: t.max_message_bytes,
        domain_secure: false,
        smtp_auth: false,
        lock_down_default_frontend: None,
    })?;
    Ok(EdgeScripts {
        receive: text(Receive { c })?,
        send: text(Send { c, site })?,
        rollback_edge: text(RollbackEdge { c })?,
        rollback_mailbox: text(RollbackMailbox { c, site })?,
        dns: text(Dns { c })?,
    })
}
