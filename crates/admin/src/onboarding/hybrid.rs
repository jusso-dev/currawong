//! Exchange hybrid onboarding: the Exchange Online PowerShell for mail that
//! Currawong delivers there, and checks on both sides for the settings that
//! make a hybrid organisation loop. The on-premises connectors themselves
//! come from [`super::exchange`]. The customer runs the Hybrid Configuration
//! Wizard first; nothing here replaces it.
use super::exchange::{is_fqdn, render, OnboardingError};
use askama::Template;
use currawong_core::config::{Config, DomainRoute, MailboxPlatform};
use std::net::{IpAddr, Ipv4Addr};

/// How mail flows. The diagrams are in `docs/integrations/exchange-hybrid.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Topology {
    /// A: Currawong delivers to the on-premises servers, which pass mail for
    /// cloud mailboxes on to Exchange Online.
    OnPremisesFirst,
    /// B: Currawong delivers to Exchange Online itself.
    ExchangeOnlineFirst,
    /// C: as A, and Exchange Online sends its outbound mail through the
    /// on-premises servers too (centralised mail transport).
    CentralisedTransport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridOnboarding {
    pub topology: Topology,
    /// Currawong's host name.
    pub gateway_fqdn: String,
    /// Public addresses Currawong delivers from, as Exchange Online sees them.
    pub gateway_ips: Vec<IpAddr>,
    pub domains: Vec<String>,
    /// The hybrid routing domain, `<tenant>.mail.onmicrosoft.com`.
    pub routing_domain: String,
    /// Topology B: have Exchange Online look past Currawong to the sender's
    /// own address (Enhanced Filtering for Connectors).
    pub enhanced_filtering: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridScripts {
    /// For Exchange Online PowerShell.
    pub exchange_online: String,
    /// For the Exchange Management Shell. Only checks; changes nothing.
    pub exchange_onprem: String,
    /// Undoes the Exchange Online script. `None` when it changed nothing.
    pub rollback: Option<String>,
}

impl HybridOnboarding {
    /// Wizard defaults for `domain`. The admin still enters the gateway
    /// addresses and the routing domain.
    pub fn from_config(cfg: &Config, domain: &str) -> Result<Self, OnboardingError> {
        cfg.live()
            .route_for(domain)
            .ok_or_else(|| OnboardingError::Invalid(format!("no route for {domain}")))
            .and_then(|route| Self::from_route(cfg, &route))
    }

    /// As [`Self::from_config`], for a domain that is not active yet.
    pub fn from_route(cfg: &Config, route: &DomainRoute) -> Result<Self, OnboardingError> {
        let online = route.exchange_online().is_some()
            || matches!(route.platform, Some(MailboxPlatform::M365));
        if !online && !matches!(route.platform, Some(MailboxPlatform::ExchangeOnPrem { .. })) {
            return Err(OnboardingError::Invalid(format!(
                "{} is not an Exchange route",
                route.domain
            )));
        }
        Ok(Self {
            topology: if online {
                Topology::ExchangeOnlineFirst
            } else {
                Topology::OnPremisesFirst
            },
            gateway_fqdn: cfg.gateway.hostname.clone(),
            gateway_ips: Vec::new(),
            domains: vec![route.domain.to_ascii_lowercase()],
            routing_domain: String::new(),
            enhanced_filtering: false,
        })
    }
}

/// Values shared by the templates, already checked.
struct Ctx {
    online_first: bool,
    centralised: bool,
    fqdn: String,
    ips: Vec<Ipv4Addr>,
    domains: Vec<String>,
    routing_domain: String,
    enhanced_filtering: bool,
}

impl Ctx {
    /// `203.0.113.10,203.0.113.11`
    fn ip_list(&self) -> String {
        let ips: Vec<String> = self.ips.iter().map(ToString::to_string).collect();
        ips.join(",")
    }

    /// `"203.0.113.10","203.0.113.11"`
    fn quoted_ips(&self) -> String {
        let ips: Vec<String> = self.ips.iter().map(|ip| format!("\"{ip}\"")).collect();
        ips.join(",")
    }

    fn quoted_domains(&self) -> String {
        let names: Vec<String> = self.domains.iter().map(|d| format!("\"{d}\"")).collect();
        names.join(",")
    }
}

#[derive(Template)]
#[template(path = "onboarding/hybrid/exchange_online.ps1.j2", escape = "none")]
struct Online<'a> {
    c: &'a Ctx,
}

#[derive(Template)]
#[template(path = "onboarding/hybrid/exchange_onprem.ps1.j2", escape = "none")]
struct OnPrem<'a> {
    c: &'a Ctx,
}

#[derive(Template)]
#[template(path = "onboarding/hybrid/rollback.ps1.j2", escape = "none")]
struct Rollback<'a> {
    c: &'a Ctx,
}

pub fn render_scripts(t: &HybridOnboarding) -> Result<HybridScripts, OnboardingError> {
    let c = context(t)?;
    Ok(HybridScripts {
        exchange_online: render(Online { c: &c }.render())?,
        exchange_onprem: render(OnPrem { c: &c }.render())?,
        rollback: c
            .online_first
            .then(|| render(Rollback { c: &c }.render()))
            .transpose()?,
    })
}

fn context(t: &HybridOnboarding) -> Result<Ctx, OnboardingError> {
    let invalid = |msg: String| Err(OnboardingError::Invalid(msg));
    let name = |text: &str| text.trim_end_matches('.').to_ascii_lowercase();
    let fqdn = name(&t.gateway_fqdn);
    if !is_fqdn(&fqdn) {
        return invalid(format!(
            "gateway host name {:?} is not a fully qualified name",
            t.gateway_fqdn
        ));
    }
    let mut ips = Vec::new();
    for ip in &t.gateway_ips {
        // The connector and the allow list take IPv4 only.
        let IpAddr::V4(ip) = ip else {
            return invalid(format!(
                "gateway address {ip} is IPv6: Exchange Online connectors take IPv4 addresses"
            ));
        };
        if ip.is_private()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_broadcast()
        {
            return invalid(format!(
                "gateway address {ip} is not public: enter the address Exchange Online sees"
            ));
        }
        if ips.contains(ip) {
            return invalid(format!("gateway address {ip} is listed twice"));
        }
        ips.push(*ip);
    }
    if ips.is_empty() {
        return invalid("enter at least one Currawong gateway address".into());
    }
    if t.domains.is_empty() {
        return invalid("enter at least one domain".into());
    }
    let mut domains = Vec::new();
    for domain in &t.domains {
        let domain = name(domain);
        if !is_fqdn(&domain) {
            return invalid(format!("domain {domain:?} is not a domain name"));
        }
        domains.push(domain);
    }
    let routing_domain = name(&t.routing_domain);
    if !is_fqdn(&routing_domain) || !routing_domain.ends_with(".mail.onmicrosoft.com") {
        return invalid(format!(
            "routing domain {:?} should look like agency.mail.onmicrosoft.com",
            t.routing_domain
        ));
    }
    Ok(Ctx {
        online_first: t.topology == Topology::ExchangeOnlineFirst,
        centralised: t.topology == Topology::CentralisedTransport,
        fqdn,
        ips,
        domains,
        routing_domain,
        enhanced_filtering: t.enhanced_filtering,
    })
}
