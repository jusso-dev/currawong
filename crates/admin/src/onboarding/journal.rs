//! Monitor mode onboarding: the Exchange Management Shell script that sends
//! journal reports to Currawong, and its rollback. The MX does not change.
use super::exchange::{
    exchange_size, is_fqdn, is_server_name, render, ExchangeOnboarding, OnboardingError,
};
use askama::Template;
use currawong_core::config::Config;

/// What Exchange journals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalSource {
    /// A journal rule for all mail. Premium journaling: needs an Exchange
    /// Enterprise CAL per mailbox.
    Rule,
    /// Every mailbox in these databases. Standard journaling: no extra licence.
    Databases(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalOnboarding {
    /// Currawong's host name.
    pub gateway_fqdn: String,
    /// The tenant's `journal_address`.
    pub journal_address: String,
    /// A mailbox for journal reports Exchange could not deliver. Exchange
    /// does not journal it.
    pub ndr_address: String,
    pub source: JournalSource,
    /// Exchange Mailbox servers that send the reports.
    pub servers: Vec<String>,
    /// `limits.max_message_bytes`.
    pub max_message_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalScripts {
    pub journal: String,
    pub rollback: String,
}

impl JournalOnboarding {
    /// Wizard defaults for a tenant with a `journal_address`. The admin still
    /// enters the address for undeliverable reports.
    pub fn from_config(cfg: &Config, tenant_id: &str) -> Result<Self, OnboardingError> {
        let tenant = cfg
            .relay
            .tenants
            .iter()
            .find(|tenant| tenant.id == tenant_id)
            .ok_or_else(|| OnboardingError::Invalid(format!("no tenant {tenant_id}")))?;
        let journal_address = tenant.journal_address.clone().ok_or_else(|| {
            OnboardingError::Invalid(format!("tenant {tenant_id} has no journal_address"))
        })?;
        let mut servers: Vec<String> = Vec::new();
        for domain in &tenant.domains {
            if let Ok(exchange) = ExchangeOnboarding::from_config(cfg, domain) {
                for server in exchange.servers {
                    if !servers.contains(&server) {
                        servers.push(server);
                    }
                }
            }
        }
        Ok(Self {
            gateway_fqdn: cfg.gateway.hostname.clone(),
            journal_address,
            ndr_address: String::new(),
            source: JournalSource::Rule,
            servers,
            max_message_bytes: cfg.limits.max_message_bytes,
        })
    }
}

struct Ctx {
    fqdn: String,
    address: String,
    ingest_domain: String,
    ndr: String,
    /// Empty for a journal rule.
    databases: Vec<String>,
    servers: String,
    size: String,
}

#[derive(Template)]
#[template(path = "onboarding/journal/journal.ps1.j2", escape = "none")]
struct Journal<'a> {
    c: &'a Ctx,
}

#[derive(Template)]
#[template(path = "onboarding/journal/rollback.ps1.j2", escape = "none")]
struct Rollback<'a> {
    c: &'a Ctx,
}

pub fn render_scripts(t: &JournalOnboarding) -> Result<JournalScripts, OnboardingError> {
    let c = context(t)?;
    Ok(JournalScripts {
        journal: render(Journal { c: &c }.render())?,
        rollback: render(Rollback { c: &c }.render())?,
    })
}

fn context(t: &JournalOnboarding) -> Result<Ctx, OnboardingError> {
    let invalid = |msg: String| Err(OnboardingError::Invalid(msg));
    let fqdn = t.gateway_fqdn.trim_end_matches('.').to_ascii_lowercase();
    if !is_fqdn(&fqdn) {
        return invalid(format!(
            "gateway host name {:?} is not a fully qualified name",
            t.gateway_fqdn
        ));
    }
    let Some((address, ingest_domain)) = split_address(&t.journal_address) else {
        return invalid(format!(
            "journal address {:?} is not a plain address",
            t.journal_address
        ));
    };
    let Some((ndr, ndr_domain)) = split_address(&t.ndr_address) else {
        return invalid(format!(
            "address for undeliverable journal reports {:?} is not a plain address",
            t.ndr_address
        ));
    };
    if ndr_domain == ingest_domain {
        return invalid(
            "undeliverable journal reports need a mailbox of your own, not one at Currawong".into(),
        );
    }
    if t.servers.is_empty() {
        return invalid("enter at least one Exchange Mailbox server".into());
    }
    if let Some(bad) = t.servers.iter().find(|server| !is_server_name(server)) {
        return invalid(format!(
            "Exchange server {bad:?} must be a server name of letters, digits and hyphens"
        ));
    }
    let databases = match &t.source {
        JournalSource::Rule => Vec::new(),
        JournalSource::Databases(names) if names.is_empty() => {
            return invalid("enter at least one mailbox database".into())
        }
        JournalSource::Databases(names) => {
            if let Some(bad) = names.iter().find(|name| !is_database_name(name)) {
                return invalid(format!(
                    "mailbox database {bad:?} may only have letters, digits, spaces, '.', '_' and '-'"
                ));
            }
            names.clone()
        }
    };
    if !(1024 * 1024..=2_097_151 * 1024).contains(&t.max_message_bytes) {
        return invalid("max_message_bytes must be between 1 MiB and Exchange's 2 GB limit".into());
    }
    Ok(Ctx {
        fqdn,
        address,
        ingest_domain,
        ndr,
        databases,
        servers: t.servers.join(","),
        size: exchange_size(t.max_message_bytes),
    })
}

/// The address and its domain, when it holds nothing PowerShell could read
/// as more than text.
fn split_address(address: &str) -> Option<(String, String)> {
    let address = address.trim().to_ascii_lowercase();
    let (local, domain) = address.split_once('@')?;
    let plain = (1..=64).contains(&local.len())
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    (plain && is_fqdn(domain)).then(|| (address.clone(), domain.to_string()))
}

fn is_database_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.trim() == name
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b))
}
