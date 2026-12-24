//! `[mailboxes]`: the mailbox platforms behind the gateway, used to remove
//! mail after delivery and to learn which addresses exist.
//!
//! Secrets are not configuration. Each platform reads its secret from the
//! sealed store in the state database, or from a file named here.
use super::{normalise_domain, ConfigError, TenantConfig};
use crate::residency::{ResidencyError, ResidencyGuard};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MailboxesConfig {
    pub removal: RemovalMode,
    /// Name of the hidden folder that `removal = "quarantine_folder"` moves
    /// mail to. Created at the top of the mailbox when it is missing.
    pub quarantine_folder: String,
    /// A removal that has not worked after this long is recorded as `failed`.
    pub give_up_hours: u64,
    /// Time between directory syncs.
    pub sync_hours: u64,
    pub m365: Vec<M365Config>,
    pub google_workspace: Vec<GoogleWorkspaceConfig>,
    /// Exchange Server only. Needs a build with the `ews` feature.
    pub exchange_ews: Vec<ExchangeEwsConfig>,
}

/// Where a removed message goes. Nothing is ever deleted for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalMode {
    #[default]
    QuarantineFolder,
    /// The user can still get it back with "Recover deleted items".
    RecoverableItems,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct M365Config {
    /// The `relay.tenants` id this organisation belongs to.
    pub tenant: String,
    /// The Entra directory (tenant) id, or one of its verified domains.
    pub directory_id: String,
    pub client_id: String,
    /// Unset reads `m365/<tenant>/client_secret` from the sealed store.
    #[serde(default)]
    pub client_secret_file: Option<PathBuf>,
    #[serde(default = "yes")]
    pub sync_directory: bool,
    /// Id or address of a group whose members are VIPs for BEC checks.
    #[serde(default)]
    pub vip_group: Option<String>,
    #[serde(default = "login_url")]
    pub login_url: String,
    #[serde(default = "graph_url")]
    pub graph_url: String,
    /// PEM bundle for a private CA, for an inspecting proxy. Public roots are
    /// always trusted.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoogleWorkspaceConfig {
    /// The `relay.tenants` id this organisation belongs to.
    pub tenant: String,
    /// An administrator the service account acts as to read the directory.
    pub admin_user: String,
    /// The service account's JSON key. Unset reads
    /// `google_workspace/<tenant>/service_account_key` from the sealed store.
    #[serde(default)]
    pub service_account_key_file: Option<PathBuf>,
    #[serde(default = "yes")]
    pub sync_directory: bool,
    /// Address of a group whose members are VIPs for BEC checks.
    #[serde(default)]
    pub vip_group: Option<String>,
    #[serde(default = "token_url")]
    pub token_url: String,
    #[serde(default = "gmail_url")]
    pub gmail_url: String,
    #[serde(default = "directory_url")]
    pub directory_url: String,
    /// PEM bundle for a private CA, for an inspecting proxy. Public roots are
    /// always trusted.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeEwsConfig {
    /// The `relay.tenants` id this organisation belongs to.
    pub tenant: String,
    /// `https://<exchange host>/EWS/Exchange.asmx`.
    pub url: String,
    /// The service account, as `DOMAIN\user` or `user@domain`.
    pub username: String,
    /// Unset reads `exchange_ews/<tenant>/password` from the sealed store.
    #[serde(default)]
    pub password_file: Option<PathBuf>,
    /// PEM file with the CA that issued the Exchange certificate.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
}

fn yes() -> bool {
    true
}
fn login_url() -> String {
    "https://login.microsoftonline.com".into()
}
fn graph_url() -> String {
    "https://graph.microsoft.com".into()
}
fn token_url() -> String {
    "https://oauth2.googleapis.com".into()
}
fn gmail_url() -> String {
    "https://gmail.googleapis.com".into()
}
fn directory_url() -> String {
    "https://admin.googleapis.com".into()
}

impl Default for MailboxesConfig {
    fn default() -> Self {
        Self {
            removal: RemovalMode::default(),
            quarantine_folder: "Currawong Quarantine".into(),
            give_up_hours: 72,
            sync_hours: 6,
            m365: Vec::new(),
            google_workspace: Vec::new(),
            exchange_ews: Vec::new(),
        }
    }
}

/// Exchange Online's host names, in every cloud. EWS there is being switched
/// off and is gone from 1 April 2027.
const EXCHANGE_ONLINE: &[&str] = &[
    "office365.com",
    "office.com",
    "outlook.com",
    "onmicrosoft.com",
    "cloud.microsoft",
    "office365.us",
    "outlook.cn",
    "office.de",
];

/// Whether `host` belongs to Exchange Online and not to a customer's own
/// Exchange Server.
pub fn is_exchange_online(host: &str) -> bool {
    let host = normalise_domain(host);
    EXCHANGE_ONLINE
        .iter()
        .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
}

/// Refuse an EWS URL that is not an on-premises Exchange Server over HTTPS.
pub fn check_ews_url(url: &str) -> Result<Url, String> {
    let parsed = https_base(url)?;
    let host = parsed.host_str().unwrap_or_default();
    if is_exchange_online(host) {
        return Err(format!(
            "{host} is Exchange Online. EWS is only for on-premises Exchange Server mailboxes: \
             Microsoft is switching EWS off in Exchange Online and removes it on 1 April 2027. \
             Use [[mailboxes.m365]] (Microsoft Graph) for cloud mailboxes"
        ));
    }
    Ok(parsed)
}

// The errors leave the URL out: it may hold a password.
fn https_base(url: &str) -> Result<Url, String> {
    let parsed = Url::parse(url).map_err(|err| format!("the address is not a URL: {err}"))?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        return Err("the address must be an https URL".into());
    }
    if parsed.query().is_some()
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err("the address must not have a user name, password, query or fragment".into());
    }
    Ok(parsed)
}

/// Folders a mailbox already has. Moving mail to one of these would not take
/// it away from the user.
const BUILT_IN_FOLDERS: &[&str] = &[
    "inbox",
    "drafts",
    "sent items",
    "deleted items",
    "junk email",
    "outbox",
    "archive",
];

impl MailboxesConfig {
    pub(super) fn validate(&self, tenants: &[TenantConfig]) -> Result<(), ConfigError> {
        self.problem(tenants)
            .map_or(Ok(()), |text| Err(ConfigError::Invalid(text)))
    }

    fn problem(&self, tenants: &[TenantConfig]) -> Option<String> {
        let folder = self.quarantine_folder.trim();
        if folder.is_empty()
            || folder != self.quarantine_folder
            || folder.chars().count() > 200
            || folder
                .chars()
                .any(|c| c.is_control() || c == '/' || c == '\\')
        {
            return Some(
                "mailboxes.quarantine_folder must be a folder name of up to 200 characters, \
                 without slashes or surrounding spaces"
                    .into(),
            );
        }
        if BUILT_IN_FOLDERS.contains(&folder.to_lowercase().as_str()) {
            return Some(format!(
                "mailboxes.quarantine_folder {folder:?} is one of the user's own folders"
            ));
        }
        if !(1..=720).contains(&self.give_up_hours) {
            return Some("mailboxes.give_up_hours must be between 1 and 720".into());
        }
        if !(1..=168).contains(&self.sync_hours) {
            return Some("mailboxes.sync_hours must be between 1 and 168".into());
        }
        let cloud = self
            .m365
            .iter()
            .map(|c| ("m365", &c.tenant))
            .chain(
                self.google_workspace
                    .iter()
                    .map(|c| ("google_workspace", &c.tenant)),
            )
            .collect::<Vec<_>>();
        let on_prem = self
            .exchange_ews
            .iter()
            .map(|c| ("exchange_ews", &c.tenant));
        for (section, tenant) in cloud.iter().copied().chain(on_prem) {
            if !tenants.iter().any(|t| t.id == *tenant) {
                return Some(format!(
                    "mailboxes.{section}: tenant {tenant:?} is not in relay.tenants"
                ));
            }
        }
        // Each address must lead to one cloud platform.
        for (i, (_, tenant)) in cloud.iter().enumerate() {
            if cloud[..i].iter().any(|(_, other)| other == tenant) {
                return Some(format!(
                    "mailboxes: tenant {tenant:?} has more than one cloud platform; \
                     give each organisation its own relay.tenants entry"
                ));
            }
        }
        for (i, ews) in self.exchange_ews.iter().enumerate() {
            let tenant = &ews.tenant;
            if self.exchange_ews[..i].iter().any(|o| o.tenant == *tenant) {
                return Some(format!(
                    "mailboxes.exchange_ews: tenant {tenant:?} is listed twice"
                ));
            }
            if let Err(err) = check_ews_url(&ews.url) {
                return Some(format!("mailboxes.exchange_ews (tenant {tenant}): {err}"));
            }
            if ews.username.trim().is_empty() || ews.username.contains(':') {
                return Some(format!(
                    "mailboxes.exchange_ews (tenant {tenant}): username must be DOMAIN\\user or user@domain"
                ));
            }
        }
        for m365 in &self.m365 {
            let tenant = &m365.tenant;
            let plain = |id: &str| {
                !id.is_empty()
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
            };
            if !plain(&m365.directory_id) || !plain(&m365.client_id) {
                return Some(format!(
                    "mailboxes.m365 (tenant {tenant}): directory_id and client_id come from the \
                     app registration's overview page"
                ));
            }
        }
        for google in &self.google_workspace {
            if !google.admin_user.contains('@') {
                return Some(format!(
                    "mailboxes.google_workspace (tenant {}): admin_user must be an \
                     administrator's address",
                    google.tenant
                ));
            }
        }
        self.endpoints().iter().find_map(|endpoint| {
            let err = https_base(&endpoint.url).err()?;
            let (section, tenant) = (endpoint.section, &endpoint.tenant);
            Some(format!("mailboxes.{section} (tenant {tenant}): {err}"))
        })
    }

    fn endpoints(&self) -> Vec<Endpoint> {
        let mut out = Vec::new();
        let mut add = |section, tenant: &str, url: &str, why| {
            out.push(Endpoint {
                section,
                tenant: tenant.into(),
                url: url.into(),
                why,
            })
        };
        for c in &self.m365 {
            add("m365", &c.tenant, &c.login_url, Why::SignIn);
            add("m365", &c.tenant, &c.graph_url, Why::GlobalApi);
        }
        for c in &self.google_workspace {
            add("google_workspace", &c.tenant, &c.token_url, Why::SignIn);
            add("google_workspace", &c.tenant, &c.gmail_url, Why::GlobalApi);
            add(
                "google_workspace",
                &c.tenant,
                &c.directory_url,
                Why::GlobalApi,
            );
        }
        for c in &self.exchange_ews {
            add("exchange_ews", &c.tenant, &c.url, Why::OnPremises);
        }
        out
    }

    /// Every base URL the mailbox clients talk to.
    pub fn urls(&self) -> Vec<String> {
        self.endpoints().into_iter().map(|e| e.url).collect()
    }

    /// The residency check, with an error that says what to add. Graph and
    /// Google are global services, so they never match an Australian rule.
    pub fn check_residency(&self, guard: &ResidencyGuard) -> Result<(), ResidencyError> {
        for endpoint in self.endpoints() {
            let Endpoint {
                section,
                tenant,
                url,
                why,
            } = &endpoint;
            let parsed = Url::parse(url)
                .map_err(|err| ResidencyError::Invalid(format!("mailboxes.{section}: {err}")))?;
            let Err(ResidencyError::Denied(_)) = guard.check(&parsed) else {
                continue;
            };
            let host = parsed.host_str().unwrap_or_default();
            let reason = match why {
                Why::GlobalApi => {
                    "is a global service with no Australian address. The gateway sends it \
                     recipient addresses and Message-IDs, and reads names and addresses from it"
                }
                Why::SignIn => {
                    "is a global sign-in service. The gateway sends it the application's \
                     credentials and, for Google, the address of the mailbox it acts for"
                }
                Why::OnPremises => {
                    return Err(ResidencyError::Denied(format!(
                        "mailboxes.{section} (tenant {tenant}): {url} is not in the residency \
                         rules. Add \"{host}\" to residency.allowed_names; it must resolve to \
                         an address in residency.allowed_cidrs"
                    )))
                }
            };
            return Err(ResidencyError::Denied(format!(
                "mailboxes.{section} (tenant {tenant}): {host} {reason}. If your organisation \
                 accepts that, add this to the configuration:\n\n\
                 [[residency.overrides]]\n\
                 url = \"{url}\"\n\
                 reason = \"<why this is acceptable>\"\n\
                 approved_by = \"<who approved it>\"\n"
            )));
        }
        Ok(())
    }
}

struct Endpoint {
    section: &'static str,
    tenant: String,
    url: String,
    why: Why,
}

enum Why {
    GlobalApi,
    SignIn,
    OnPremises,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, ResidencyOverride};

    const M365: &str = "[[mailboxes.m365]]\ntenant = \"agency\"\n\
        directory_id = \"agency.example\"\nclient_id = \"11111111-2222\"\n";
    const GOOGLE: &str = "[[mailboxes.google_workspace]]\ntenant = \"agency\"\n\
        admin_user = \"admin@agency.example\"\n";

    fn ews(url: &str) -> String {
        format!(
            "[[mailboxes.exchange_ews]]\ntenant = \"agency\"\nurl = \"{url}\"\n\
             username = \"svc-currawong@agency.example\"\n"
        )
    }

    fn load(mailboxes: &str) -> Config {
        let relay = "[relay]\ndatabase = \"/tmp/relay.sqlite\"\n[[relay.tenants]]\n\
            id = \"agency\"\ndomains = [\"agency.example\"]\ntrusted_cidrs = []\n";
        toml::from_str(&format!("{relay}{mailboxes}")).unwrap()
    }

    fn error(mailboxes: &str) -> String {
        load(mailboxes).validate().unwrap_err().to_string()
    }

    #[test]
    fn nothing_is_configured_by_default() {
        let cfg = Config::default();
        assert!(cfg.mailboxes.urls().is_empty());
        assert_eq!(cfg.mailboxes.removal, RemovalMode::QuarantineFolder);
        cfg.validate().unwrap();
        assert!(toml::from_str::<Config>("[mailboxes]\nremovel = \"x\"\n").is_err());
    }

    #[test]
    fn an_ews_endpoint_on_exchange_online_is_refused() {
        for host in [
            "outlook.office365.com",
            "OUTLOOK.Office365.com.",
            "outlook.office.com",
            "agency.mail.protection.outlook.com",
            "partner.outlook.cn",
            "outlook.cloud.microsoft",
        ] {
            let err = error(&ews(&format!("https://{host}/EWS/Exchange.asmx")));
            assert!(
                err.contains("Exchange Online")
                    && err.contains("1 April 2027")
                    && err.contains("mailboxes.m365"),
                "{host}: {err}"
            );
        }
        // A customer's own host may contain the words.
        assert!(!is_exchange_online("outlook.agency.example"));
        assert!(!is_exchange_online("notoffice365.com"));
        let err = error(&ews("http://10.0.0.5/EWS/Exchange.asmx"));
        assert!(err.contains("https"), "{err}");
        load(&ews("https://10.0.0.5/EWS/Exchange.asmx"))
            .validate()
            .unwrap();
    }

    #[test]
    fn global_endpoints_need_an_override_and_the_error_says_which() {
        for (section, urls) in [
            (
                M365,
                &[
                    "https://login.microsoftonline.com",
                    "https://graph.microsoft.com",
                ][..],
            ),
            (
                GOOGLE,
                &[
                    "https://oauth2.googleapis.com",
                    "https://gmail.googleapis.com",
                    "https://admin.googleapis.com",
                ][..],
            ),
        ] {
            let mut cfg = load(section);
            for url in urls {
                let err = cfg.validate().unwrap_err().to_string();
                assert!(
                    err.contains(&format!("[[residency.overrides]]\nurl = \"{url}\""))
                        && err.contains("global")
                        && err.contains("tenant agency"),
                    "{err}"
                );
                cfg.residency.overrides.push(ResidencyOverride {
                    url: (*url).into(),
                    reason: "remediation".into(),
                    approved_by: "ciso".into(),
                });
            }
            cfg.validate().unwrap();
            // The signed report lists them.
            let guard = ResidencyGuard::from_config(&cfg.residency).unwrap();
            let report = guard.report("2026-12-24T00:00:00Z", &cfg);
            for url in urls {
                assert!(report
                    .endpoints
                    .iter()
                    .any(|e| e.url == *url && e.decision == "allowed"));
            }
        }
        let err = error(&ews("https://mail.agency.example/EWS/Exchange.asmx"));
        assert!(
            err.contains("\"mail.agency.example\" to residency.allowed_names"),
            "{err}"
        );
    }

    #[test]
    fn mistakes_are_named() {
        for (text, needle) in [
            (M365.replace("\"agency\"", "\"other\""), "relay.tenants"),
            (format!("{M365}{GOOGLE}"), "more than one cloud platform"),
            (M365.replace("agency.example", "a/b"), "directory_id"),
            (
                GOOGLE.replace("admin@agency.example", "admin"),
                "admin_user",
            ),
            (
                "[mailboxes]\nquarantine_folder = \"Inbox\"\n".into(),
                "user's own folders",
            ),
            ("[mailboxes]\ngive_up_hours = 0\n".into(), "give_up_hours"),
            (
                format!("{M365}graph_url = \"http://graph.test\"\n"),
                "https",
            ),
        ] {
            let err = error(&text);
            assert!(err.contains(needle), "{needle}: {err}");
        }
    }
}
