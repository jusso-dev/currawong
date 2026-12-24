//! Indicators in the form lookups use, and the guard that refuses the ones a
//! mistaken or poisoned feed could use to block ordinary mail.
use currawong_core::{config::Config, net::is_public, IndicatorKind};
use std::net::IpAddr;
use url::{Host, Url};

/// Longer URLs are not stored. The parser worker cuts links at this length.
const MAX_URL: usize = 2048;

/// SHA-256 of nothing. Every empty attachment has it.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Everyone links to these, and one owner runs every subdomain. A bare
/// domain here is a mistake; a full URL can still be listed.
const COMMON_DOMAINS: &[&str] = &[
    "adobe.com",
    "amazon.com",
    "amazon.com.au",
    "anz.com",
    "anz.com.au",
    "apple.com",
    "ato.gov.au",
    "auspost.com.au",
    "bing.com",
    "commbank.com.au",
    "cyber.gov.au",
    "docusign.com",
    "docusign.net",
    "dropbox.com",
    "facebook.com",
    "github.com",
    "google.com",
    "google.com.au",
    "gstatic.com",
    "icloud.com",
    "instagram.com",
    "linkedin.com",
    "live.com",
    "microsoft.com",
    "microsoftonline.com",
    "msn.com",
    "my.gov.au",
    "nab.com.au",
    "office.com",
    "office.net",
    "office365.com",
    "onedrive.com",
    "outlook.com",
    "paypal.com",
    "servicesaustralia.gov.au",
    "twitter.com",
    "westpac.com.au",
    "whatsapp.com",
    "wikipedia.org",
    "x.com",
    "youtu.be",
    "youtube.com",
    "zoom.us",
];

/// Customers of these get their own subdomain, so `bad.sharepoint.com` is a
/// useful indicator and `sharepoint.com` is not.
const SHARED_HOSTS: &[&str] = &[
    "aka.ms",
    "amazonaws.com",
    "atlassian.net",
    "azureedge.net",
    "bit.ly",
    "cloudflare.com",
    "gitlab.com",
    "googleapis.com",
    "googleusercontent.com",
    "hubspot.com",
    "list-manage.com",
    "mailchimp.com",
    "myshopify.com",
    "salesforce.com",
    "sendgrid.net",
    "sharepoint.com",
    "squarespace.com",
    "storage.googleapis.com",
    "t.co",
    "tinyurl.com",
    "weebly.com",
    "windows.net",
    "wix.com",
    "wixsite.com",
    "wordpress.com",
    "zendesk.com",
];

/// Names that only mean something on the local network.
const LOCAL_SUFFIXES: &[&str] = &["localhost", "local", "internal", "home.arpa"];

/// A normalised value: a lower-case ASCII domain, a URL without its scheme,
/// an address or a lower-case hex SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Indicator {
    pub kind: IndicatorKind,
    pub value: String,
}

impl Indicator {
    /// A domain, which also covers its subdomains. `*.` in front is accepted
    /// and changes nothing.
    pub fn domain(text: &str) -> Option<Self> {
        let text = text.trim().trim_end_matches('.');
        match Host::parse(text.strip_prefix("*.").unwrap_or(text)).ok()? {
            Host::Domain(name) if !name.is_empty() && name.len() <= 253 => Some(Self {
                kind: IndicatorKind::Domain,
                value: name.to_ascii_lowercase(),
            }),
            _ => None,
        }
    }

    pub fn url(text: &str) -> Option<Self> {
        let url = Url::parse(text.trim()).ok()?;
        Some(Self {
            kind: IndicatorKind::Url,
            value: url_key(&url)?,
        })
    }

    /// One address. Networks are not supported, except a /32 or /128.
    pub fn address(text: &str) -> Option<Self> {
        let text = text.trim();
        let (text, bits) = match text.split_once('/') {
            Some((ip, bits)) => (ip, Some(bits)),
            None => (text, None),
        };
        let ip: IpAddr = text.parse().ok()?;
        if bits.is_some_and(|bits| bits != if ip.is_ipv4() { "32" } else { "128" }) {
            return None;
        }
        let ip = ip.to_canonical();
        Some(Self {
            kind: if ip.is_ipv4() {
                IndicatorKind::Ipv4
            } else {
                IndicatorKind::Ipv6
            },
            value: ip.to_string(),
        })
    }

    pub fn sha256(text: &str) -> Option<Self> {
        let text = text.trim();
        (text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())).then(|| Self {
            kind: IndicatorKind::Sha256,
            value: text.to_ascii_lowercase(),
        })
    }

    /// For lists that do not say what each entry is.
    pub fn detect(text: &str) -> Option<Self> {
        if text.contains("://") {
            return Self::url(text);
        }
        Self::address(text)
            .or_else(|| Self::sha256(text))
            .or_else(|| Self::domain(text))
    }
}

/// `host[:port]/path[?query]`. The scheme, user information and fragment do
/// not change where a link leads, so they are left out.
pub(super) fn url_key(url: &Url) -> Option<String> {
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let mut key = url.host_str()?.trim_end_matches('.').to_string();
    if let Some(port) = url.port() {
        key.push_str(&format!(":{port}"));
    }
    key.push_str(url.path());
    if let Some(query) = url.query() {
        key.push('?');
        key.push_str(query);
    }
    (key.len() <= MAX_URL).then_some(key)
}

/// `host` is `domain` or below it.
fn within(host: &str, domain: &str) -> bool {
    host.strip_suffix(domain)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// Why an indicator is not used although it is well formed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// It would match one of the gateway's own domains.
    OwnDomain,
    /// A private, reserved or local address or name.
    NotPublic,
    /// `com.au`, `github.io`: everything under it would match.
    PublicSuffix,
    CommonHost,
    EmptyFile,
}

/// Decides which indicators may be used on this gateway.
#[derive(Debug, Clone, Default)]
pub struct Guard {
    own: Vec<String>,
}

impl Guard {
    /// Protects every domain in the configuration that is the operator's:
    /// accepted, routed and tenant domains, the gateway's own name and the
    /// hosts of the links it writes into mail.
    pub fn from_config(cfg: &Config) -> Self {
        let links = [
            cfg.url_rewrite.base_url.as_str(),
            cfg.encrypt.portal.base_url.as_str(),
            cfg.quarantine.link_base_url.as_str(),
        ];
        let hosts = links.into_iter().filter_map(|link| {
            let url = Url::parse(link).ok()?;
            Some(url.host_str()?.to_string())
        });
        let live = cfg.live();
        let tenants = live.tenants().into_iter().flat_map(|t| t.domains);
        Self::new(
            cfg.domains
                .accept
                .iter()
                .chain([&cfg.gateway.hostname])
                .cloned()
                .chain(live.routes().into_iter().map(|route| route.domain))
                .chain(tenants)
                .chain(hosts),
        )
    }

    pub fn new(own: impl IntoIterator<Item = String>) -> Self {
        let mut own: Vec<String> = own
            .into_iter()
            .filter_map(|domain| Indicator::domain(&domain).map(|found| found.value))
            .collect();
        own.sort();
        own.dedup();
        Self { own }
    }

    pub fn check(&self, indicator: &Indicator) -> Result<(), Refused> {
        let value = indicator.value.as_str();
        match indicator.kind {
            IndicatorKind::Sha256 if value == EMPTY_SHA256 => Err(Refused::EmptyFile),
            IndicatorKind::Sha256 => Ok(()),
            IndicatorKind::Ipv4 | IndicatorKind::Ipv6 => match value.parse() {
                Ok(ip) if is_public(ip) => Ok(()),
                _ => Err(Refused::NotPublic),
            },
            IndicatorKind::Domain => {
                // Subdomains match too, so a parent of our domain is as bad.
                if self.own.iter().any(|own| within(own, value)) {
                    return Err(Refused::OwnDomain);
                }
                self.check_name(value)?;
                whole_host(value)
            }
            IndicatorKind::Url => {
                let url = Url::parse(&format!("http://{value}")).map_err(|_| Refused::NotPublic)?;
                match url.host() {
                    Some(Host::Ipv4(ip)) if is_public(ip.into()) => Ok(()),
                    Some(Host::Ipv6(ip)) if is_public(ip.into()) => Ok(()),
                    Some(Host::Domain(host)) => {
                        self.check_name(host)?;
                        // The front page of a common site is no more
                        // specific than its domain.
                        if url.path() == "/" && url.query().is_none() {
                            whole_host(host)?;
                        }
                        Ok(())
                    }
                    _ => Err(Refused::NotPublic),
                }
            }
        }
    }

    /// Checks that hold for a name however specific the indicator is.
    fn check_name(&self, name: &str) -> Result<(), Refused> {
        if self.own.iter().any(|own| within(name, own)) {
            return Err(Refused::OwnDomain);
        }
        if LOCAL_SUFFIXES.iter().any(|local| within(name, local)) || !name.contains('.') {
            return Err(Refused::NotPublic);
        }
        Ok(())
    }
}

/// Refuses names too widely used to stand for one threat.
fn whole_host(name: &str) -> Result<(), Refused> {
    if psl::suffix_str(name) == Some(name) {
        return Err(Refused::PublicSuffix);
    }
    let bare = name.strip_prefix("www.").unwrap_or(name);
    if COMMON_DOMAINS.iter().any(|common| within(name, common)) || SHARED_HOSTS.contains(&bare) {
        return Err(Refused::CommonHost);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard() -> Guard {
        Guard::new(["Agency.example.".into(), "mail.corp.example".into()])
    }

    fn verdict(text: &str) -> Result<(), Refused> {
        let indicator = Indicator::detect(text).unwrap_or_else(|| panic!("{text} not parsed"));
        guard().check(&indicator)
    }

    #[test]
    fn feeds_indicators_are_normalised() {
        for (text, kind, value) in [
            ("EVIL.Example.", IndicatorKind::Domain, "evil.example"),
            ("*.evil.example", IndicatorKind::Domain, "evil.example"),
            (
                "bücher.example",
                IndicatorKind::Domain,
                "xn--bcher-kva.example",
            ),
            (
                "HTTPS://user:pw@Evil.example:443/Login?a=B#frag",
                IndicatorKind::Url,
                "evil.example/Login?a=B",
            ),
            (
                "http://evil.example:8080",
                IndicatorKind::Url,
                "evil.example:8080/",
            ),
            ("203.0.113.9/32", IndicatorKind::Ipv4, "203.0.113.9"),
            ("::ffff:203.0.113.9", IndicatorKind::Ipv4, "203.0.113.9"),
            ("2001:DB8::1", IndicatorKind::Ipv6, "2001:db8::1"),
        ] {
            let found = Indicator::detect(text).unwrap();
            assert_eq!((found.kind, found.value.as_str()), (kind, value), "{text}");
        }
        let hash = "AB".repeat(32);
        assert_eq!(
            Indicator::detect(&hash).unwrap().value,
            hash.to_ascii_lowercase()
        );
        for text in [
            "",
            "203.0.113.0/24",
            "ftp://evil.example/x",
            "evil.example/path",
            "evil example",
            "https://[bad",
        ] {
            assert_eq!(Indicator::detect(text), None, "{text}");
        }
    }

    #[test]
    fn feeds_refuse_indicators_that_would_block_ordinary_mail() {
        use Refused::*;
        for (text, expected) in [
            ("agency.example", OwnDomain),
            ("portal.agency.example", OwnDomain),
            ("https://www.agency.example/news", OwnDomain),
            // Subdomains match, so the parent of our domain covers us.
            ("corp.example", OwnDomain),
            ("10.1.2.3", NotPublic),
            ("127.0.0.1", NotPublic),
            ("0.0.0.0", NotPublic),
            ("169.254.169.254", NotPublic),
            ("::1", NotPublic),
            ("fe80::1", NotPublic),
            ("http://192.168.0.1/x", NotPublic),
            ("localhost", NotPublic),
            ("http://localhost:8080/x", NotPublic),
            ("db.internal", NotPublic),
            ("intranet", NotPublic),
            ("com.au", PublicSuffix),
            ("github.io", PublicSuffix),
            ("https://github.io/", PublicSuffix),
            ("google.com", CommonHost),
            ("docs.google.com", CommonHost),
            ("www.sharepoint.com", CommonHost),
            ("https://www.microsoft.com", CommonHost),
            (EMPTY_SHA256, EmptyFile),
        ] {
            assert_eq!(verdict(text), Err(expected), "{text}");
        }
        for text in [
            "evil.example",
            "notagency.example",
            "evil.github.io",
            "evil.sharepoint.com",
            "https://docs.google.com/forms/d/e/abc/viewform",
            "https://corp.example/phish",
            "203.0.113.9",
            "http://203.0.113.9/",
            "2001:db8::1",
        ] {
            assert_eq!(verdict(text), Ok(()), "{text}");
        }
    }

    #[test]
    fn feeds_guard_covers_every_domain_in_the_configuration() {
        let mut cfg = Config::default();
        cfg.domains.accept = vec!["accepted.example".into()];
        cfg.gateway.hostname = "mx.gateway.example".into();
        cfg.url_rewrite.base_url = "https://links.click.example".into();
        cfg.relay.tenants = vec![currawong_core::config::TenantConfig {
            id: "t".into(),
            domains: vec!["tenant.example".into()],
            trusted_cidrs: Vec::new(),
            ..Default::default()
        }];
        let guard = Guard::from_config(&cfg);
        for own in [
            "accepted.example",
            "mx.gateway.example",
            "links.click.example",
            "tenant.example",
        ] {
            let indicator = Indicator::domain(own).unwrap();
            assert_eq!(guard.check(&indicator), Err(Refused::OwnDomain), "{own}");
        }
    }
}
