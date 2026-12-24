//! `[[feeds]]`: threat intelligence downloads. See
//! `docs/integrations/threat-feeds.md`.
use super::{ConfigError, ResidencyConfig};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::IpAddr, path::PathBuf};
use url::{Host, Url};

/// Stands for the token in `url`, for publishers that want the key in the
/// path. The configuration and the logs only ever show the placeholder.
pub const TOKEN_PLACEHOLDER: &str = "{token}";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FeedKind {
    /// A TAXII 2.1 collection of STIX indicators, such as ACSC CTIS.
    #[default]
    Taxii,
    /// One domain, URL, address or SHA-256 per line.
    Plain,
    /// The same, taken from one column of a CSV file.
    Csv,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FeedConfig {
    /// Shown on scan reports, in metrics and in policy flags.
    pub name: String,
    pub kind: FeedKind,
    /// The file to download. For TAXII, a collection's objects endpoint
    /// (`.../collections/<id>/objects/`), or the API root when `collection`
    /// is set.
    pub url: String,
    pub collection: Option<String>,
    /// CSV column holding the indicator, counted from 1.
    pub column: usize,
    /// HTTP basic authentication, with `password_file`.
    pub username: Option<String>,
    pub password_file: Option<PathBuf>,
    /// Sent as a bearer token, or put in place of `{token}` in `url`.
    pub token_file: Option<PathBuf>,
    /// PEM client certificate chain and key. Can be combined with a password
    /// or a token.
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    /// PEM bundle for a private CA. Public roots are always trusted.
    pub ca_file: Option<PathBuf>,
    pub interval_minutes: u64,
    /// How long an indicator without its own expiry is used after it was
    /// last imported.
    pub lifetime_days: u64,
    /// 0 to 100. Given to indicators that do not state a confidence.
    pub confidence: u8,
    /// Indicators below this confidence are not imported.
    pub min_confidence: u8,
    /// Connections from an address listed at or above this are refused.
    /// Weaker matches only go on the scan report.
    pub reject_confidence: u8,
    pub max_entries: usize,
    /// Per response. A TAXII collection arrives in many.
    pub max_download_bytes: u64,
}

impl Default for FeedConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: FeedKind::default(),
            url: String::new(),
            collection: None,
            column: 1,
            username: None,
            password_file: None,
            token_file: None,
            client_cert: None,
            client_key: None,
            ca_file: None,
            interval_minutes: 60,
            lifetime_days: 30,
            confidence: 50,
            min_confidence: 30,
            reject_confidence: 80,
            max_entries: 200_000,
            max_download_bytes: 64 * 1024 * 1024,
        }
    }
}

impl FeedConfig {
    /// The URL to request, with the collection path and `token` filled in.
    pub fn request_url(&self, token: Option<&str>) -> Result<Url, String> {
        let mut text = self.url.clone();
        if text.contains(TOKEN_PLACEHOLDER) {
            let token = token.ok_or("url has {token} but token_file is not set")?;
            let plain = |b: u8| b.is_ascii_alphanumeric() || b"-._~".contains(&b);
            if token.is_empty() || !token.bytes().all(plain) {
                return Err("the token cannot be used in a URL".into());
            }
            text = text.replace(TOKEN_PLACEHOLDER, token);
        }
        if let Some(id) = &self.collection {
            text = format!("{}/collections/{id}/objects/", text.trim_end_matches('/'));
        }
        // The text may hold the token, so it is not in the error.
        Url::parse(&text).map_err(|err| format!("url is not valid: {err}"))
    }

    fn validate(&self, residency: &ResidencyConfig) -> Result<(), String> {
        let url = self.request_url(self.token_file.as_ref().map(|_| "token"))?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err("url must not hold a user name or password".into());
        }
        match url.scheme() {
            "https" => {}
            "http" if on_premises(&url, residency) => {}
            "http" => {
                return Err("url must be https: plain http is only for an address in \
                     residency.allowed_cidrs or a name in residency.allowed_names"
                    .into())
            }
            _ => return Err("url must be an https URL".into()),
        }
        match (&self.kind, &self.collection) {
            (FeedKind::Taxii, Some(id)) => {
                let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_".contains(&b);
                if id.is_empty() || !id.bytes().all(plain) {
                    return Err("collection must be a TAXII collection id".into());
                }
            }
            (FeedKind::Taxii, None) => {
                if !url.path().trim_end_matches('/').ends_with("/objects") {
                    return Err("url must end in /collections/<id>/objects/, \
                                or be the API root with collection set"
                        .into());
                }
            }
            (_, Some(_)) => return Err("collection is only for kind = \"taxii\"".into()),
            (_, None) => {}
        }
        if self.column == 0 {
            return Err("column is counted from 1".into());
        }
        if self.username.is_some() != self.password_file.is_some() {
            return Err("username and password_file go together".into());
        }
        if self.username.is_some()
            && self.token_file.is_some()
            && !self.url.contains(TOKEN_PLACEHOLDER)
        {
            return Err("set username and password_file, or token_file, not both".into());
        }
        if self.client_cert.is_some() != self.client_key.is_some() {
            return Err("client_cert and client_key go together".into());
        }
        if !(5..=10_080).contains(&self.interval_minutes) {
            return Err("interval_minutes must be 5 to 10080 (a week)".into());
        }
        if !(1..=3650).contains(&self.lifetime_days) {
            return Err("lifetime_days must be 1 to 3650".into());
        }
        if self.confidence > 100 || self.min_confidence > 100 {
            return Err("confidence and min_confidence must be 0 to 100".into());
        }
        // Entries in a list have no confidence of their own.
        if self.kind != FeedKind::Taxii && self.confidence < self.min_confidence {
            return Err("confidence is below min_confidence, so nothing would be used".into());
        }
        if !(1..=100).contains(&self.reject_confidence) {
            return Err("reject_confidence must be 1 to 100".into());
        }
        if !(1..=2_000_000).contains(&self.max_entries) {
            return Err("max_entries must be 1 to 2000000".into());
        }
        if !(1024..=1 << 30).contains(&self.max_download_bytes) {
            return Err("max_download_bytes must be 1 KiB to 1 GiB".into());
        }
        Ok(())
    }
}

/// An address in `allowed_cidrs`, or a name in `allowed_names`. The importer
/// also checks what such a name resolves to.
fn on_premises(url: &Url, residency: &ResidencyConfig) -> bool {
    let ip: IpAddr = match url.host() {
        Some(Host::Ipv4(ip)) => ip.into(),
        Some(Host::Ipv6(ip)) => ip.into(),
        Some(Host::Domain(name)) => {
            return residency
                .allowed_names
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(name))
        }
        None => return false,
    };
    residency
        .allowed_cidrs
        .iter()
        .filter_map(|cidr| cidr.parse::<IpNet>().ok())
        .any(|net| net.contains(&ip))
}

pub(super) fn validate(
    feeds: &[FeedConfig],
    residency: &ResidencyConfig,
) -> Result<(), ConfigError> {
    let mut names = BTreeSet::new();
    for feed in feeds {
        let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        if !(1..=40).contains(&feed.name.len()) || !feed.name.bytes().all(plain) {
            return Err(ConfigError::Invalid(format!(
                "feeds: name {:?} must be 1 to 40 of a-z, 0-9 and '-'",
                feed.name
            )));
        }
        if !names.insert(&feed.name) {
            return Err(ConfigError::Invalid(format!(
                "feeds: two feeds are named {:?}",
                feed.name
            )));
        }
        feed.validate(residency)
            .map_err(|err| ConfigError::Invalid(format!("feed {}: {err}", feed.name)))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(toml: &str) -> Result<FeedConfig, String> {
        let feed: FeedConfig = toml::from_str(toml).map_err(|err| err.to_string())?;
        validate(std::slice::from_ref(&feed), &ResidencyConfig::default())
            .map_err(|err| err.to_string())?;
        Ok(feed)
    }

    #[test]
    fn feeds_accept_the_documented_forms() {
        let objects = "https://taxii.example/api/collections/91a7b528/objects/";
        let direct = feed(&format!("name = \"ctis\"\nurl = \"{objects}\"")).unwrap();
        assert_eq!(direct.request_url(None).unwrap().as_str(), objects);
        let root = feed(
            "name = \"ctis\"\nurl = \"https://taxii.example/api/\"\ncollection = \"91a7b528\"\n\
             username = \"u\"\npassword_file = \"/p\"\nclient_cert = \"/c\"\nclient_key = \"/k\"",
        )
        .unwrap();
        assert_eq!(root.request_url(None).unwrap().as_str(), objects);
        let keyed = feed(
            "name = \"urlhaus\"\nkind = \"csv\"\ncolumn = 3\n\
             url = \"https://feeds.example/{token}/recent.csv\"\ntoken_file = \"/t\"",
        )
        .unwrap();
        assert_eq!(
            keyed.request_url(Some("abc123")).unwrap().path(),
            "/abc123/recent.csv"
        );
        assert!(keyed.request_url(Some("../x")).is_err());
        feed("name = \"local\"\nkind = \"plain\"\nurl = \"http://10.1.2.3/list.txt\"").unwrap();
    }

    #[test]
    fn feeds_refuse_unsafe_or_incomplete_settings() {
        let list = "name = \"a\"\nkind = \"plain\"\nurl = \"https://x.example/l\"\n";
        for (toml, needle) in [
            (
                "url = \"https://x.example/l\"\nkind = \"plain\"".to_string(),
                "name",
            ),
            (
                "name = \"A b\"\nurl = \"https://x.example/l\"".into(),
                "name",
            ),
            ("name = \"a\"\nkind = \"plain\"".into(), "url is not valid"),
            (
                "name = \"a\"\nkind = \"plain\"\nurl = \"http://x.example/l\"".into(),
                "must be https",
            ),
            (
                "name = \"a\"\nkind = \"plain\"\nurl = \"http://203.0.113.5/l\"".into(),
                "must be https",
            ),
            (
                "name = \"a\"\nkind = \"plain\"\nurl = \"ftp://x.example/l\"".into(),
                "https",
            ),
            (
                "name = \"a\"\nkind = \"plain\"\nurl = \"https://u:p@x.example/l\"".into(),
                "user name",
            ),
            (
                "name = \"a\"\nkind = \"plain\"\nurl = \"https://x.example/{token}\"".into(),
                "token_file",
            ),
            (
                "name = \"a\"\nurl = \"https://x.example/api/\"".into(),
                "/objects/",
            ),
            (format!("{list}collection = \"c\""), "collection"),
            (format!("{list}username = \"u\""), "password_file"),
            (format!("{list}client_cert = \"/c\""), "client_key"),
            (format!("{list}interval_minutes = 1"), "interval_minutes"),
            (format!("{list}lifetime_days = 0"), "lifetime_days"),
            (format!("{list}confidence = 101"), "confidence"),
            (format!("{list}confidence = 29"), "min_confidence"),
            (format!("{list}reject_confidence = 0"), "reject_confidence"),
            (format!("{list}max_entries = 0"), "max_entries"),
            (
                format!("{list}max_download_bytes = 1"),
                "max_download_bytes",
            ),
            (format!("{list}colunm = 2"), "colunm"),
        ] {
            let err = feed(&toml).unwrap_err();
            assert!(err.contains(needle), "{toml}: {err}");
        }
        let twice = [feed(list).unwrap(), feed(list).unwrap()];
        assert!(validate(&twice, &ResidencyConfig::default()).is_err());
    }

    #[test]
    fn feeds_plain_http_needs_a_listed_on_premises_name() {
        let feed: FeedConfig =
            toml::from_str("name = \"a\"\nkind = \"plain\"\nurl = \"http://misp.corp.example/l\"")
                .unwrap();
        let mut residency = ResidencyConfig::default();
        assert!(validate(std::slice::from_ref(&feed), &residency).is_err());
        residency.allowed_names = vec!["misp.corp.example".into()];
        validate(std::slice::from_ref(&feed), &residency).unwrap();
    }
}
