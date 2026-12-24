//! `[admin]`: the admin API and web UI.
use super::ConfigError;
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AdminConfig {
    pub enabled: bool,
    pub listen: String,
    /// Serve HTTPS with the gateway's own certificate (`tls.cert` or ACME).
    /// Turn off only behind a TLS proxy on the same host: the session cookie
    /// is only ever sent over HTTPS.
    pub tls: bool,
    /// Public `https://` address of the UI. Forms from anywhere else are
    /// refused, and single sign-on returns here.
    pub base_url: String,
    /// Signed out after this long without a request.
    pub session_idle_minutes: u32,
    /// Signed out after this long whatever happens.
    pub session_max_hours: u32,
    /// Proxies whose `X-Forwarded-For` names the client.
    pub trusted_proxies: Vec<String>,
    /// Single sign-on providers, besides passwords with an authenticator.
    pub oidc: Vec<OidcConfig>,
}

/// An OpenID Connect provider such as Microsoft Entra ID or Google.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// In the callback address: `<base_url>/login/sso/<id>/callback`.
    pub id: String,
    /// On the sign-in button.
    pub name: String,
    /// Exactly as the provider states it, for example
    /// `https://login.microsoftonline.com/<tenant id>/v2.0`.
    pub issuer: String,
    pub client_id: String,
    pub client_secret_file: PathBuf,
    /// PEM bundle for a provider with a private CA.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// Accept the provider's word for an address it does not mark as
    /// verified. Entra ID never marks them. Safe only for a directory your
    /// own organisation controls.
    #[serde(default)]
    pub trust_email: bool,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "127.0.0.1:8443".into(),
            tls: true,
            base_url: String::new(),
            session_idle_minutes: 30,
            session_max_hours: 12,
            trusted_proxies: Vec::new(),
            oidc: Vec::new(),
        }
    }
}

impl AdminConfig {
    /// `has_cert`: the gateway has a certificate to serve.
    pub(super) fn validate(&self, has_cert: bool) -> Result<(), ConfigError> {
        if !self.enabled {
            return Ok(());
        }
        let bad = |text: String| Err(ConfigError::Invalid(format!("admin.{text}")));
        let Ok(listen) = self.listen.parse::<SocketAddr>() else {
            return bad(format!("listen '{}' is not a socket address", self.listen));
        };
        let base = url::Url::parse(&self.base_url).ok();
        if !base.is_some_and(|url| {
            url.scheme() == "https" && url.path() == "/" && url.query().is_none()
        }) {
            return bad("base_url must be an https:// address with no path".into());
        }
        if self.tls && !has_cert {
            return bad("tls needs tls.cert and tls.key, or tls.acme".into());
        }
        if !self.tls && !listen.ip().is_loopback() {
            return bad(
                "tls is off, so listen must be a loopback address with a TLS proxy in front".into(),
            );
        }
        if !(1..=1440).contains(&self.session_idle_minutes)
            || !(1..=168).contains(&self.session_max_hours)
        {
            return bad(
                "session_idle_minutes must be 1 to 1440 and session_max_hours 1 to 168".into(),
            );
        }
        for net in &self.trusted_proxies {
            if net.parse::<ipnet::IpNet>().is_err() {
                return bad(format!("trusted_proxies entry '{net}' is not a CIDR"));
            }
        }
        for (at, provider) in self.oidc.iter().enumerate() {
            let id = &provider.id;
            let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
            if id.is_empty() || !id.bytes().all(plain) {
                return bad(format!(
                    "oidc id {id:?} must be lower-case letters, digits and hyphens"
                ));
            }
            if self.oidc[..at].iter().any(|other| other.id == *id) {
                return bad(format!("oidc id {id:?} is used twice"));
            }
            let issuer = url::Url::parse(&provider.issuer).ok();
            if !issuer.as_ref().is_some_and(|url| url.scheme() == "https") {
                return bad(format!("oidc {id}: issuer must be an https:// URL"));
            }
            // These accept accounts from any organisation, whose
            // administrators can put any address on them.
            let shared = ["common", "organizations", "consumers"];
            if issuer.is_some_and(|url| {
                url.host_str() == Some("login.microsoftonline.com")
                    && url
                        .path_segments()
                        .and_then(|mut path| path.next())
                        .is_some_and(|first| shared.contains(&first))
            }) {
                return bad(format!(
                    "oidc {id}: name your own directory in issuer, not common, organizations or consumers"
                ));
            }
            if provider.client_id.trim().is_empty() || provider.name.trim().is_empty() {
                return bad(format!("oidc {id}: name and client_id are required"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> AdminConfig {
        AdminConfig {
            enabled: true,
            base_url: "https://admin.example.com.au".into(),
            oidc: vec![OidcConfig {
                id: "entra".into(),
                name: "Microsoft".into(),
                issuer:
                    "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0"
                        .into(),
                client_id: "app".into(),
                client_secret_file: "/etc/currawong/entra.secret".into(),
                ca_file: None,
                trust_email: true,
            }],
            ..AdminConfig::default()
        }
    }

    #[test]
    fn unsafe_admin_settings_are_refused() {
        assert!(
            AdminConfig::default().validate(false).is_ok(),
            "off by default"
        );
        assert!(valid().validate(true).is_ok());
        assert!(valid().validate(false).is_err(), "no certificate");
        type Break = (&'static str, fn(&mut AdminConfig));
        let broken: [Break; 7] = [
            ("base_url", |a| {
                a.base_url = "http://admin.example.com.au".into()
            }),
            ("base_url", |a| {
                a.base_url = "https://example.com.au/admin".into()
            }),
            ("loopback", |a| {
                a.tls = false;
                a.listen = "0.0.0.0:8443".into();
            }),
            ("session_max_hours", |a| a.session_max_hours = 0),
            ("trusted_proxies", |a| {
                a.trusted_proxies = vec!["proxy".into()]
            }),
            ("your own directory", |a| {
                a.oidc[0].issuer = "https://login.microsoftonline.com/common/v2.0".into()
            }),
            ("used twice", |a| a.oidc.push(a.oidc[0].clone())),
        ];
        for (word, change) in broken {
            let mut admin = valid();
            change(&mut admin);
            let err = admin.validate(true).unwrap_err().to_string();
            assert!(err.contains(word), "{word}: {err}");
        }
    }
}
