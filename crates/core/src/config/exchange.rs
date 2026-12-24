//! Exchange on-premises settings beside the route itself: the Edge Transport
//! placement, certificate pins, health checks and recipient callout.
use super::{is_hop, Config, ConfigError, MailboxPlatform};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

/// The route's mail goes to Exchange Edge Transport servers in the DMZ, which
/// pass it on to the Mailbox servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeConfig {
    /// `host` or `host:port`, used in turn like `mailbox_hosts`.
    pub edge_hosts: Vec<String>,
}

impl EdgeConfig {
    pub(super) fn check(&self) -> Result<(), String> {
        if self.edge_hosts.is_empty() {
            return Err("exchange_edge needs at least one edge_hosts entry".into());
        }
        match self.edge_hosts.iter().find(|host| !is_hop(host)) {
            Some(bad) => Err(format!(
                "edge_hosts entry {bad:?} must be host or host:port"
            )),
            None => Ok(()),
        }
    }
}

/// What a pin's digest covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PinKind {
    /// The whole certificate: a renewal needs a new pin.
    Certificate,
    /// Its public key (SubjectPublicKeyInfo): a renewal that keeps the key
    /// keeps the pin.
    PublicKey,
}

/// A SHA-256 pin, written `cert-sha256:<hex>` or `spki-sha256:<hex>`. Colons
/// between the bytes, as OpenSSL prints them, are accepted.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CertPin {
    pub kind: PinKind,
    pub sha256: [u8; 32],
}

impl FromStr for CertPin {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let bad = || {
            format!(
                "tls_pins entry {text:?} must be cert-sha256: or spki-sha256: followed by 64 hex digits"
            )
        };
        let (kind, digest) = text.trim().split_once(':').ok_or_else(bad)?;
        let kind = match kind.to_ascii_lowercase().as_str() {
            "cert-sha256" => PinKind::Certificate,
            "spki-sha256" => PinKind::PublicKey,
            _ => return Err(bad()),
        };
        let mut sha256 = [0; 32];
        hex::decode_to_slice(digest.replace(':', ""), &mut sha256).map_err(|_| bad())?;
        Ok(Self { kind, sha256 })
    }
}

impl TryFrom<String> for CertPin {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        text.parse()
    }
}

impl fmt::Display for CertPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.kind {
            PinKind::Certificate => "cert",
            PinKind::PublicKey => "spki",
        };
        write!(f, "{kind}-sha256:{}", hex::encode(self.sha256))
    }
}

impl From<CertPin> for String {
    fn from(pin: CertPin) -> Self {
        pin.to_string()
    }
}

/// `[exchange]`: applies to every `exchange_onprem` route.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ExchangeConfig {
    pub health: ExchangeHealthConfig,
    pub callout: ExchangeCalloutConfig,
}

/// Probes of each Exchange server, and an alert when a tenant's mail stops.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ExchangeHealthConfig {
    pub enabled: bool,
    pub interval_secs: u64,
    /// Fail `/readyz` while an Exchange server fails its probe. Off, because
    /// one customer's outage would take the gateway out of a load balancer
    /// for every other customer; the body and metrics report it regardless.
    pub fail_readiness: bool,
    /// Alert when a tenant that has had mail gets none for this many minutes
    /// of business hours. 0 turns the alert off.
    pub flow_window_mins: u64,
    /// Business hours, Monday to Friday, on the clock in Sydney.
    pub business_start_hour: u8,
    pub business_end_hour: u8,
}

impl Default for ExchangeHealthConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 300,
            fail_readiness: false,
            flow_window_mins: 120,
            business_start_hour: 8,
            business_end_hour: 18,
        }
    }
}

/// Asking the next hop whether a recipient exists, for organisations that
/// give Currawong no recipient list.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ExchangeCalloutConfig {
    /// Domains to verify this way. Empty turns callout off. Each needs an
    /// `exchange_onprem` route.
    pub domains: Vec<String>,
    /// How long an address the server accepted is remembered.
    pub cache_secs: u64,
    /// How long a refused address is remembered. Shorter: a stale refusal
    /// bounces mail to a new mailbox, a stale acceptance only costs a later
    /// bounce.
    pub negative_cache_secs: u64,
    /// Probes a minute, and at once, to one domain's servers. Beyond these
    /// the address is accepted unverified.
    pub per_minute: u32,
    pub max_concurrent: usize,
}

impl Default for ExchangeCalloutConfig {
    fn default() -> Self {
        Self {
            domains: Vec::new(),
            cache_secs: 3600,
            negative_cache_secs: 600,
            per_minute: 60,
            max_concurrent: 4,
        }
    }
}

impl ExchangeConfig {
    pub(super) fn validate(&self, cfg: &Config) -> Result<(), ConfigError> {
        let bad = |msg: String| Err(ConfigError::Invalid(format!("exchange.{msg}")));
        let health = &self.health;
        if health.interval_secs < 30 {
            return bad("health.interval_secs must be at least 30".into());
        }
        if health.business_start_hour >= health.business_end_hour || health.business_end_hour > 24 {
            return bad(
                "health.business_start_hour must be before business_end_hour, which is at most 24"
                    .into(),
            );
        }
        let callout = &self.callout;
        if callout.cache_secs == 0
            || callout.negative_cache_secs == 0
            || callout.per_minute == 0
            || callout.max_concurrent == 0
        {
            return bad(
                "callout cache times, per_minute and max_concurrent must be at least 1".into(),
            );
        }
        for domain in &callout.domains {
            let routed = cfg.domains.route_for(domain).is_some_and(|route| {
                matches!(route.platform, Some(MailboxPlatform::ExchangeOnPrem { .. }))
            });
            if !routed {
                return bad(format!(
                    "callout.domains entry {domain:?} has no exchange_onprem route"
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DomainRoute;

    fn route(extra: &str) -> Result<DomainRoute, String> {
        toml::from_str(&format!(
            "domain = \"agency.example\"\nmailbox_platform = \"exchange_onprem\"\n\
             exchange_version = \"2019\"\ntls_cert_name = \"mail.agency.example\"\n{extra}"
        ))
        .map_err(|err| err.to_string())
    }

    #[test]
    fn pins_parse_print_and_refuse_anything_else() {
        let hex = "ab".repeat(32);
        let colons = ["AB"; 32].join(":");
        for text in [
            format!("spki-sha256:{hex}"),
            format!("SPKI-SHA256:{colons}"),
        ] {
            let pin: CertPin = text.parse().unwrap();
            assert_eq!(pin.kind, PinKind::PublicKey);
            assert_eq!(pin.to_string(), format!("spki-sha256:{hex}"));
        }
        assert_eq!(
            format!("cert-sha256:{hex}")
                .parse::<CertPin>()
                .unwrap()
                .kind,
            PinKind::Certificate
        );
        for bad in [
            hex.clone(),
            format!("sha256:{hex}"),
            format!("spki-sha256:{}", "ab".repeat(20)),
            format!("spki-sha256:{}", "zz".repeat(32)),
            String::new(),
        ] {
            assert!(bad.parse::<CertPin>().is_err(), "{bad}");
        }
    }

    #[test]
    fn a_route_takes_two_pins_for_rotation_and_survives_a_round_trip() {
        let (a, b) = ("ab".repeat(32), "cd".repeat(32));
        let parsed = route(&format!(
            "mailbox_hosts = [\"exch01\"]\ntls_pins = [\"spki-sha256:{a}\", \"cert-sha256:{b}\"]\n"
        ))
        .unwrap();
        let Some(MailboxPlatform::ExchangeOnPrem { tls_pins, .. }) = &parsed.platform else {
            panic!("{parsed:?}");
        };
        assert_eq!(tls_pins.len(), 2);
        let again: DomainRoute = toml::from_str(&toml::to_string(&parsed).unwrap()).unwrap();
        assert_eq!(again.platform, parsed.platform);
        for (extra, needle) in [
            ("tls_pins = [\"spki-sha256:12\"]".to_string(), "64 hex"),
            (
                format!("tls_pins = [\"spki-sha256:{a}\", \"SPKI-sha256:{a}\"]"),
                "twice",
            ),
            (
                format!("ca_file = \"/ca.pem\"\ntls_pins = [\"spki-sha256:{a}\"]"),
                "not both",
            ),
        ] {
            let err = route(&format!("mailbox_hosts = [\"exch01\"]\n{extra}\n")).unwrap_err();
            assert!(err.contains(needle), "{extra}: {err}");
        }
    }

    #[test]
    fn edge_hosts_replace_the_mailbox_hosts_as_the_next_hop() {
        let edge = route(
            "mailbox_hosts = [\"exch01\"]\nexchange_edge = { edge_hosts = [\"edge01\", \"edge02:2525\"] }\n",
        )
        .unwrap();
        assert_eq!(
            edge.platform.as_ref().unwrap().delivery_hosts(),
            ["edge01", "edge02:2525"]
        );
        // The Mailbox servers behind an Edge need not be reachable or listed.
        assert!(route("exchange_edge = { edge_hosts = [\"edge01\"] }\n").is_ok());
        let again: DomainRoute = toml::from_str(&toml::to_string(&edge).unwrap()).unwrap();
        assert_eq!(again.platform, edge.platform);
        for (extra, needle) in [
            ("exchange_edge = { edge_hosts = [] }\n", "edge_hosts"),
            (
                "exchange_edge = { edge_hosts = [\"edge 01\"] }\n",
                "edge 01",
            ),
            (
                "exchange_edge = { edge_host = [\"edge01\"] }\n",
                "edge_host",
            ),
            ("", "mailbox_hosts"),
        ] {
            let err = route(extra).unwrap_err();
            assert!(err.contains(needle), "{extra}: {err}");
        }
    }

    #[test]
    fn health_is_on_and_callout_off_by_default_and_both_are_validated() {
        let mut cfg = Config::default();
        assert!(cfg.exchange.health.enabled && cfg.exchange.callout.domains.is_empty());
        cfg.exchange.validate(&cfg).unwrap();
        let check = |change: fn(&mut ExchangeConfig)| {
            let mut exchange = ExchangeConfig::default();
            change(&mut exchange);
            exchange.validate(&cfg).unwrap_err().to_string()
        };
        for (err, needle) in [
            (check(|e| e.health.interval_secs = 1), "interval_secs"),
            (check(|e| e.health.business_end_hour = 25), "business"),
            (check(|e| e.health.business_start_hour = 18), "business"),
            (check(|e| e.callout.per_minute = 0), "per_minute"),
            (
                check(|e| e.callout.domains = vec!["agency.example".into()]),
                "agency.example",
            ),
        ] {
            assert!(err.contains(needle), "{err}");
        }
        cfg.domains
            .routes
            .push(route("mailbox_hosts = [\"exch01\"]\n").unwrap());
        let mut exchange = ExchangeConfig::default();
        exchange.callout.domains = vec!["Agency.example.".into()];
        exchange.validate(&cfg).unwrap();
    }
}
