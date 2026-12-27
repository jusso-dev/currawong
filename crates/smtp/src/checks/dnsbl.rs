//! DNSBL lookups. A hit is an answer the configuration lists, or any other
//! from `127.0.0.2` to `127.0.0.255`. Everything else is the list saying that
//! it did not answer the question, and the connection goes on without it.
use super::{CheckResult, ConnCtx, ConnectionCheck, RcptCtx};
use crate::dns::{normalise, DnsLookup};
use async_trait::async_trait;
use currawong_core::config::DnsblZone;
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Queries a list did not answer, by zone.
const FAILURES_TOTAL: &str = "currawong_dnsbl_failures_total";
/// A list that does not work is logged this often, not on every connection.
const WARN_EVERY: Duration = Duration::from_secs(3600);

pub struct DnsblCheck {
    zones: Vec<DnsblZone>,
    dns: Arc<dyn DnsLookup>,
    /// When each zone's trouble was last logged.
    warned: Mutex<Vec<Option<Instant>>>,
}

/// What one answer from a list means.
#[derive(Debug, PartialEq, Eq)]
enum Meaning {
    Listed(String),
    /// Not a listing, and why.
    NoAnswer(&'static str),
}

fn meaning(zone: &DnsblZone, answer: IpAddr) -> Meaning {
    let text = answer.to_string();
    if let Some(listing) = zone.listings.iter().find(|item| item.code == text) {
        return Meaning::Listed(listing.reason.clone());
    }
    let octets = match answer {
        IpAddr::V4(v4) => v4.octets(),
        IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED.octets(),
    };
    match octets {
        // RFC 5782 keeps this one out of lists, and several use it to refuse.
        [127, 0, 0, 0 | 1] => Meaning::NoAnswer("the list refused the query"),
        [127, 0, 0, _] => Meaning::Listed(format!("listed by {}", zone.zone)),
        // Spamhaus's error codes.
        [127, 255, 255, 252] => Meaning::NoAnswer("the list does not know this zone name"),
        [127, 255, 255, 254] => Meaning::NoAnswer(
            "the list refuses queries through a public DNS resolver: use your own resolver or a key",
        ),
        [127, 255, 255, 255] => Meaning::NoAnswer("the list has had too many queries from here"),
        _ => Meaning::NoAnswer("the answer is not a listing"),
    }
}

impl DnsblCheck {
    pub fn new(zones: Vec<DnsblZone>, dns: Arc<dyn DnsLookup>) -> Self {
        let warned = Mutex::new(vec![None; zones.len()]);
        Self { zones, dns, warned }
    }

    /// Count a query that `zone` did not answer, and say so once in a while.
    /// The query name holds the operator's key, so it is never logged.
    fn failed(&self, index: usize, zone: &DnsblZone, why: &str) {
        metrics::counter!(FAILURES_TOTAL, "zone" => zone.zone.clone()).increment(1);
        let mut warned = self.warned.lock().unwrap_or_else(|err| err.into_inner());
        if warned[index].is_none_or(|at| at.elapsed() >= WARN_EVERY) {
            warned[index] = Some(Instant::now());
            tracing::warn!(zone = %zone.zone, why, "DNSBL gave no answer, mail is accepted without it");
        }
    }

    pub fn query_name(ip: IpAddr, zone: &DnsblZone) -> Option<String> {
        let reversed = reverse(ip)?;
        let zone_name = normalise(&zone.zone);
        if let Some(key) = &zone.dqs_key {
            Some(format!("{}.{reversed}.{zone_name}", key.expose()))
        } else {
            Some(format!("{reversed}.{zone_name}"))
        }
    }
}

/// Reversed octets for IPv4, reversed nibbles for IPv6 (RFC 5782).
fn reverse(ip: IpAddr) -> Option<String> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            Some(format!("{}.{}.{}.{}", o[3], o[2], o[1], o[0]))
        }
        IpAddr::V6(v6) => {
            let nibbles: Vec<String> = v6
                .octets()
                .iter()
                .rev()
                .flat_map(|byte| [byte & 0x0f, byte >> 4])
                .map(|nibble| format!("{nibble:x}"))
                .collect();
            Some(nibbles.join("."))
        }
    }
}

/// A resolver's error may repeat the query name, and the key is part of it.
fn without_key(err: String, zone: &DnsblZone) -> String {
    match &zone.dqs_key {
        Some(key)
            if err
                .to_ascii_lowercase()
                .contains(&key.expose().to_ascii_lowercase()) =>
        {
            "DNS lookup failed".into()
        }
        _ => err,
    }
}

#[async_trait]
impl ConnectionCheck for DnsblCheck {
    async fn on_connect(&self, ctx: &ConnCtx) -> CheckResult {
        for (index, zone) in self.zones.iter().enumerate() {
            let Some(name) = Self::query_name(ctx.ip, zone) else {
                continue;
            };
            let ips = match self.dns.lookup_ips(&name).await {
                Ok(ips) => ips,
                Err(err) => {
                    self.failed(index, zone, &without_key(err, zone));
                    continue;
                }
            };
            let mut trouble = None;
            for answer in ips {
                match meaning(zone, answer) {
                    Meaning::Listed(reason) => {
                        return CheckResult::Reject(format!("554 5.7.1 {reason}"))
                    }
                    Meaning::NoAnswer(why) => trouble = Some(format!("{answer}: {why}")),
                }
            }
            if let Some(why) = trouble {
                self.failed(index, zone, &why);
            }
        }
        CheckResult::Pass
    }

    async fn on_rcpt(&self, _ctx: &RcptCtx) -> CheckResult {
        CheckResult::Pass
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone() -> DnsblZone {
        DnsblZone {
            zone: "zen.example.test".into(),
            dqs_key: None,
            listings: Vec::new(),
        }
    }

    #[test]
    fn ipv6_uses_nibbles_and_mapped_ipv4_uses_octets() {
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            DnsblCheck::query_name(v6, &zone()).unwrap(),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.zen.example.test"
        );
        let mapped: IpAddr = "::ffff:203.0.113.9".parse().unwrap();
        assert_eq!(
            DnsblCheck::query_name(mapped, &zone()).unwrap(),
            "9.113.0.203.zen.example.test"
        );
    }

    #[test]
    fn only_listing_codes_are_listings() {
        let listed = |code: &str| {
            let mut zone = zone();
            zone.listings.push(currawong_core::config::DnsblListing {
                code: "127.0.0.10".into(),
                reason: "a home connection".into(),
            });
            match meaning(&zone, code.parse().unwrap()) {
                Meaning::Listed(reason) => Some(reason),
                Meaning::NoAnswer(_) => None,
            }
        };
        assert_eq!(listed("127.0.0.10").unwrap(), "a home connection");
        assert_eq!(listed("127.0.0.2").unwrap(), "listed by zen.example.test");
        for code in [
            "127.0.0.1",
            "127.255.255.252",
            "127.255.255.254",
            "127.255.255.255",
            "203.0.113.80",
            "::1",
        ] {
            assert_eq!(listed(code), None, "{code}");
        }
        // The operator's own word goes first.
        let mut own = zone();
        own.listings.push(currawong_core::config::DnsblListing {
            code: "127.0.0.1".into(),
            reason: "blocked here".into(),
        });
        let answer = "127.0.0.1".parse().unwrap();
        assert_eq!(
            meaning(&own, answer),
            Meaning::Listed("blocked here".into())
        );
    }

    /// Fails as hickory does, with the whole query name in the error.
    struct Down;

    #[async_trait]
    impl DnsLookup for Down {
        async fn lookup_ips(&self, name: &str) -> Result<Vec<IpAddr>, String> {
            Err(format!(
                "no connections available for {}",
                name.to_ascii_uppercase()
            ))
        }

        async fn lookup_mx(&self, _: &str) -> Result<Vec<(u16, String)>, String> {
            Ok(Vec::new())
        }
    }

    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_list_that_is_down_is_logged_once_and_never_with_its_key() {
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        let _default = tracing::subscriber::set_default(subscriber);
        let mut zone = zone();
        zone.dqs_key = Some(currawong_core::Secret::new("PrivateKey123".into()));
        let check = DnsblCheck::new(vec![zone], Arc::new(Down));
        let ctx = ConnCtx {
            ip: "203.0.113.9".parse().unwrap(),
            helo: "client.example.test".into(),
        };
        for _ in 0..3 {
            assert!(matches!(check.on_connect(&ctx).await, CheckResult::Pass));
        }
        let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        assert_eq!(text.matches("DNSBL gave no answer").count(), 1, "{text}");
        assert!(text.contains("zen.example.test"), "{text}");
        assert!(!text.to_ascii_lowercase().contains("privatekey"), "{text}");
    }
}
