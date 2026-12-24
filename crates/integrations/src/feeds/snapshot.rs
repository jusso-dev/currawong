//! The indicators in memory. Lookups run for every connection, link and
//! attachment, so they take no lock and never touch the database.
use super::indicator::{url_key, Indicator};
use arc_swap::ArcSwap;
use currawong_core::{IndicatorKind, IntelTarget, ThreatIntelMatch};
use std::{collections::HashMap, net::IpAddr, sync::Arc};
use url::{Host, Url};

/// When an indicator holds, in Unix seconds, and how sure its publisher is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub valid_from: i64,
    pub expires_at: i64,
    pub confidence: u8,
}

impl Entry {
    fn active(&self, now: i64) -> bool {
        self.valid_from <= now && now < self.expires_at
    }
}

/// What one feed lists. A value can be there more than once, from several
/// STIX indicators with different dates.
#[derive(Debug, Default)]
pub struct Source {
    name: String,
    entries: HashMap<IndicatorKind, HashMap<Box<str>, Vec<Entry>>>,
}

impl Source {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            entries: HashMap::new(),
        }
    }

    pub fn insert(&mut self, indicator: Indicator, entry: Entry) {
        self.entries
            .entry(indicator.kind)
            .or_default()
            .entry(indicator.value.into_boxed_str())
            .or_insert_with(|| Vec::with_capacity(1))
            .push(entry);
    }

    fn find(
        &self,
        kind: IndicatorKind,
        value: &str,
        target: IntelTarget,
        now: i64,
    ) -> Option<ThreatIntelMatch> {
        let entries = self.entries.get(&kind)?.get(value)?;
        let confidence = entries
            .iter()
            .filter(|entry| entry.active(now))
            .map(|entry| entry.confidence)
            .max()?;
        Some(ThreatIntelMatch {
            source: self.name.clone(),
            kind,
            indicator: value.to_string(),
            target,
            confidence,
        })
    }

    fn active(&self, now: i64) -> usize {
        self.entries
            .values()
            .flat_map(HashMap::values)
            .filter(|entries| entries.iter().any(|entry| entry.active(now)))
            .count()
    }
}

/// Every feed's indicators. An import swaps in its feed's new set at once;
/// expired indicators stop matching by the clock, not by an import.
///
/// Each lookup returns the strongest match per feed, strongest feed first.
#[derive(Debug, Default)]
pub struct Indicators {
    sources: ArcSwap<Vec<Arc<Source>>>,
}

impl Indicators {
    pub(super) fn set(&self, source: Source) {
        let source = Arc::new(source);
        self.sources.rcu(|sources| {
            let mut sources: Vec<_> = sources
                .iter()
                .filter(|old| old.name != source.name)
                .cloned()
                .collect();
            sources.push(Arc::clone(&source));
            sources
        });
    }

    /// Indicators of `feed` in use at `now`.
    pub fn count(&self, feed: &str, now: i64) -> usize {
        let sources = self.sources.load();
        sources
            .iter()
            .find(|source| source.name == feed)
            .map_or(0, |source| source.active(now))
    }

    /// The link itself, its host or a parent domain, or its address. `url` is
    /// a link as found in a message, so `&amp;` and a full stop that ended
    /// the sentence are allowed for.
    pub fn match_url(&self, url: &str, now: i64) -> Vec<ThreatIntelMatch> {
        let trimmed = url.trim_end_matches(['.', ',', ';', ':', '!', '?', ']', '}', '*']);
        let unescaped = trimmed.replace("&amp;", "&");
        let mut forms: Vec<Url> = Vec::new();
        for text in [url, trimmed, &unescaped] {
            if let Ok(parsed) = Url::parse(text) {
                if !forms.contains(&parsed) {
                    forms.push(parsed);
                }
            }
        }
        let mut keys: Vec<(IndicatorKind, String)> = Vec::new();
        for form in &forms {
            if let Some(key) = url_key(form) {
                keys.push((IndicatorKind::Url, key));
            }
            match form.host() {
                Some(Host::Domain(host)) => {
                    let mut name = host.trim_end_matches('.');
                    keys.push((IndicatorKind::Domain, name.to_string()));
                    while let Some((_, parent)) = name.split_once('.') {
                        keys.push((IndicatorKind::Domain, parent.to_string()));
                        name = parent;
                    }
                }
                Some(Host::Ipv4(ip)) => keys.push(address_key(ip.into())),
                Some(Host::Ipv6(ip)) => keys.push(address_key(ip.into())),
                None => {}
            }
        }
        self.strongest(&keys, IntelTarget::Url, now)
    }

    pub fn match_address(&self, ip: IpAddr, now: i64) -> Vec<ThreatIntelMatch> {
        self.strongest(&[address_key(ip)], IntelTarget::Connection, now)
    }

    /// `sha256` is lower-case hex, as the parser worker reports it.
    pub fn match_sha256(&self, sha256: &str, now: i64) -> Vec<ThreatIntelMatch> {
        let key = (IndicatorKind::Sha256, sha256.to_string());
        self.strongest(&[key], IntelTarget::Attachment, now)
    }

    fn strongest(
        &self,
        keys: &[(IndicatorKind, String)],
        target: IntelTarget,
        now: i64,
    ) -> Vec<ThreatIntelMatch> {
        let sources = self.sources.load();
        let mut matches: Vec<ThreatIntelMatch> = sources
            .iter()
            .filter_map(|source| {
                keys.iter()
                    .filter_map(|(kind, value)| source.find(*kind, value, target, now))
                    // The first of equals: the most specific.
                    .reduce(|best, next| {
                        if next.confidence > best.confidence {
                            next
                        } else {
                            best
                        }
                    })
            })
            .collect();
        matches.sort_by(|a, b| {
            b.confidence
                .cmp(&a.confidence)
                .then_with(|| a.source.cmp(&b.source))
        });
        matches
    }
}

fn address_key(ip: IpAddr) -> (IndicatorKind, String) {
    let ip = ip.to_canonical();
    let kind = if ip.is_ipv4() {
        IndicatorKind::Ipv4
    } else {
        IndicatorKind::Ipv6
    };
    (kind, ip.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Value, valid from, expires at, confidence.
    type Listed<'a> = (&'a str, i64, i64, u8);

    fn indicators(feeds: &[(&str, &[Listed<'_>])]) -> Indicators {
        let indicators = Indicators::default();
        for (name, entries) in feeds {
            let mut source = Source::new(name);
            for (value, valid_from, expires_at, confidence) in *entries {
                source.insert(
                    Indicator::detect(value).unwrap(),
                    Entry {
                        valid_from: *valid_from,
                        expires_at: *expires_at,
                        confidence: *confidence,
                    },
                );
            }
            indicators.set(source);
        }
        indicators
    }

    fn found(indicators: &Indicators, url: &str) -> Vec<String> {
        indicators
            .match_url(url, 50)
            .into_iter()
            .map(|m| format!("{}:{}:{}", m.source, m.kind.as_str(), m.indicator))
            .collect()
    }

    #[test]
    fn feeds_links_match_by_url_domain_and_address() {
        let feeds = indicators(&[(
            "a",
            &[
                ("evil.example", 0, 100, 50),
                ("https://files.example/Get?id=1&n=2", 0, 100, 50),
                ("203.0.113.9", 0, 100, 50),
            ],
        )]);
        for (url, expected) in [
            ("https://evil.example/any", "a:domain:evil.example"),
            ("http://login.EVIL.example.:8443/", "a:domain:evil.example"),
            (
                "http://files.example/Get?id=1&n=2#top",
                "a:url:files.example/Get?id=1&n=2",
            ),
            (
                "https://files.example/Get?id=1&amp;n=2",
                "a:url:files.example/Get?id=1&n=2",
            ),
            (
                "https://files.example/Get?id=1&n=2.",
                "a:url:files.example/Get?id=1&n=2",
            ),
            ("http://203.0.113.9/x", "a:ipv4:203.0.113.9"),
            ("http://0xcb.0.0x71.9/x", "a:ipv4:203.0.113.9"),
            ("http://u:p@evil.example/", "a:domain:evil.example"),
        ] {
            assert_eq!(found(&feeds, url), [expected], "{url}");
        }
        for url in [
            "https://notevil.example/",
            "https://evil.example.org/",
            "https://files.example/Get?id=2",
            "https://files.example/",
            "https://evil.example@good.example/",
            "http://203.0.113.10/",
            "mailto:a@evil.example",
            "not a url",
        ] {
            assert!(found(&feeds, url).is_empty(), "{url}");
        }
    }

    #[test]
    fn feeds_matches_name_every_feed_strongest_first() {
        let feeds = indicators(&[
            (
                "low",
                &[
                    ("evil.example", 0, 100, 40),
                    ("https://evil.example/a", 0, 100, 40),
                ],
            ),
            ("high", &[("evil.example", 0, 100, 90)]),
        ]);
        // At equal confidence the more specific indicator is named.
        assert_eq!(
            found(&feeds, "https://evil.example/a"),
            ["high:domain:evil.example", "low:url:evil.example/a"]
        );
    }

    #[test]
    fn feeds_indicators_only_match_while_valid() {
        let feeds = indicators(&[(
            "a",
            &[
                ("evil.example", 10, 20, 50),
                // The same value from another indicator, later.
                ("evil.example", 30, 40, 90),
            ],
        )]);
        let confidence = |now| {
            feeds
                .match_url("https://evil.example/", now)
                .first()
                .map(|m| m.confidence)
        };
        assert_eq!(confidence(9), None);
        assert_eq!(confidence(10), Some(50));
        assert_eq!(confidence(19), Some(50));
        assert_eq!(confidence(20), None);
        assert_eq!(confidence(30), Some(90));
        assert_eq!(confidence(40), None);
        assert_eq!((feeds.count("a", 15), feeds.count("a", 25)), (1, 0));
    }

    #[test]
    fn feeds_addresses_and_hashes_match_exactly() {
        let hash = "ab".repeat(32);
        let feeds = indicators(&[(
            "a",
            &[("203.0.113.9", 0, 100, 80), (hash.as_str(), 0, 100, 80)],
        )]);
        let mapped = "::ffff:203.0.113.9".parse().unwrap();
        assert_eq!(feeds.match_address(mapped, 1)[0].indicator, "203.0.113.9");
        assert!(feeds
            .match_address("203.0.113.8".parse().unwrap(), 1)
            .is_empty());
        assert_eq!(
            feeds.match_sha256(&hash, 1)[0].target,
            IntelTarget::Attachment
        );
        assert!(feeds.match_sha256(&"cd".repeat(32), 1).is_empty());
    }
}
