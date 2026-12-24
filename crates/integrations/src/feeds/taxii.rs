//! TAXII 2.1 envelopes and the STIX indicators in them.
use super::{
    indicator::{Guard, Indicator},
    pattern::{self, PatternError},
    FeedError, Skipped,
};
use serde::{de::IgnoredAny, Deserialize};
use std::{collections::HashMap, sync::Arc};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub const MEDIA_TYPE: &str = "application/taxii+json;version=2.1";
/// When the last object of a page was added to the collection.
pub const ADDED_LAST: &str = "x-taxii-date-added-last";

#[derive(Deserialize)]
struct Envelope {
    #[serde(default)]
    more: bool,
    #[serde(default)]
    next: Option<String>,
    #[serde(default)]
    objects: Vec<Object>,
}

/// One bad object must not lose the rest of the page.
#[derive(Deserialize)]
#[serde(untagged)]
enum Object {
    Stix(Box<StixObject>),
    Bad(IgnoredAny),
}

#[derive(Deserialize)]
struct StixObject {
    #[serde(rename = "type")]
    kind: String,
    id: String,
    modified: Option<String>,
    #[serde(default)]
    revoked: bool,
    pattern: Option<String>,
    pattern_type: Option<String>,
    valid_from: Option<String>,
    valid_until: Option<String>,
    confidence: Option<i64>,
}

/// The current state of one STIX indicator. No `indicators` means whatever
/// it listed before no longer holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    pub id: String,
    pub indicators: Vec<Indicator>,
    /// Unix seconds.
    pub valid_from: i64,
    pub expires_at: i64,
    pub confidence: u8,
}

pub struct Page {
    pub more: bool,
    pub next: Option<String>,
    pub updates: Vec<Update>,
}

/// What an indicator gets when it does not say, and which ones to refuse.
#[derive(Clone)]
pub struct Rules {
    pub guard: Arc<Guard>,
    pub now: i64,
    pub lifetime: i64,
    pub confidence: u8,
    pub min_confidence: u8,
}

pub fn read_page(body: &[u8], rules: &Rules, skipped: &mut Skipped) -> Result<Page, FeedError> {
    let envelope: Envelope = serde_json::from_slice(body)
        .map_err(|err| FeedError::Response(format!("not a TAXII 2.1 envelope: {err}")))?;
    let mut updates: Vec<Update> = Vec::new();
    // Position in `updates` and version, when a page has several versions.
    let mut seen: HashMap<String, (usize, Option<i128>)> = HashMap::new();
    for object in envelope.objects {
        let object = match object {
            Object::Stix(object) if object.kind == "indicator" => object,
            Object::Stix(_) => continue,
            Object::Bad(_) => {
                skipped.malformed += 1;
                continue;
            }
        };
        let version = object
            .modified
            .as_deref()
            .and_then(parse_time)
            .map(|at| at.unix_timestamp_nanos());
        let known = seen.get(&object.id).copied();
        if known.is_some_and(|(_, newest)| newest > version) {
            continue;
        }
        let update = update(*object, rules, skipped);
        let at = match known {
            Some((at, _)) => at,
            None => updates.len(),
        };
        seen.insert(update.id.clone(), (at, version));
        if at == updates.len() {
            updates.push(update);
        } else {
            updates[at] = update;
        }
    }
    Ok(Page {
        more: envelope.more,
        next: envelope.next.filter(|next| !next.is_empty()),
        updates,
    })
}

fn update(object: StixObject, rules: &Rules, skipped: &mut Skipped) -> Update {
    let mut update = Update {
        id: object.id.clone(),
        indicators: Vec::new(),
        valid_from: 0,
        expires_at: 0,
        confidence: rules.confidence,
    };
    if object.revoked {
        return update;
    }
    if object.pattern_type.as_deref().is_some_and(|t| t != "stix") {
        skipped.unsupported += 1;
        return update;
    }
    // A date we cannot read could mean the indicator is not valid now.
    let (Ok(from), Ok(until)) = (seconds(&object.valid_from), seconds(&object.valid_until)) else {
        skipped.malformed += 1;
        return update;
    };
    update.valid_from = from.unwrap_or(0);
    update.expires_at = until.unwrap_or(update.valid_from.max(rules.now) + rules.lifetime);
    if update.expires_at <= rules.now {
        skipped.expired += 1;
        return update;
    }
    if let Some(stated) = object.confidence {
        match u8::try_from(stated) {
            Ok(stated) if stated <= 100 => update.confidence = stated,
            _ => {
                skipped.malformed += 1;
                return update;
            }
        }
    }
    if update.confidence < rules.min_confidence {
        skipped.low_confidence += 1;
        return update;
    }
    match pattern::parse(object.pattern.as_deref().unwrap_or_default()) {
        Ok(indicators) => {
            for indicator in indicators {
                match rules.guard.check(&indicator) {
                    Ok(()) => update.indicators.push(indicator),
                    Err(reason) => skipped.refuse(&indicator, reason),
                }
            }
        }
        Err(PatternError::Unsupported) => skipped.unsupported += 1,
        Err(PatternError::Malformed) => skipped.malformed += 1,
    }
    update
}

pub fn parse_time(text: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(text, &Rfc3339).ok()
}

fn seconds(text: &Option<String>) -> Result<Option<i64>, ()> {
    match text {
        Some(text) => match parse_time(text) {
            Some(at) => Ok(Some(at.unix_timestamp())),
            None => Err(()),
        },
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// 2026-12-24T00:00:00Z.
    const NOW: i64 = 1_798_070_400;

    fn read(objects: serde_json::Value) -> (Vec<Update>, Skipped) {
        let rules = Rules {
            guard: Arc::new(Guard::new(["agency.example".into()])),
            now: NOW,
            lifetime: 86_400,
            confidence: 50,
            min_confidence: 30,
        };
        let mut skipped = Skipped::default();
        let body = serde_json::to_vec(&json!({ "objects": objects })).unwrap();
        let page = read_page(&body, &rules, &mut skipped).unwrap();
        (page.updates, skipped)
    }

    fn indicator(id: &str, extra: serde_json::Value) -> serde_json::Value {
        let mut object = json!({
            "type": "indicator", "spec_version": "2.1", "id": id,
            "created": "2026-12-01T00:00:00.000Z", "modified": "2026-12-01T00:00:00.000Z",
            "pattern": "[domain-name:value = 'evil.example']", "pattern_type": "stix",
            "valid_from": "2026-12-01T00:00:00Z",
        });
        for (key, value) in extra.as_object().unwrap() {
            object[key] = value.clone();
        }
        object
    }

    #[test]
    fn feeds_stix_dates_and_confidence_are_kept() {
        assert_eq!(
            parse_time("2026-12-24T00:00:00Z").unwrap().unix_timestamp(),
            NOW
        );
        let (updates, skipped) = read(json!([
            indicator(
                "a",
                json!({ "valid_until": "2026-12-25T00:00:00Z", "confidence": 85 })
            ),
            indicator("b", json!({})),
            indicator("c", json!({ "valid_from": "2026-12-26T00:00:00Z" })),
        ]));
        let brief: Vec<_> = updates
            .iter()
            .map(|u| {
                (
                    u.id.as_str(),
                    u.valid_from - NOW,
                    u.expires_at - NOW,
                    u.confidence,
                )
            })
            .collect();
        assert_eq!(
            brief,
            [
                ("a", -23 * 86_400, 86_400, 85),
                ("b", -23 * 86_400, 86_400, 50),
                ("c", 2 * 86_400, 3 * 86_400, 50),
            ]
        );
        assert_eq!(skipped, Skipped::default());
    }

    #[test]
    fn feeds_stix_indicators_that_cannot_be_used_are_counted_and_cleared() {
        let (updates, skipped) = read(json!([
            indicator("revoked", json!({ "revoked": true })),
            indicator("expired", json!({ "valid_until": "2026-12-23T23:59:59Z" })),
            indicator("low", json!({ "confidence": 29 })),
            indicator("bad-date", json!({ "valid_until": "next week" })),
            indicator("bad-confidence", json!({ "confidence": 300 })),
            indicator("snort", json!({ "pattern_type": "snort" })),
            indicator("and", json!({
                "pattern": "[domain-name:value = 'evil.example' AND file:size = 1]"
            })),
            indicator("own", json!({ "pattern": "[domain-name:value = 'agency.example']" })),
            { "type": "malware", "id": "malware--1", "name": "x", "is_family": false },
            { "type": "indicator" },
            "text",
        ]));
        assert_eq!(updates.len(), 8);
        assert!(updates.iter().all(|u| u.indicators.is_empty()));
        assert_eq!(
            skipped,
            Skipped {
                unsupported: 2,
                malformed: 4,
                own_domain: 1,
                refused: 0,
                expired: 1,
                low_confidence: 1,
                over_limit: 0,
            }
        );
    }

    #[test]
    fn feeds_stix_newest_version_on_a_page_wins() {
        let newer = json!({ "modified": "2026-12-01T00:00:00.5Z", "revoked": true });
        for objects in [
            json!([indicator("a", json!({})), indicator("a", newer.clone())]),
            json!([indicator("a", newer.clone()), indicator("a", json!({}))]),
        ] {
            let (updates, _) = read(objects);
            assert_eq!(updates.len(), 1);
            assert!(updates[0].indicators.is_empty());
        }
    }
}
