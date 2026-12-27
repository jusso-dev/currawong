//! The `currawong.event.v1` event schema. Field meanings are in `docs/events.md`.
use currawong_core::{report::Classification, Direction, MessageId, Verdict};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

pub const SCHEMA: &str = "currawong.event.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub schema: String,
    /// ULID, unique per event.
    pub id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(flatten)]
    pub kind: EventKind,
}

/// One event, tagged by `type`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    MessageVerdict {
        message_id: String,
        /// `inbound` or `outbound`.
        direction: String,
        mail_from: String,
        rcpt_to: Vec<String>,
        /// `deliver`, `quarantine`, `reject`, `discard` or `defer`. Monitored
        /// journal reports that could not be read are `unreadable`.
        verdict: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        /// The verdict was recorded and not applied (monitor mode).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        monitor: bool,
        /// The highest protective marking in the header or subject, as the
        /// standard writes it after `SEC=`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        classification: Option<String>,
    },
    UrlClick {
        message_id: String,
        recipient: String,
        url: String,
        /// `allowed` or `blocked`.
        action: String,
    },
    QuarantineRelease {
        message_id: String,
        released_by: String,
        rcpt_to: Vec<String>,
    },
    AdminAction {
        actor: String,
        action: String,
        target: String,
    },
    VerdictChanged {
        message_id: String,
        from: String,
        to: String,
        changed_by: String,
    },
    /// A delivered copy was removed from a mailbox, or could not be.
    MessageRemediated {
        message_id: String,
        /// The envelope sender.
        mail_from: String,
        recipient: String,
        /// `m365`, `google_workspace`, `exchange_ews`, or `none`.
        provider: String,
        /// `removed`, `not_found` or `failed`.
        outcome: String,
        requested_by: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Mail refused because it has been through this gateway too often.
    RoutingLoop {
        mail_from: String,
        rcpt_to: Vec<String>,
        remote_ip: String,
        /// `Received` headers naming this gateway, and in total.
        own_hops: u32,
        total_hops: u32,
    },
    /// An Exchange server started or stopped passing its health check.
    ExchangeHealthChanged {
        host: String,
        healthy: bool,
        detail: String,
    },
    /// An address, or an SMTP login, had too many failed sign-ins and is
    /// refused for a while.
    LoginLocked {
        /// `address` or `username`.
        scope: String,
        /// Where the last failed attempt came from.
        remote_ip: String,
        /// The login that is locked. Only for `username`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        failures: u32,
    },
}

impl Event {
    pub fn new(tenant_id: Option<&str>, kind: EventKind) -> Self {
        Self {
            schema: SCHEMA.into(),
            id: ulid::Ulid::new().to_string(),
            time: OffsetDateTime::now_utc(),
            tenant_id: tenant_id.map(str::to_string),
            kind,
        }
    }

    /// The event for a verdict the scheduler has just applied.
    pub fn message_verdict(
        tenant_id: Option<&str>,
        message_id: &MessageId,
        direction: Direction,
        mail_from: &str,
        rcpt_to: &[String],
        verdict: &Verdict,
    ) -> Self {
        let (name, reason) = verdict_parts(verdict);
        Self::new(
            tenant_id,
            EventKind::MessageVerdict {
                message_id: message_id.to_string(),
                direction: match direction {
                    Direction::Inbound => "inbound",
                    Direction::Outbound => "outbound",
                }
                .into(),
                mail_from: mail_from.into(),
                rcpt_to: rcpt_to.to_vec(),
                verdict: name.into(),
                reason,
                monitor: false,
                classification: None,
            },
        )
    }

    /// Mark a verdict as recorded and not applied.
    pub fn with_monitor(mut self, on: bool) -> Self {
        if let EventKind::MessageVerdict { monitor, .. } = &mut self.kind {
            *monitor = on;
        }
        self
    }

    /// Say how the message was marked. Nothing is added when it was not.
    pub fn with_classification(mut self, found: Option<Classification>) -> Self {
        if let EventKind::MessageVerdict { classification, .. } = &mut self.kind {
            *classification = found.map(|level| level.as_str().to_string());
        }
        self
    }

    pub fn type_name(&self) -> &'static str {
        match self.kind {
            EventKind::MessageVerdict { .. } => "message_verdict",
            EventKind::UrlClick { .. } => "url_click",
            EventKind::QuarantineRelease { .. } => "quarantine_release",
            EventKind::AdminAction { .. } => "admin_action",
            EventKind::VerdictChanged { .. } => "verdict_changed",
            EventKind::MessageRemediated { .. } => "message_remediated",
            EventKind::RoutingLoop { .. } => "routing_loop",
            EventKind::ExchangeHealthChanged { .. } => "exchange_health_changed",
            EventKind::LoginLocked { .. } => "login_locked",
        }
    }

    /// CEF severity, 0 to 10. Syslog severity is derived from it.
    pub fn severity(&self) -> u8 {
        match &self.kind {
            EventKind::MessageVerdict { verdict, .. } => match verdict.as_str() {
                "deliver" => 1,
                "defer" => 3,
                "discard" => 5,
                "quarantine" => 7,
                "reject" => 8,
                _ => 5,
            },
            EventKind::UrlClick { action, .. } if action == "blocked" => 7,
            EventKind::UrlClick { .. } => 3,
            EventKind::QuarantineRelease { .. } | EventKind::VerdictChanged { .. } => 5,
            EventKind::AdminAction { .. } => 3,
            // A copy that could not be removed is still in a mailbox.
            EventKind::MessageRemediated { outcome, .. } if outcome == "failed" => 8,
            EventKind::MessageRemediated { .. } => 5,
            EventKind::RoutingLoop { .. } => 7,
            EventKind::ExchangeHealthChanged { healthy: false, .. } => 8,
            EventKind::ExchangeHealthChanged { .. } => 3,
            // Somebody is guessing at a login that exists, and its owner
            // cannot send either. Guessing from one address is everyday noise.
            EventKind::LoginLocked { scope, .. } if scope == "username" => 7,
            EventKind::LoginLocked { .. } => 5,
        }
    }

    pub fn unix_millis(&self) -> i128 {
        self.time.unix_timestamp_nanos() / 1_000_000
    }
}

fn verdict_parts(verdict: &Verdict) -> (&'static str, Option<String>) {
    match verdict {
        Verdict::Deliver => ("deliver", None),
        Verdict::Quarantine { reason } => ("quarantine", Some(reason.clone())),
        Verdict::Reject { reason, .. } => ("reject", Some(reason.clone())),
        Verdict::Discard => ("discard", None),
        Verdict::Defer { reason } => ("defer", Some(reason.clone())),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Fixed events for golden files. Addresses use reserved example domains.
    pub fn samples() -> Vec<Event> {
        let at = |secs| OffsetDateTime::from_unix_timestamp(secs).unwrap();
        let mk = |id: &str, secs, kind| Event {
            schema: SCHEMA.into(),
            id: id.into(),
            time: at(secs),
            tenant_id: Some("tenant-a".into()),
            kind,
        };
        vec![
            mk(
                "01JA0000000000000000000001",
                1_792_195_200,
                EventKind::MessageVerdict {
                    message_id: "01JA00000000000000000000M1".into(),
                    direction: "inbound".into(),
                    mail_from: "billing@example.net".into(),
                    rcpt_to: vec!["ap@example.com.au".into(), "cfo@example.com.au".into()],
                    verdict: "quarantine".into(),
                    reason: Some("malware=Eicar|Test\\Sig a=b\nnext".into()),
                    monitor: false,
                    classification: None,
                },
            ),
            mk(
                "01JA0000000000000000000002",
                1_792_195_260,
                EventKind::UrlClick {
                    message_id: "01JA00000000000000000000M1".into(),
                    recipient: "ap@example.com.au".into(),
                    url: "https://login.example.net/a?b=c|d".into(),
                    action: "blocked".into(),
                },
            ),
            mk(
                "01JA0000000000000000000003",
                1_792_195_320,
                EventKind::QuarantineRelease {
                    message_id: "01JA00000000000000000000M1".into(),
                    released_by: "admin@example.com.au".into(),
                    rcpt_to: vec!["ap@example.com.au".into()],
                },
            ),
            mk(
                "01JA0000000000000000000004",
                1_792_195_380,
                EventKind::AdminAction {
                    actor: "admin@example.com.au".into(),
                    action: "policy.update".into(),
                    target: "domain=example.com.au".into(),
                },
            ),
            mk(
                "01JA0000000000000000000005",
                1_792_195_440,
                EventKind::VerdictChanged {
                    message_id: "01JA00000000000000000000M1".into(),
                    from: "quarantine".into(),
                    to: "deliver".into(),
                    changed_by: "admin@example.com.au".into(),
                },
            ),
            mk(
                "01JA0000000000000000000006",
                1_792_195_500,
                EventKind::MessageRemediated {
                    message_id: "01JA00000000000000000000M1".into(),
                    mail_from: "billing@example.net".into(),
                    recipient: "ap@example.com.au".into(),
                    provider: "m365".into(),
                    outcome: "removed".into(),
                    requested_by: "sandbox".into(),
                    reason: Some("sandbox: malicious".into()),
                },
            ),
            mk(
                "01JA0000000000000000000007",
                1_792_195_560,
                EventKind::RoutingLoop {
                    mail_from: "ap@example.com.au".into(),
                    rcpt_to: vec!["cfo@example.com.au".into()],
                    remote_ip: "192.0.2.10".into(),
                    own_hops: 4,
                    total_hops: 12,
                },
            ),
            mk(
                "01JA0000000000000000000008",
                1_792_195_620,
                EventKind::ExchangeHealthChanged {
                    host: "exch01.example.com.au:25".into(),
                    healthy: false,
                    detail: "the certificate expired 3 days ago".into(),
                },
            ),
            mk(
                "01JA0000000000000000000009",
                1_792_195_680,
                EventKind::LoginLocked {
                    scope: "username".into(),
                    remote_ip: "192.0.2.66".into(),
                    username: Some("scanner@example.com.au".into()),
                    failures: 10,
                },
            ),
        ]
    }

    #[test]
    fn events_are_tagged_by_type_and_round_trip() {
        for event in samples() {
            let json = serde_json::to_value(&event).unwrap();
            assert_eq!(json["type"], event.type_name());
            assert_eq!(json["schema"], SCHEMA);
            let back: Event = serde_json::from_value(json).unwrap();
            assert_eq!(back, event);
        }
    }

    #[test]
    fn verdict_event_carries_the_applied_verdict() {
        let event = Event::message_verdict(
            None,
            &MessageId("m1".into()),
            Direction::Outbound,
            "a@example.com.au",
            &["b@example.net".into()],
            &Verdict::Reject {
                code: 550,
                reason: "dlp".into(),
            },
        );
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["type"], "message_verdict");
        assert_eq!(json["verdict"], "reject");
        assert_eq!(json["direction"], "outbound");
        assert_eq!(json["reason"], "dlp");
        // Additive: absent unless the verdict was only recorded.
        assert!(json.get("monitor").is_none());
        assert!(json.get("classification").is_none());
        let event = event.with_classification(Some(Classification::OfficialSensitive));
        let json = serde_json::to_value(event.with_monitor(true)).unwrap();
        assert_eq!(json["classification"], "OFFICIAL:Sensitive");
        assert_eq!(json["monitor"], true);
        assert_eq!(json["verdict"], "reject");
        assert!(json.get("tenant_id").is_none());
    }
}
