//! The report a trial customer reads: what enforcing would have done with
//! the mail that monitor mode only watched. Read from the message log, so it
//! covers `state.message_retention_days` at most.
use crate::{Result, Scope, State};
use rusqlite::{params_from_iter, types::Value as Sql, Connection, Row};
use serde::Serialize;

/// Rows kept in each "top" list.
const TOP: usize = 10;
/// Examples kept per reason, and in all.
const EXAMPLES_PER_THREAT: usize = 3;
const MAX_EXAMPLES: usize = 30;

/// Exchange can send several journal reports for one message, so messages
/// are counted by `Message-ID`, or by our own id when there is none.
const MESSAGE: &str = "COALESCE(NULLIF(internet_message_id, ''), id)";
/// Verdicts that enforcing would have acted on.
const THREAT: &str = "verdict NOT IN ('deliver', 'defer', 'unreadable')";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TrialReport {
    /// Unix seconds, both ends included.
    pub since: i64,
    pub until: i64,
    /// Messages watched, not counting unreadable journal reports.
    pub messages: u64,
    /// Journal reports whose original could not be read. Anything but zero
    /// needs a look at the gateway log.
    pub unreadable: u64,
    pub verdicts: Vec<VerdictCount>,
    /// The policies or floor rules that would have acted, most messages first.
    pub threats: Vec<ThreatCount>,
    /// The people most of that mail was for.
    pub targets: Vec<TargetCount>,
    pub examples: Vec<Example>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[schema(as = TrialVerdictCount)]
pub struct VerdictCount {
    /// The would-be verdict.
    pub verdict: String,
    /// `inbound` or `outbound`.
    pub direction: String,
    pub messages: u64,
    pub recipients: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ThreatCount {
    /// Policy id or floor rule, for example `malware`.
    pub reason: String,
    pub messages: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TargetCount {
    pub recipient: String,
    pub messages: u64,
}

/// The sender and subject are all it shows of the message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Example {
    pub reason: String,
    pub verdict: String,
    pub sender: String,
    pub subject: String,
}

/// What monitored mail received from `since` to `until` would have met.
/// `scope` limits it to the caller's tenants.
pub fn trial_report(state: &State, scope: &Scope, since: i64, until: i64) -> Result<TrialReport> {
    let mut args: Vec<Sql> = vec![since.into(), until.into()];
    let rows = format!(
        "FROM messages WHERE monitor = 1 AND received_at BETWEEN ?1 AND ?2 AND {}",
        scope.sql("tenant_id", &mut args)
    );
    // A discard names no policy.
    let reason = "COALESCE(NULLIF(reason, ''), verdict)";
    state.db.search(|conn| {
        let count = |filter: &str| -> Result<u64> {
            let sql = format!("SELECT COUNT(DISTINCT {MESSAGE}) {rows} AND {filter}");
            let found: i64 = conn.query_row(&sql, params_from_iter(&args), |row| row.get(0))?;
            Ok(found as u64)
        };
        Ok(TrialReport {
            since,
            until,
            messages: count("verdict <> 'unreadable'")?,
            unreadable: count("verdict = 'unreadable'")?,
            verdicts: collect(
                conn,
                &format!(
                    "SELECT verdict, direction, COUNT(DISTINCT {MESSAGE}) AS n,
                        COUNT(DISTINCT {MESSAGE} || char(10) || recipient)
                     {rows} AND verdict <> 'unreadable'
                     GROUP BY verdict, direction ORDER BY n DESC, verdict, direction"
                ),
                &args,
                |row| {
                    Ok(VerdictCount {
                        verdict: row.get(0)?,
                        direction: row.get(1)?,
                        messages: number(row, 2)?,
                        recipients: number(row, 3)?,
                    })
                },
            )?,
            threats: collect(
                conn,
                &format!(
                    "SELECT {reason} AS why, COUNT(DISTINCT {MESSAGE}) AS n {rows} AND {THREAT}
                     GROUP BY why ORDER BY n DESC, why LIMIT {TOP}"
                ),
                &args,
                |row| {
                    Ok(ThreatCount {
                        reason: row.get(0)?,
                        messages: number(row, 1)?,
                    })
                },
            )?,
            // Outbound recipients are other people's.
            targets: collect(
                conn,
                &format!(
                    "SELECT recipient, COUNT(DISTINCT {MESSAGE}) AS n
                     {rows} AND {THREAT} AND direction = 'inbound'
                     GROUP BY recipient ORDER BY n DESC, recipient LIMIT {TOP}"
                ),
                &args,
                |row| {
                    Ok(TargetCount {
                        recipient: row.get(0)?,
                        messages: number(row, 1)?,
                    })
                },
            )?,
            // The newest few of every reason, so one loud rule does not hide the rest.
            examples: collect(
                conn,
                &format!(
                    "WITH mail AS (
                        SELECT {reason} AS why, verdict, mail_from, subject,
                            MAX(received_at) AS at, {MESSAGE} AS message
                        {rows} AND {THREAT} GROUP BY why, message
                     ), ranked AS (
                        SELECT *, ROW_NUMBER() OVER (
                            PARTITION BY why ORDER BY at DESC, message
                        ) AS place FROM mail
                     )
                     SELECT why, verdict, mail_from, subject FROM ranked
                     WHERE place <= {EXAMPLES_PER_THREAT}
                     ORDER BY place, at DESC, why LIMIT {MAX_EXAMPLES}"
                ),
                &args,
                |row| {
                    Ok(Example {
                        reason: row.get(0)?,
                        verdict: row.get(1)?,
                        sender: row.get(2)?,
                        subject: row.get(3)?,
                    })
                },
            )?,
        })
    })
}

fn collect<T>(
    conn: &Connection,
    sql: &str,
    args: &[Sql],
    read: impl FnMut(&Row) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params_from_iter(args), read)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn number(row: &Row, column: usize) -> rusqlite::Result<u64> {
    row.get::<_, i64>(column).map(|n| n as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NewMessage;
    use currawong_core::{Direction, MessageId};

    struct Row<'a> {
        id: &'a str,
        tenant: &'a str,
        direction: Direction,
        to: &'a [&'a str],
        mid: &'a str,
        verdict: &'a str,
        reason: &'a str,
        monitor: bool,
        at: i64,
    }

    const BASE: Row = Row {
        id: "",
        tenant: "acme",
        direction: Direction::Inbound,
        to: &["sam@acme.example"],
        mid: "",
        verdict: "quarantine",
        reason: "malware",
        monitor: true,
        at: 100,
    };

    fn put(state: &State, row: Row) {
        let to: Vec<String> = row.to.iter().map(|r| r.to_string()).collect();
        state
            .messages
            .record(&NewMessage {
                id: &MessageId(row.id.into()),
                tenant_id: Some(row.tenant),
                direction: row.direction,
                mail_from: "bad@outside.example",
                recipients: &to,
                subject: &format!("Subject {}", row.id),
                internet_message_id: row.mid,
                verdict: row.verdict,
                reason: row.reason,
                monitor: row.monitor,
                score: None,
                received_at: row.at,
            })
            .unwrap();
    }

    #[test]
    fn a_trial_counts_messages_once_and_only_what_was_monitored() {
        let state = State::in_memory().unwrap();
        // One message journalled twice, once per half of its recipients.
        put(
            &state,
            Row {
                id: "M1",
                mid: "<1@x>",
                ..BASE
            },
        );
        put(
            &state,
            Row {
                id: "M2",
                mid: "<1@x>",
                to: &["kim@acme.example"],
                at: 101,
                ..BASE
            },
        );
        put(
            &state,
            Row {
                id: "M3",
                reason: "spoofing",
                at: 102,
                ..BASE
            },
        );
        put(
            &state,
            Row {
                id: "M4",
                verdict: "discard",
                reason: "",
                at: 103,
                ..BASE
            },
        );
        put(
            &state,
            Row {
                id: "M5",
                verdict: "quarantine",
                reason: "dlp-tfn",
                direction: Direction::Outbound,
                to: &["them@partner.example"],
                ..BASE
            },
        );
        put(
            &state,
            Row {
                id: "M6",
                verdict: "deliver",
                reason: "",
                ..BASE
            },
        );
        put(
            &state,
            Row {
                id: "M7",
                verdict: "unreadable",
                reason: "no original",
                ..BASE
            },
        );
        // Not part of the trial: enforced, another tenant's, out of the window.
        put(
            &state,
            Row {
                id: "N1",
                monitor: false,
                ..BASE
            },
        );
        put(
            &state,
            Row {
                id: "N2",
                tenant: "globex",
                ..BASE
            },
        );
        put(
            &state,
            Row {
                id: "N3",
                at: 201,
                ..BASE
            },
        );

        let report = trial_report(&state, &Scope::tenant("acme"), 100, 200).unwrap();
        assert_eq!((report.messages, report.unreadable), (5, 1));
        let verdicts: Vec<_> = report
            .verdicts
            .iter()
            .map(|v| {
                (
                    v.verdict.as_str(),
                    v.direction.as_str(),
                    v.messages,
                    v.recipients,
                )
            })
            .collect();
        assert_eq!(
            verdicts,
            [
                ("quarantine", "inbound", 2, 3),
                ("deliver", "inbound", 1, 1),
                ("discard", "inbound", 1, 1),
                ("quarantine", "outbound", 1, 1),
            ]
        );
        let threats: Vec<_> = report
            .threats
            .iter()
            .map(|t| (t.reason.as_str(), t.messages))
            .collect();
        assert_eq!(
            threats,
            [
                ("discard", 1),
                ("dlp-tfn", 1),
                ("malware", 1),
                ("spoofing", 1)
            ]
        );
        let targets: Vec<_> = report
            .targets
            .iter()
            .map(|t| (t.recipient.as_str(), t.messages))
            .collect();
        assert_eq!(targets, [("sam@acme.example", 3), ("kim@acme.example", 1)]);
        assert_eq!(report.examples.len(), 4);
        assert_eq!(report.examples[0].subject, "Subject M4");
        // Recipients and message ids are not in the examples.
        let json = serde_json::to_value(&report.examples).unwrap();
        assert!(!json.to_string().contains("acme.example"), "{json}");
    }

    #[test]
    fn a_trial_report_is_scoped_to_the_callers_tenants() {
        let state = State::in_memory().unwrap();
        put(&state, Row { id: "M1", ..BASE });
        put(
            &state,
            Row {
                id: "M2",
                tenant: "globex",
                ..BASE
            },
        );
        let count = |scope: Scope| trial_report(&state, &scope, 0, 1000).unwrap().messages;
        assert_eq!(count(Scope::tenant("acme")), 1);
        assert_eq!(count(Scope::All), 2);
        assert_eq!(count(Scope::Tenants(vec![])), 0);
    }

    #[test]
    fn one_loud_rule_does_not_crowd_out_the_other_examples() {
        let state = State::in_memory().unwrap();
        for n in 0..40 {
            let id = format!("S{n:02}");
            put(
                &state,
                Row {
                    id: &id,
                    reason: "spam-quarantine",
                    at: 100 + n,
                    ..BASE
                },
            );
        }
        put(
            &state,
            Row {
                id: "M1",
                at: 1,
                ..BASE
            },
        );
        let report = trial_report(&state, &Scope::All, 0, 1000).unwrap();
        assert_eq!(report.examples.len(), 4);
        assert!(report.examples.iter().any(|e| e.reason == "malware"));
        assert_eq!(report.threats[0].messages, 40);
    }
}
