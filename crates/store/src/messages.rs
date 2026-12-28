//! What happened to each message, one row per recipient: the verdict, then
//! the delivery result. Message tracking, trial reports, usage counts and
//! remediation read it. Holds headers only, never message content.
use crate::{recipients::normalise, Migrations, Result, Scope, StateDb};
use currawong_core::{Direction, MessageId};
use rusqlite::{params, types::Value as Sql};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

const MIGRATIONS: Migrations = &[
    (
        "messages/1",
        "CREATE TABLE messages (
        id TEXT NOT NULL,
        recipient TEXT NOT NULL,
        tenant_id TEXT,
        direction TEXT NOT NULL,
        mail_from TEXT NOT NULL,
        subject TEXT NOT NULL,
        internet_message_id TEXT NOT NULL,
        verdict TEXT NOT NULL,
        reason TEXT NOT NULL,
        monitor INTEGER NOT NULL,
        score REAL,
        received_at INTEGER NOT NULL,
        decided_at INTEGER NOT NULL,
        delivery TEXT,
        delivery_detail TEXT NOT NULL DEFAULT '',
        delivered_at INTEGER,
        remediated_at INTEGER,
        PRIMARY KEY (id, recipient)
    ) WITHOUT ROWID;
    CREATE INDEX messages_tenant ON messages (tenant_id, received_at);
    CREATE INDEX messages_received ON messages (received_at);
    CREATE INDEX messages_internet_id ON messages (internet_message_id);",
    ),
    (
        "messages/2",
        "CREATE TABLE message_copies (
            copy TEXT PRIMARY KEY,
            id TEXT NOT NULL,
            made_at INTEGER NOT NULL
        ) WITHOUT ROWID;",
    ),
    // When mail last flowed, from rows since purged.
    (
        "messages/3",
        "CREATE TABLE message_flow (
            tenant_id TEXT NOT NULL,
            direction TEXT NOT NULL,
            last INTEGER NOT NULL,
            PRIMARY KEY (tenant_id, direction)
        ) WITHOUT ROWID;",
    ),
];

/// Header text kept per row.
const MAX_TEXT: usize = 512;
/// RFC 5322 section 2.1.1: the longest line, so the longest `Message-ID`.
/// It identifies the message in mailboxes, so it is kept whole or not at all.
const MAX_MESSAGE_ID: usize = 998;

/// One verdict for some recipients of a message.
#[derive(Debug, Clone)]
pub struct NewMessage<'a> {
    pub id: &'a MessageId,
    pub tenant_id: Option<&'a str>,
    pub direction: Direction,
    pub mail_from: &'a str,
    pub recipients: &'a [String],
    pub subject: &'a str,
    /// The `Message-ID` header, with its angle brackets.
    pub internet_message_id: &'a str,
    /// `deliver`, `quarantine`, `reject`, `discard` or `defer`, or
    /// `unreadable` for a journal report whose original could not be read.
    pub verdict: &'a str,
    pub reason: &'a str,
    /// The tenant is in monitor mode: the verdict was recorded, not applied.
    pub monitor: bool,
    pub score: Option<f64>,
    /// Unix seconds.
    pub received_at: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct MessageRow {
    pub id: String,
    pub recipient: String,
    pub tenant_id: Option<String>,
    pub direction: String,
    pub mail_from: String,
    pub subject: String,
    pub internet_message_id: String,
    pub verdict: String,
    pub reason: String,
    pub monitor: bool,
    pub score: Option<f64>,
    pub received_at: i64,
    pub decided_at: i64,
    /// `delivered`, `temp`, `perm`, `bounced`, or `recalled` when the verdict
    /// changed first. `None` until delivery is tried.
    pub delivery: Option<String>,
    pub delivery_detail: String,
    pub delivered_at: Option<i64>,
    /// When the delivered copy was removed from the mailbox.
    pub remediated_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct VerdictCount {
    pub direction: String,
    pub verdict: String,
    /// Recorded only, because the tenant is in monitor mode.
    pub monitor: bool,
    pub recipients: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MessageQuery {
    pub id: Option<String>,
    pub sender: Option<String>,
    pub recipient: Option<String>,
    /// A substring.
    pub subject: Option<String>,
    pub verdict: Option<String>,
    pub direction: Option<String>,
    pub internet_message_id: Option<String>,
    pub monitor: Option<bool>,
    pub since: Option<i64>,
    pub until: Option<i64>,
    /// `received_at:id:recipient` of the last row of the previous page.
    pub cursor: Option<String>,
    /// Default 100, at most 500.
    pub limit: Option<usize>,
}

/// The cursor for the page after `row`.
pub fn cursor(row: &MessageRow) -> String {
    format!("{}:{}:{}", row.received_at, row.id, row.recipient)
}

#[derive(Clone)]
pub struct MessageLog {
    db: StateDb,
}

impl MessageLog {
    pub fn new(db: StateDb) -> Result<Self> {
        db.migrate(MIGRATIONS)?;
        Ok(Self { db })
    }

    /// Classifying a deferred message again replaces its verdict and keeps
    /// any delivery result.
    pub fn record(&self, new: &NewMessage) -> Result<()> {
        let now = crate::now();
        let internet_id = Some(new.internet_message_id.trim())
            .filter(|id| id.len() <= MAX_MESSAGE_ID)
            .unwrap_or_default();
        self.db.with(|conn| {
            let tx = conn.transaction()?;
            {
                let mut stmt = tx.prepare_cached(
                    "INSERT INTO messages (id, recipient, tenant_id, direction, mail_from, subject,
                        internet_message_id, verdict, reason, monitor, score, received_at, decided_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                     ON CONFLICT (id, recipient) DO UPDATE SET
                        tenant_id = ?3, verdict = ?8, reason = ?9, monitor = ?10, score = ?11,
                        decided_at = ?13",
                )?;
                for recipient in new.recipients {
                    stmt.execute(params![
                        new.id.as_str(),
                        normalise(recipient),
                        new.tenant_id,
                        direction(new.direction),
                        clip(&normalise(new.mail_from)),
                        clip(new.subject),
                        internet_id,
                        new.verdict,
                        clip(new.reason),
                        new.monitor,
                        new.score,
                        new.received_at,
                        now
                    ])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
    }

    /// `copy` is the form in which message `id` is delivered, such as its
    /// encrypted version. What happens to the copy is logged for the message.
    pub fn copied(&self, id: &str, copy: &str) -> Result<()> {
        self.db.with(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO message_copies (copy, id, made_at) VALUES (?1, ?2, ?3)",
                params![copy, id, crate::now()],
            )?;
            Ok(())
        })
    }

    /// Whether message `id` was delivered in another form.
    pub fn has_copies(&self, id: &str) -> Result<bool> {
        self.db.look(|conn| {
            Ok(conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM message_copies WHERE id = ?1)",
                [id],
                |row| row.get(0),
            )?)
        })
    }

    /// Every row of a message, however many recipients it has. `id` may be
    /// that of a copy.
    pub fn of_message(&self, id: &str) -> Result<Vec<MessageRow>> {
        self.db.look(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {COLUMNS} FROM messages WHERE id = {ORIGINAL} ORDER BY recipient"
            ))?;
            let rows = stmt.query_map([id], row_from)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// The delivery result for one recipient. An address a policy added (a
    /// redirect or a bcc) had no verdict of its own, so it gets a row copied
    /// from the message's, with the reason `added by policy`.
    pub fn delivery(&self, id: &str, recipient: &str, status: &str, detail: &str) -> Result<()> {
        let delivered = (status == "delivered").then(crate::now);
        self.db.with(|conn| {
            conn.prepare_cached(&format!(
                "INSERT INTO messages (id, recipient, tenant_id, direction, mail_from, subject,
                    internet_message_id, verdict, reason, monitor, score, received_at, decided_at,
                    delivery, delivery_detail, delivered_at)
                 SELECT id, ?2, tenant_id, direction, mail_from, subject, internet_message_id,
                    'deliver', 'added by policy', monitor, score, received_at, decided_at, ?3, ?4, ?5
                 FROM messages WHERE id = {ORIGINAL} LIMIT 1
                 ON CONFLICT (id, recipient) DO UPDATE SET
                    delivery = ?3, delivery_detail = ?4,
                    delivered_at = COALESCE(delivered_at, ?5)",
            ))?
            .execute(params![
                id,
                normalise(recipient),
                status,
                clip(detail),
                delivered
            ])?;
            Ok(())
        })
    }

    /// The verdict on delivered mail changed.
    pub fn set_verdict(&self, id: &str, verdict: &str, reason: &str) -> Result<usize> {
        self.db.with(|conn| {
            Ok(conn.execute(
                "UPDATE messages SET verdict = ?2, reason = ?3 WHERE id = ?1",
                params![id, verdict, clip(reason)],
            )?)
        })
    }

    /// [`Self::set_verdict`] for some of the message's recipients.
    pub fn set_verdict_for(
        &self,
        id: &str,
        recipients: &[String],
        verdict: &str,
        reason: &str,
    ) -> Result<usize> {
        self.db.with(|conn| {
            let tx = conn.transaction()?;
            let mut changed = 0;
            for recipient in recipients {
                changed += tx.execute(
                    "UPDATE messages SET verdict = ?3, reason = ?4 WHERE id = ?1 AND recipient = ?2",
                    params![id, normalise(recipient), verdict, clip(reason)],
                )?;
            }
            tx.commit()?;
            Ok(changed)
        })
    }

    pub fn remediated(&self, id: &str, recipient: &str) -> Result<()> {
        self.db.with(|conn| {
            conn.execute(
                "UPDATE messages SET remediated_at = ?3 WHERE id = ?1 AND recipient = ?2",
                params![id, normalise(recipient), crate::now()],
            )?;
            Ok(())
        })
    }

    /// Newest first.
    pub fn list(&self, scope: &Scope, query: &MessageQuery) -> Result<Vec<MessageRow>> {
        let mut args: Vec<Sql> = Vec::new();
        let mut sql = format!(
            "SELECT {COLUMNS} FROM messages WHERE {}",
            scope.sql("tenant_id", &mut args)
        );
        let text = |value: &Option<String>| value.clone().filter(|v| !v.trim().is_empty());
        let address = |value: &Option<String>| text(value).map(|v| Sql::from(normalise(&v)));
        for (clause, value) in [
            ("id =", text(&query.id).map(Sql::from)),
            ("mail_from =", address(&query.sender)),
            ("recipient =", address(&query.recipient)),
            ("verdict =", text(&query.verdict).map(Sql::from)),
            ("direction =", text(&query.direction).map(Sql::from)),
            (
                "internet_message_id =",
                text(&query.internet_message_id).map(|v| Sql::from(v.trim().to_string())),
            ),
            ("monitor =", query.monitor.map(Sql::from)),
            ("received_at >=", query.since.map(Sql::from)),
            ("received_at <=", query.until.map(Sql::from)),
        ] {
            if let Some(value) = value {
                args.push(value);
                sql.push_str(&format!(" AND {clause} ?{}", args.len()));
            }
        }
        if let Some(subject) = text(&query.subject) {
            args.push(subject.into());
            sql.push_str(&format!(
                " AND instr(lower(subject), lower(?{})) > 0",
                args.len()
            ));
        }
        if let Some((at, id, recipient)) = query.cursor.as_deref().and_then(parse_cursor) {
            args.extend([Sql::from(at), Sql::from(id), Sql::from(recipient)]);
            let n = args.len();
            sql.push_str(&format!(
                " AND (received_at, id, recipient) < (?{}, ?{}, ?{n})",
                n - 2,
                n - 1
            ));
        }
        let limit = query.limit.unwrap_or(100).clamp(1, 500);
        sql.push_str(&format!(
            " ORDER BY received_at DESC, id DESC, recipient DESC LIMIT {limit}"
        ));
        self.db.search(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(args), row_from)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// How many recipients got each verdict, `since` up to and including `until`.
    pub fn counts(&self, scope: &Scope, since: i64, until: i64) -> Result<Vec<VerdictCount>> {
        let mut args = vec![Sql::from(since), Sql::from(until)];
        let sql = format!(
            "SELECT direction, verdict, monitor, COUNT(*) FROM messages
             WHERE received_at >= ?1 AND received_at <= ?2 AND {}
             GROUP BY direction, verdict, monitor ORDER BY direction, COUNT(*) DESC",
            scope.sql("tenant_id", &mut args)
        );
        self.db.search(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(args), |row| {
                Ok(VerdictCount {
                    direction: row.get(0)?,
                    verdict: row.get(1)?,
                    monitor: row.get(2)?,
                    recipients: row.get(3)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Unix time mail last flowed for the tenant in this direction: inbound
    /// delivered to its servers, or outbound accepted from them. A journal
    /// copy is not mail flowing: it is monitored and never has a delivery.
    /// Purging the log does not forget it.
    pub fn last_flow(&self, tenant: &str, flow: Direction) -> Result<Option<i64>> {
        let column = match flow {
            Direction::Inbound => "delivered_at",
            Direction::Outbound => "received_at",
        };
        self.db.search(|conn| {
            Ok(conn.query_row(
                &format!(
                    "SELECT MAX(last) FROM (
                        SELECT MAX({column}) AS last FROM messages
                        WHERE tenant_id = ?1 AND direction = ?2 AND {FLOWED}
                        UNION ALL
                        SELECT last FROM message_flow WHERE tenant_id = ?1 AND direction = ?2)"
                ),
                [tenant, direction(flow)],
                |row| row.get(0),
            )?)
        })
    }

    pub fn purge(&self, before: i64) -> Result<usize> {
        self.db.with(|conn| {
            let tx = conn.transaction()?;
            tx.execute(
                &format!(
                    "INSERT INTO message_flow (tenant_id, direction, last)
                     SELECT tenant_id, direction, MAX(
                        CASE direction WHEN 'inbound' THEN delivered_at ELSE received_at END) AS at
                     FROM messages
                     WHERE received_at < ?1 AND tenant_id IS NOT NULL AND {FLOWED}
                     GROUP BY tenant_id, direction HAVING at IS NOT NULL
                     ON CONFLICT DO UPDATE SET last = MAX(last, excluded.last)"
                ),
                [before],
            )?;
            tx.execute("DELETE FROM message_copies WHERE made_at < ?1", [before])?;
            let purged = tx.execute("DELETE FROM messages WHERE received_at < ?1", [before])?;
            tx.commit()?;
            Ok(purged)
        })
    }
}

/// Rows of mail that flowed: not a journal copy.
const FLOWED: &str = "(monitor = 0 OR delivery IS NOT NULL)";

/// The message `?1` stands for: itself, unless it is a copy.
const ORIGINAL: &str = "COALESCE((SELECT id FROM message_copies WHERE copy = ?1), ?1)";

pub(crate) const COLUMNS: &str = "id, recipient, tenant_id, direction, mail_from, subject, \
     internet_message_id, verdict, reason, monitor, score, received_at, decided_at, delivery, \
     delivery_detail, delivered_at, remediated_at";

pub(crate) fn row_from(row: &rusqlite::Row) -> rusqlite::Result<MessageRow> {
    Ok(MessageRow {
        id: row.get(0)?,
        recipient: row.get(1)?,
        tenant_id: row.get(2)?,
        direction: row.get(3)?,
        mail_from: row.get(4)?,
        subject: row.get(5)?,
        internet_message_id: row.get(6)?,
        verdict: row.get(7)?,
        reason: row.get(8)?,
        monitor: row.get(9)?,
        score: row.get(10)?,
        received_at: row.get(11)?,
        decided_at: row.get(12)?,
        delivery: row.get(13)?,
        delivery_detail: row.get(14)?,
        delivered_at: row.get(15)?,
        remediated_at: row.get(16)?,
    })
}

fn parse_cursor(cursor: &str) -> Option<(i64, String, String)> {
    let mut parts = cursor.splitn(3, ':');
    let at = parts.next()?.parse().ok()?;
    Some((at, parts.next()?.into(), parts.next()?.into()))
}

fn direction(direction: Direction) -> &'static str {
    match direction {
        Direction::Inbound => "inbound",
        Direction::Outbound => "outbound",
    }
}

fn clip(text: &str) -> String {
    text.chars().take(MAX_TEXT).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log() -> MessageLog {
        MessageLog::new(StateDb::in_memory().unwrap()).unwrap()
    }

    fn put(log: &MessageLog, id: &str, tenant: Option<&str>, rcpts: &[&str], at: i64) {
        log.record(&NewMessage {
            id: &MessageId(id.into()),
            tenant_id: tenant,
            direction: Direction::Inbound,
            mail_from: "Billing@Example.net",
            recipients: &rcpts.iter().map(|r| r.to_string()).collect::<Vec<_>>(),
            subject: "Invoice 100%",
            internet_message_id: "<m1@example.net>",
            verdict: "deliver",
            reason: "",
            monitor: false,
            score: Some(1.5),
            received_at: at,
        })
        .unwrap();
    }

    #[test]
    fn a_message_is_tracked_from_verdict_to_removal() {
        let log = log();
        put(
            &log,
            "M1",
            Some("a"),
            &["Sam@a.example", "kim@a.example"],
            100,
        );
        log.delivery("M1", "sam@A.example", "temp", "451 later")
            .unwrap();
        log.delivery("M1", "sam@a.example", "delivered", "250")
            .unwrap();
        // Recording again keeps the delivery result.
        put(&log, "M1", Some("a"), &["sam@a.example"], 100);
        log.set_verdict("M1", "quarantine", "sandbox: malicious")
            .unwrap();
        log.set_verdict_for("M1", &["KIM@a.example".into()], "deliver", "false alarm")
            .unwrap();
        log.remediated("M1", "sam@a.example").unwrap();
        let rows = log
            .list(
                &Scope::tenant("a"),
                &MessageQuery {
                    recipient: Some("SAM@a.example".into()),
                    ..MessageQuery::default()
                },
            )
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].mail_from, "billing@example.net");
        assert_eq!(rows[0].delivery.as_deref(), Some("delivered"));
        assert!(rows[0].delivered_at.is_some() && rows[0].remediated_at.is_some());
        assert_eq!(rows[0].verdict, "quarantine");
        assert_eq!(
            log.last_flow("a", Direction::Inbound).unwrap(),
            rows[0].delivered_at
        );
        assert_eq!(log.last_flow("a", Direction::Outbound).unwrap(), None);
    }

    #[test]
    fn a_purge_keeps_when_mail_last_flowed() {
        let log = log();
        put(&log, "M1", Some("a"), &["sam@a.example"], 100);
        put(&log, "M2", Some("b"), &["sam@b.example"], 100);
        log.delivery("M1", "sam@a.example", "delivered", "250")
            .unwrap();
        let last = log.last_flow("a", Direction::Inbound).unwrap();
        assert!(last.is_some());
        for _ in 0..2 {
            log.purge(200).unwrap();
            assert_eq!(log.last_flow("a", Direction::Inbound).unwrap(), last);
        }
        assert!(log.of_message("M1").unwrap().is_empty());
        // A journal copy is purged without counting as mail.
        log.record(&NewMessage {
            id: &MessageId("J1".into()),
            tenant_id: Some("a"),
            direction: Direction::Outbound,
            mail_from: "sam@a.example",
            recipients: &["x@example.net".into()],
            subject: "",
            internet_message_id: "",
            verdict: "deliver",
            reason: "",
            monitor: true,
            score: None,
            received_at: 100,
        })
        .unwrap();
        log.purge(200).unwrap();
        assert_eq!(log.last_flow("a", Direction::Outbound).unwrap(), None);
        // Nothing reached the other tenant, and it still says so.
        assert_eq!(log.last_flow("b", Direction::Inbound).unwrap(), None);
    }

    #[test]
    fn a_policy_redirect_target_gets_its_own_row() {
        let log = log();
        put(&log, "M1", Some("a"), &["sam@a.example"], 100);
        log.delivery("M1", "Kim@a.example", "delivered", "250")
            .unwrap();
        log.delivery("unknown", "kim@a.example", "delivered", "250")
            .unwrap();
        let rows = log
            .list(&Scope::tenant("a"), &MessageQuery::default())
            .unwrap();
        let found: Vec<_> = rows
            .iter()
            .map(|r| {
                (
                    r.recipient.as_str(),
                    r.reason.as_str(),
                    r.delivery.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                ("sam@a.example", "", None),
                ("kim@a.example", "added by policy", Some("delivered")),
            ]
        );
    }

    #[test]
    fn a_copy_is_logged_as_the_message_it_stands_for() {
        let log = log();
        let many: Vec<String> = (0..600).map(|n| format!("p{n}@a.example")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        put(&log, "M1", Some("a"), &many, 100);
        log.copied("M1", "C1").unwrap();
        log.copied("M1", "C1").unwrap();
        log.delivery("C1", "p7@a.example", "delivered", "250")
            .unwrap();
        for id in ["M1", "C1"] {
            let rows = log.of_message(id).unwrap();
            assert_eq!(rows.len(), 600);
            let done: Vec<&str> = rows
                .iter()
                .filter(|row| row.delivered_at.is_some())
                .map(|row| row.recipient.as_str())
                .collect();
            assert_eq!(done, ["p7@a.example"]);
        }
        assert!(log.of_message("M2").unwrap().is_empty());
        log.purge(i64::MAX).unwrap();
        assert!(log.of_message("C1").unwrap().is_empty());
    }

    #[test]
    fn a_long_message_id_is_kept_whole() {
        let log = log();
        let id = format!("<{}@example.net>", "x".repeat(700));
        let new = NewMessage {
            id: &MessageId("M1".into()),
            tenant_id: None,
            direction: Direction::Inbound,
            mail_from: "a@example.net",
            recipients: &["sam@a.example".to_string()],
            subject: "",
            internet_message_id: &id,
            verdict: "deliver",
            reason: "",
            monitor: false,
            score: None,
            received_at: 1,
        };
        log.record(&new).unwrap();
        let query = MessageQuery {
            internet_message_id: Some(id.clone()),
            ..MessageQuery::default()
        };
        assert_eq!(
            log.list(&Scope::All, &query).unwrap()[0].internet_message_id,
            id
        );
    }

    #[test]
    fn listing_is_scoped_filtered_and_pages_without_gaps() {
        let log = log();
        for n in 0..7 {
            put(
                &log,
                &format!("A{n}"),
                Some("a"),
                &["x@a.example", "y@a.example"],
                100 + n / 3,
            );
        }
        put(&log, "B1", Some("b"), &["x@b.example"], 500);
        put(&log, "N1", None, &["x@c.example"], 500);
        let mut seen = Vec::new();
        let mut query = MessageQuery {
            limit: Some(4),
            ..MessageQuery::default()
        };
        loop {
            let page = log.list(&Scope::tenant("a"), &query).unwrap();
            let Some(last) = page.last() else { break };
            query.cursor = Some(cursor(last));
            seen.extend(page.into_iter().map(|r| (r.id, r.recipient)));
        }
        assert_eq!(seen.len(), 14);
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), 14);
        assert_eq!(
            log.list(&Scope::All, &MessageQuery::default())
                .unwrap()
                .len(),
            16
        );
        let find = |subject: &str| {
            log.list(
                &Scope::tenant("b"),
                &MessageQuery {
                    subject: Some(subject.into()),
                    ..MessageQuery::default()
                },
            )
            .unwrap()
            .len()
        };
        // A subject search is a plain substring, not a LIKE pattern.
        assert_eq!((find("invoice 100%"), find("inv%100")), (1, 0));
        assert_eq!(log.purge(200).unwrap(), 14);
    }
}
