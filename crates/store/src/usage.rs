//! Monthly usage per tenant, for an MSP's billing. Counted from the message
//! log each hour and kept after the log's rows expire.
use crate::{Migrations, Result, Scope, StateDb};
use rusqlite::{params, types::Value as Sql};
use serde::Serialize;
use time::{Date, Month, OffsetDateTime};
use utoipa::ToSchema;

const MIGRATIONS: Migrations = &[(
    "usage/1",
    "CREATE TABLE usage_monthly (
        tenant_id TEXT NOT NULL,
        month TEXT NOT NULL,
        active_recipients INTEGER NOT NULL,
        messages_in INTEGER NOT NULL,
        messages_out INTEGER NOT NULL,
        PRIMARY KEY (tenant_id, month)
    ) WITHOUT ROWID;",
)];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Usage {
    pub tenant_id: String,
    /// `YYYY-MM`, UTC.
    pub month: String,
    /// Distinct addresses of the tenant that had mail delivered to them.
    pub active_recipients: i64,
    /// Messages received for the tenant, whatever the verdict.
    pub messages_in: i64,
    pub messages_out: i64,
}

#[derive(Clone)]
pub struct UsageStore {
    db: StateDb,
}

impl UsageStore {
    /// The message log's tables must exist first.
    pub fn new(db: StateDb) -> Result<Self> {
        db.migrate(MIGRATIONS)?;
        Ok(Self { db })
    }

    /// Count the month `now` is in and the one before, which may still have
    /// gained messages since the last pass. Counts never go down, so a short
    /// log retention cannot erase usage that was already counted.
    pub fn roll_up(&self, now: OffsetDateTime) -> Result<()> {
        let this = now.date().replace_day(1).expect("every month has a first");
        let last = this
            .previous_day()
            .and_then(|day| day.replace_day(1).ok())
            .unwrap_or(this);
        for first in [last, this] {
            let (from, until) = (start(first), start(next_month(first)));
            self.db.with(|conn| {
                conn.execute(
                    "INSERT INTO usage_monthly
                     SELECT tenant_id, ?1,
                        COUNT(DISTINCT CASE WHEN direction = 'inbound' AND verdict = 'deliver'
                              AND NOT monitor THEN recipient END),
                        COUNT(DISTINCT CASE WHEN direction = 'inbound' THEN id END),
                        COUNT(DISTINCT CASE WHEN direction = 'outbound' THEN id END)
                     FROM messages
                     WHERE tenant_id IS NOT NULL AND received_at >= ?2 AND received_at < ?3
                     GROUP BY tenant_id
                     ON CONFLICT (tenant_id, month) DO UPDATE SET
                        active_recipients = MAX(active_recipients, excluded.active_recipients),
                        messages_in = MAX(messages_in, excluded.messages_in),
                        messages_out = MAX(messages_out, excluded.messages_out)",
                    params![label(first), from, until],
                )?;
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Newest month first. `month` is `YYYY-MM`.
    pub fn list(&self, scope: &Scope, month: Option<&str>) -> Result<Vec<Usage>> {
        let mut args: Vec<Sql> = Vec::new();
        let mut sql = format!(
            "SELECT tenant_id, month, active_recipients, messages_in, messages_out
             FROM usage_monthly WHERE {}",
            scope.sql("tenant_id", &mut args)
        );
        if let Some(month) = month {
            args.push(month.to_string().into());
            sql.push_str(&format!(" AND month = ?{}", args.len()));
        }
        sql.push_str(" ORDER BY month DESC, tenant_id LIMIT 5000");
        self.db.search(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(args), |row| {
                Ok(Usage {
                    tenant_id: row.get(0)?,
                    month: row.get(1)?,
                    active_recipients: row.get(2)?,
                    messages_in: row.get(3)?,
                    messages_out: row.get(4)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }
}

fn next_month(first: Date) -> Date {
    let year = first.year() + i32::from(first.month() == Month::December);
    Date::from_calendar_date(year, first.month().next(), 1).expect("the first is valid")
}

fn start(date: Date) -> i64 {
    date.midnight().assume_utc().unix_timestamp()
}

fn label(first: Date) -> String {
    format!("{:04}-{:02}", first.year(), u8::from(first.month()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MessageLog, NewMessage};
    use currawong_core::{Direction, MessageId};
    use time::macros::datetime;

    #[test]
    fn a_month_counts_messages_once_and_survives_the_log_purge() {
        let db = StateDb::in_memory().unwrap();
        let log = MessageLog::new(db.clone()).unwrap();
        let usage = UsageStore::new(db).unwrap();
        let put = |id: &str, dir, verdict: &str, rcpts: &[&str], at: OffsetDateTime| {
            log.record(&NewMessage {
                id: &MessageId(id.into()),
                tenant_id: Some("acme"),
                direction: dir,
                mail_from: "a@x.example",
                recipients: &rcpts.iter().map(|r| r.to_string()).collect::<Vec<_>>(),
                subject: "",
                internet_message_id: "",
                verdict,
                reason: "",
                monitor: false,
                score: None,
                received_at: at.unix_timestamp(),
            })
            .unwrap();
        };
        let dec = datetime!(2026-12-31 23:59:59 UTC);
        put(
            "1",
            Direction::Inbound,
            "deliver",
            &["a@acme.example", "b@acme.example"],
            dec,
        );
        put(
            "2",
            Direction::Inbound,
            "quarantine",
            &["c@acme.example"],
            dec,
        );
        put("3", Direction::Outbound, "deliver", &["x@y.example"], dec);
        put(
            "4",
            Direction::Inbound,
            "deliver",
            &["a@acme.example"],
            datetime!(2027-01-01 00:00 UTC),
        );
        usage.roll_up(datetime!(2027-01-02 00:00 UTC)).unwrap();
        let row = |month: &str| {
            usage
                .list(&Scope::tenant("acme"), Some(month))
                .unwrap()
                .remove(0)
        };
        let december = row("2026-12");
        assert_eq!(
            (
                december.active_recipients,
                december.messages_in,
                december.messages_out
            ),
            (2, 2, 1)
        );
        assert_eq!(row("2027-01").messages_in, 1);
        log.purge(i64::MAX).unwrap();
        usage.roll_up(datetime!(2027-01-03 00:00 UTC)).unwrap();
        assert_eq!(row("2026-12"), december);
        assert!(usage
            .list(&Scope::tenant("bravo"), None)
            .unwrap()
            .is_empty());
    }
}
