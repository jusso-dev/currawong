//! Mail that was turned away while its sender was still connected. The
//! gateway never took it, so the message log does not have it, and this is
//! where to look when somebody asks why an email did not arrive.
//!
//! Anyone can cause refusals, as many as they like. The same one on the same
//! day is one row with a count, the caller limits how many different ones it
//! writes, and [`RefusalLog::purge`] limits how many are kept.
use crate::{recipients::normalise, Migrations, Result, Scope, StateDb};
use rusqlite::{params, types::Value as Sql};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

const MIGRATIONS: Migrations = &[(
    "refusals/1",
    "CREATE TABLE refusals (
        id INTEGER PRIMARY KEY,
        day INTEGER NOT NULL,
        tenant_id TEXT,
        ip TEXT NOT NULL,
        helo TEXT NOT NULL,
        mail_from TEXT NOT NULL,
        recipient TEXT NOT NULL,
        reply TEXT NOT NULL,
        times INTEGER NOT NULL,
        first_at INTEGER NOT NULL,
        last_at INTEGER NOT NULL
    );
    CREATE UNIQUE INDEX refusals_same ON refusals
        (day, recipient, mail_from, ip, reply, COALESCE(tenant_id, ''));
    CREATE INDEX refusals_tenant ON refusals (tenant_id, last_at);
    CREATE INDEX refusals_last ON refusals (last_at);",
)];

/// Rows kept, however short a time that turns out to be: in all, and of one
/// tenant, so that an attack on it does not push out the others'.
pub const MAX_ROWS: i64 = 200_000;
pub const MAX_TENANT_ROWS: i64 = 20_000;
/// Of each text that the sender chose.
const MAX_TEXT: usize = 512;

/// The same refusal, `times` over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRefusal {
    /// Whose mail it would have been. `None` when nobody here is concerned,
    /// or the sender did not get as far as saying.
    pub tenant_id: Option<String>,
    pub ip: String,
    pub helo: String,
    /// `<>` for the null sender. Empty when it was not given.
    pub mail_from: String,
    /// Empty when it was not given.
    pub recipient: String,
    /// What the sender's server was told.
    pub reply: String,
    pub times: i64,
    /// Unix seconds.
    pub first_at: i64,
    pub last_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct RefusalRow {
    pub id: i64,
    pub tenant_id: Option<String>,
    /// The server that tried to deliver.
    pub ip: String,
    /// The name it gave.
    pub helo: String,
    /// `<>` for a bounce or notice. Empty when the server was turned away
    /// before it said.
    pub mail_from: String,
    /// Empty when the server was turned away before it said.
    pub recipient: String,
    /// The answer it got. One that starts with 4 asks it to try again later.
    pub reply: String,
    /// How often on that day.
    pub times: i64,
    /// Unix seconds.
    pub first_at: i64,
    pub last_at: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RefusalQuery {
    /// An address, or a domain for everyone in it and below it.
    pub sender: Option<String>,
    pub recipient: Option<String>,
    pub ip: Option<String>,
    /// Refusals between these, also when more came before or after.
    pub since: Option<i64>,
    pub until: Option<i64>,
    pub cursor: Option<String>,
    pub limit: Option<usize>,
}

/// As it is stored and looked for. The null sender stays what it is.
fn address(text: &str) -> String {
    match text.trim() {
        "<>" => "<>".into(),
        text => normalise(text),
    }
}

/// For the page after `row`.
pub fn cursor(row: &RefusalRow) -> String {
    format!("{}.{}", row.last_at, row.id)
}

#[derive(Clone)]
pub struct RefusalLog {
    db: StateDb,
}

impl RefusalLog {
    pub fn new(db: StateDb) -> Result<Self> {
        db.migrate(MIGRATIONS)?;
        Ok(Self { db })
    }

    /// All or none of them.
    pub fn record(&self, refusals: &[NewRefusal]) -> Result<()> {
        let short = |text: &str| -> String {
            text.chars()
                .filter(|c| !c.is_control())
                .take(MAX_TEXT)
                .collect()
        };
        self.db.with(|conn| {
            let tx = conn.transaction()?;
            {
                let mut insert = tx.prepare_cached(
                    "INSERT INTO refusals (day, tenant_id, ip, helo, mail_from, recipient,
                        reply, times, first_at, last_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                     ON CONFLICT DO UPDATE SET times = times + excluded.times,
                        last_at = MAX(last_at, excluded.last_at)",
                )?;
                for new in refusals {
                    insert.execute(params![
                        new.last_at.div_euclid(86_400),
                        new.tenant_id,
                        new.ip,
                        short(&new.helo),
                        short(&address(&new.mail_from)),
                        short(&normalise(&new.recipient)),
                        short(&new.reply),
                        new.times,
                        new.first_at,
                        new.last_at,
                    ])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
    }

    /// Latest first.
    pub fn list(&self, scope: &Scope, query: &RefusalQuery) -> Result<Vec<RefusalRow>> {
        let mut args: Vec<Sql> = Vec::new();
        let mut sql = format!(
            "SELECT id, tenant_id, ip, helo, mail_from, recipient, reply, times, first_at, last_at
             FROM refusals WHERE {}",
            scope.sql("tenant_id", &mut args)
        );
        let text = |value: &Option<String>| {
            let value = value.as_deref().unwrap_or_default().trim();
            (!value.is_empty()).then(|| address(value))
        };
        for (column, value) in [
            ("mail_from", &query.sender),
            ("recipient", &query.recipient),
        ] {
            let Some(value) = text(value) else { continue };
            let domain = value.trim_start_matches('@');
            let ends = |sql: &mut String, args: &mut Vec<Sql>, end: String| {
                args.push(end.into());
                let n = args.len();
                sql.push_str(&format!("substr({column}, -length(?{n})) = ?{n}"));
            };
            if value == "<>" || domain.contains('@') {
                args.push(value.into());
                sql.push_str(&format!(" AND {column} = ?{}", args.len()));
            } else {
                sql.push_str(" AND (");
                ends(&mut sql, &mut args, format!("@{domain}"));
                sql.push_str(" OR ");
                ends(&mut sql, &mut args, format!(".{domain}"));
                sql.push(')');
            }
        }
        for (clause, value) in [
            ("ip =", text(&query.ip).map(Sql::from)),
            ("last_at >=", query.since.map(Sql::from)),
            ("first_at <=", query.until.map(Sql::from)),
        ] {
            if let Some(value) = value {
                args.push(value);
                sql.push_str(&format!(" AND {clause} ?{}", args.len()));
            }
        }
        let after = query.cursor.as_deref().and_then(|text| {
            let (at, id) = text.split_once('.')?;
            Some((at.parse::<i64>().ok()?, id.parse::<i64>().ok()?))
        });
        if let Some((at, id)) = after {
            args.extend([Sql::from(at), Sql::from(id)]);
            let n = args.len();
            sql.push_str(&format!(" AND (last_at, id) < (?{}, ?{n})", n - 1));
        }
        let limit = query.limit.unwrap_or(100).clamp(1, 500);
        sql.push_str(&format!(" ORDER BY last_at DESC, id DESC LIMIT {limit}"));
        self.db.search(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(args), |row| {
                Ok(RefusalRow {
                    id: row.get(0)?,
                    tenant_id: row.get(1)?,
                    ip: row.get(2)?,
                    helo: row.get(3)?,
                    mail_from: row.get(4)?,
                    recipient: row.get(5)?,
                    reply: row.get(6)?,
                    times: row.get(7)?,
                    first_at: row.get(8)?,
                    last_at: row.get(9)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Drop what was last seen before `before`, then the oldest beyond
    /// `each` for a tenant and beyond `keep` in all.
    pub fn purge(&self, before: i64, each: i64, keep: i64) -> Result<usize> {
        self.db.with(|conn| {
            let old = conn.execute("DELETE FROM refusals WHERE last_at < ?1", [before])?;
            let over = conn.execute(
                "DELETE FROM refusals WHERE id IN (SELECT id FROM (
                    SELECT id, ROW_NUMBER() OVER (PARTITION BY tenant_id
                        ORDER BY last_at DESC, id DESC) AS place FROM refusals)
                    WHERE place > ?1)",
                [each],
            )?;
            let rest = conn.execute(
                "DELETE FROM refusals WHERE id IN (SELECT id FROM refusals
                    ORDER BY last_at DESC, id DESC LIMIT -1 OFFSET ?1)",
                [keep],
            )?;
            Ok(old + over + rest)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;

    fn refusal(tenant: Option<&str>, from: &str, to: &str, at: i64) -> NewRefusal {
        NewRefusal {
            tenant_id: tenant.map(str::to_string),
            ip: "192.0.2.7".into(),
            helo: "mail.outside.example".into(),
            mail_from: from.into(),
            recipient: to.into(),
            reply: "550 5.1.1 no such user".into(),
            times: 1,
            first_at: at,
            last_at: at,
        }
    }

    fn log() -> RefusalLog {
        RefusalLog::new(StateDb::in_memory().unwrap()).unwrap()
    }

    fn search(log: &RefusalLog, scope: &Scope, query: RefusalQuery) -> Vec<(String, i64)> {
        let rows = log.list(scope, &query).unwrap();
        rows.into_iter().map(|r| (r.mail_from, r.times)).collect()
    }

    #[test]
    fn repeats_on_a_day_are_one_row() {
        let log = log();
        let at = 100 * DAY;
        let same = |at| refusal(Some("acme"), "A@Outside.example", "sam@acme.example", at);
        log.record(&[same(at), same(at + 60)]).unwrap();
        log.record(&[same(at + 120), same(at + DAY)]).unwrap();
        let rows = log.list(&Scope::All, &RefusalQuery::default()).unwrap();
        let seen: Vec<_> = rows
            .iter()
            .map(|r| (r.times, r.first_at, r.last_at))
            .collect();
        assert_eq!(seen, [(1, at + DAY, at + DAY), (3, at, at + 120)]);
        assert_eq!(rows[0].mail_from, "a@outside.example");
    }

    #[test]
    fn a_tenant_sees_only_its_own_and_can_search_by_domain() {
        let log = log();
        log.record(&[
            refusal(Some("acme"), "a@one.example", "sam@acme.example", 1),
            refusal(Some("acme"), "b@notone.example", "sam@acme.example", 2),
            refusal(Some("globex"), "c@one.example", "pat@globex.example", 3),
            refusal(None, "", "", 4),
            refusal(Some("acme"), "<>", "x\r\ny@acme.example", 5),
        ])
        .unwrap();
        let acme = Scope::tenant("acme");
        let by = |sender: &str| RefusalQuery {
            sender: Some(sender.into()),
            ..Default::default()
        };
        assert_eq!(search(&log, &acme, RefusalQuery::default()).len(), 3);
        assert_eq!(search(&log, &Scope::All, RefusalQuery::default()).len(), 5);
        assert_eq!(
            search(&log, &acme, by("One.example")),
            [("a@one.example".into(), 1)]
        );
        assert_eq!(search(&log, &acme, by("@one.example")).len(), 1);
        // Bulk mail comes from an address below the domain people know.
        assert_eq!(search(&log, &acme, by("example")).len(), 2);
        assert_eq!(search(&log, &acme, by("c@one.example")), []);
        assert_eq!(search(&log, &acme, by("<>")), [("<>".into(), 1)]);
        let odd = log.list(&acme, &by("<>")).unwrap();
        assert_eq!(odd[0].recipient, "xy@acme.example");
    }

    #[test]
    fn one_tenants_rows_do_not_push_out_anothers() {
        let log = log();
        log.record(&[refusal(
            Some("globex"),
            "a@one.example",
            "pat@globex.example",
            1,
        )])
        .unwrap();
        let attack: Vec<_> = (0..50)
            .map(|n| {
                refusal(
                    Some("acme"),
                    &format!("s{n}@x.example"),
                    "sam@acme.example",
                    9,
                )
            })
            .collect();
        log.record(&attack).unwrap();
        assert_eq!(log.purge(0, 10, 20).unwrap(), 40);
        let kept = search(&log, &Scope::tenant("globex"), RefusalQuery::default());
        assert_eq!(kept.len(), 1);
        // Two tenants behind one address each have their own row.
        let mut same = refusal(Some("acme"), "a@one.example", "x@y.example", 9);
        log.record(std::slice::from_ref(&same)).unwrap();
        same.tenant_id = Some("globex".into());
        log.record(&[same]).unwrap();
        let kept = search(&log, &Scope::tenant("globex"), RefusalQuery::default());
        assert_eq!(kept.len(), 2);
    }

    #[test]
    fn a_period_finds_what_went_on_during_it() {
        let log = log();
        let long = NewRefusal {
            first_at: 100,
            last_at: 300,
            ..refusal(None, "a@one.example", "", 0)
        };
        log.record(&[long]).unwrap();
        let during = |since, until| RefusalQuery {
            since: Some(since),
            until: Some(until),
            ..Default::default()
        };
        assert_eq!(search(&log, &Scope::All, during(150, 200)).len(), 1);
        assert_eq!(search(&log, &Scope::All, during(0, 99)).len(), 0);
        assert_eq!(search(&log, &Scope::All, during(301, 400)).len(), 0);
    }

    #[test]
    fn pages_follow_each_other_and_old_rows_go() {
        let log = log();
        let many: Vec<_> = (0..25)
            .map(|n| refusal(None, &format!("s{n}@x.example"), "", n / 2))
            .collect();
        log.record(&many).unwrap();
        let (mut seen, mut query) = (Vec::new(), RefusalQuery::default());
        query.limit = Some(10);
        loop {
            let page = log.list(&Scope::All, &query).unwrap();
            let Some(last) = page.last() else { break };
            query.cursor = Some(cursor(last));
            seen.extend(page.into_iter().map(|row| row.id));
        }
        assert_eq!(seen, (1..=25).rev().collect::<Vec<i64>>());
        assert_eq!(log.purge(2, 1000, 1000).unwrap(), 4);
        assert_eq!(log.purge(0, 1000, 5).unwrap(), 16);
        let left = log.list(&Scope::All, &RefusalQuery::default()).unwrap();
        assert_eq!(left.len(), 5);
        assert_eq!(left[0].last_at, 12);
    }
}
