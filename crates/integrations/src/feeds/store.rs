//! Indicators on disk, so a restart or a feed that is down does not lose
//! them. Only imports and start-up read this; lookups use the snapshot.
//!
//! The database has one connection, shared with mail processing, so writes
//! go in small batches. An import that stops half way is not wrong, only
//! incomplete: every row stands on its own.
use super::{
    indicator::{Guard, Indicator},
    snapshot::{Entry, Source},
    taxii::Update,
};
use currawong_core::IndicatorKind;
use currawong_store::{Migrations, Result, StateDb};
use rusqlite::{params, OptionalExtension};
use serde::Serialize;

const MIGRATIONS: Migrations = &[(
    "feeds/1",
    // `object` is the STIX id an indicator came from, empty for lists.
    // `run` counts imports per source, to tell what the latest one touched.
    "CREATE TABLE indicators (
        id INTEGER PRIMARY KEY,
        source TEXT NOT NULL,
        object TEXT NOT NULL,
        kind TEXT NOT NULL,
        value TEXT NOT NULL,
        first_seen INTEGER NOT NULL,
        valid_from INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        confidence INTEGER NOT NULL,
        run INTEGER NOT NULL,
        UNIQUE (source, object, kind, value)
    );
    CREATE INDEX indicators_id ON indicators (source, id);
    CREATE INDEX indicators_run ON indicators (source, run);
    CREATE TABLE feed_status (
        name TEXT PRIMARY KEY,
        settings TEXT NOT NULL DEFAULT '',
        cursor TEXT,
        last_attempt INTEGER,
        last_success INTEGER,
        last_error TEXT
    );",
)];

/// Rows written or read while holding the connection.
const BATCH: usize = 1000;

/// How one feed is doing, for the admin UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct FeedStatus {
    pub name: String,
    /// Unix seconds.
    pub last_attempt: Option<i64>,
    pub last_success: Option<i64>,
    /// Why the latest attempt failed. `None` after a success.
    pub last_error: Option<String>,
    /// Indicators in use now.
    pub indicators: u64,
}

#[derive(Default)]
pub(super) struct LastRun {
    pub attempt: Option<i64>,
    pub success: Option<i64>,
    pub failed: bool,
}

#[derive(Clone)]
pub struct FeedStore {
    db: StateDb,
}

impl FeedStore {
    pub fn new(db: StateDb) -> Result<Self> {
        db.migrate(MIGRATIONS)?;
        Ok(Self { db })
    }

    /// Forget feeds that are no longer configured.
    pub async fn keep_only(&self, names: Vec<String>) -> Result<()> {
        let stored: Vec<String> = self
            .db
            .call(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT DISTINCT source FROM indicators UNION SELECT name FROM feed_status",
                )?;
                let rows = stmt.query_map([], |row| row.get(0))?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await?;
        for gone in stored.into_iter().filter(|name| !names.contains(name)) {
            self.delete(&gone, "1").await?;
            self.db
                .call(move |conn| {
                    conn.execute("DELETE FROM feed_status WHERE name = ?1", [gone])?;
                    Ok(())
                })
                .await?;
        }
        Ok(())
    }

    /// Everything `source` lists that is not expired and still passes
    /// `guard`, which may have changed since the import.
    pub async fn load(&self, source: &str, guard: &Guard, now: i64) -> Result<Source> {
        let mut loaded = Source::new(source);
        let mut after = 0;
        loop {
            let name = source.to_string();
            let rows = self
                .db
                .call(move |conn| {
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, kind, value, valid_from, expires_at, confidence
                         FROM indicators WHERE source = ?1 AND id > ?2 ORDER BY id LIMIT ?3",
                    )?;
                    let rows = stmt.query_map(params![name, after, BATCH as i64], |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            Entry {
                                valid_from: row.get(3)?,
                                expires_at: row.get(4)?,
                                confidence: row.get(5)?,
                            },
                        ))
                    })?;
                    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
                })
                .await?;
            let Some((last, ..)) = rows.last() else {
                return Ok(loaded);
            };
            after = *last;
            for (_, kind, value, entry) in rows {
                let Some(kind) = IndicatorKind::parse(&kind) else {
                    continue;
                };
                let indicator = Indicator { kind, value };
                if entry.expires_at > now && guard.check(&indicator).is_ok() {
                    loaded.insert(indicator, entry);
                }
            }
        }
    }

    async fn next_run(&self, source: &str) -> Result<i64> {
        let source = source.to_string();
        self.db
            .call(move |conn| {
                Ok(conn.query_row(
                    "SELECT COALESCE(MAX(run), 0) + 1 FROM indicators WHERE source = ?1",
                    [source],
                    |row| row.get(0),
                )?)
            })
            .await
    }

    /// `source` now lists exactly `indicators`. Ones it listed before keep
    /// their `first_seen`.
    pub async fn replace(
        &self,
        source: &str,
        indicators: impl IntoIterator<Item = Indicator>,
        entry: Entry,
        now: i64,
    ) -> Result<()> {
        let run = self.next_run(source).await?;
        let mut indicators = indicators.into_iter();
        loop {
            let batch: Vec<Indicator> = indicators.by_ref().take(BATCH).collect();
            if batch.is_empty() {
                break;
            }
            let source = source.to_string();
            self.db
                .call(move |conn| {
                    let tx = conn.transaction()?;
                    for indicator in &batch {
                        upsert(&tx, &source, "", indicator, entry, now, run)?;
                    }
                    Ok(tx.commit()?)
                })
                .await?;
        }
        self.delete(source, &format!("run < {run}")).await
    }

    /// Apply changes to single STIX indicators, then drop the oldest rows
    /// past `max`. Returns how many were dropped.
    pub async fn apply(
        &self,
        source: &str,
        updates: Vec<Update>,
        max: usize,
        now: i64,
    ) -> Result<usize> {
        let run = self.next_run(source).await?;
        for batch in updates.chunks(BATCH) {
            let (source, batch) = (source.to_string(), batch.to_vec());
            self.db
                .call(move |conn| {
                    let tx = conn.transaction()?;
                    for update in &batch {
                        let entry = Entry {
                            valid_from: update.valid_from,
                            expires_at: update.expires_at,
                            confidence: update.confidence,
                        };
                        for indicator in &update.indicators {
                            upsert(&tx, &source, &update.id, indicator, entry, now, run)?;
                        }
                        tx.prepare_cached(
                            "DELETE FROM indicators
                             WHERE source = ?1 AND object = ?2 AND run <> ?3",
                        )?
                        .execute(params![source, update.id, run])?;
                    }
                    Ok(tx.commit()?)
                })
                .await?;
        }
        let mut dropped = 0;
        loop {
            let source = source.to_string();
            let deleted = self
                .db
                .call(move |conn| {
                    Ok(conn.execute(
                        "DELETE FROM indicators WHERE id IN (
                            SELECT id FROM indicators WHERE source = ?1
                            ORDER BY run DESC, id DESC LIMIT ?2 OFFSET ?3)",
                        params![source, BATCH as i64, max as i64],
                    )?)
                })
                .await?;
            dropped += deleted;
            if deleted < BATCH {
                return Ok(dropped);
            }
        }
    }

    pub async fn delete_expired(&self, source: &str, now: i64) -> Result<()> {
        self.delete(source, &format!("expires_at <= {now}")).await
    }

    /// `condition` is SQL from this module, never from a feed.
    async fn delete(&self, source: &str, condition: &str) -> Result<()> {
        let sql = format!(
            "DELETE FROM indicators WHERE id IN (
                SELECT id FROM indicators WHERE source = ?1 AND {condition} LIMIT {BATCH})"
        );
        loop {
            let (sql, source) = (sql.clone(), source.to_string());
            if self
                .db
                .call(move |conn| Ok(conn.execute(&sql, [source])?))
                .await?
                < BATCH
            {
                return Ok(());
            }
        }
    }

    /// Where the last complete TAXII import ended, if it was made with the
    /// same `settings`. Others may have left out what these would keep.
    pub async fn cursor(&self, name: &str, settings: &str) -> Result<Option<String>> {
        let (name, settings) = (name.to_string(), settings.to_string());
        self.db
            .call(move |conn| {
                let cursor = conn
                    .query_row(
                        "SELECT cursor FROM feed_status WHERE name = ?1 AND settings = ?2",
                        [name, settings],
                        |row| row.get(0),
                    )
                    .optional()?;
                Ok(cursor.flatten())
            })
            .await
    }

    pub async fn set_cursor(&self, name: &str, settings: &str, cursor: String) -> Result<()> {
        let (name, settings) = (name.to_string(), settings.to_string());
        self.db
            .call(move |conn| {
                conn.execute(
                    "INSERT INTO feed_status (name, settings, cursor) VALUES (?1, ?2, ?3)
                     ON CONFLICT (name) DO UPDATE SET settings = ?2, cursor = ?3",
                    [name, settings, cursor],
                )?;
                Ok(())
            })
            .await
    }

    pub async fn finished(&self, name: &str, now: i64, error: Option<String>) -> Result<()> {
        let name = name.to_string();
        self.db
            .call(move |conn| {
                conn.execute(
                    "INSERT INTO feed_status (name, last_attempt, last_success, last_error)
                     VALUES (?1, ?2, CASE WHEN ?3 IS NULL THEN ?2 END, ?3)
                     ON CONFLICT (name) DO UPDATE SET last_attempt = ?2, last_error = ?3,
                        last_success = CASE WHEN ?3 IS NULL THEN ?2 ELSE last_success END",
                    params![name, now, error],
                )?;
                Ok(())
            })
            .await
    }

    /// When `name` was last tried and last worked. Cheaper than
    /// [`Self::statuses`], which counts.
    pub(super) async fn last_run(&self, name: &str) -> Result<Option<LastRun>> {
        let name = name.to_string();
        self.db
            .call(move |conn| {
                Ok(conn
                    .query_row(
                        "SELECT last_attempt, last_success, last_error IS NOT NULL
                         FROM feed_status WHERE name = ?1",
                        [name],
                        |row| {
                            Ok(LastRun {
                                attempt: row.get(0)?,
                                success: row.get(1)?,
                                failed: row.get(2)?,
                            })
                        },
                    )
                    .optional()?)
            })
            .await
    }

    /// Every feed that has been tried, by name.
    pub async fn statuses(&self, now: i64) -> Result<Vec<FeedStatus>> {
        self.db
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT name, last_attempt, last_success, last_error,
                        (SELECT COUNT(*) FROM indicators WHERE source = name
                         AND valid_from <= ?1 AND expires_at > ?1)
                     FROM feed_status ORDER BY name",
                )?;
                let rows = stmt.query_map([now], |row| {
                    Ok(FeedStatus {
                        name: row.get(0)?,
                        last_attempt: row.get(1)?,
                        last_success: row.get(2)?,
                        last_error: row.get(3)?,
                        indicators: row.get::<_, i64>(4)?.unsigned_abs(),
                    })
                })?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await
    }
}

fn upsert(
    tx: &rusqlite::Transaction<'_>,
    source: &str,
    object: &str,
    indicator: &Indicator,
    entry: Entry,
    now: i64,
    run: i64,
) -> Result<()> {
    tx.prepare_cached(
        "INSERT INTO indicators
            (source, object, kind, value, first_seen, valid_from, expires_at, confidence, run)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT (source, object, kind, value) DO UPDATE SET
            valid_from = ?6, expires_at = ?7, confidence = ?8, run = ?9",
    )?
    .execute(params![
        source,
        object,
        indicator.kind.as_str(),
        indicator.value,
        now,
        entry.valid_from,
        entry.expires_at,
        entry.confidence,
        run
    ])?;
    Ok(())
}
