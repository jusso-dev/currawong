//! `sandbox_cache`: one row per file hash, waiting or finished, and
//! `sandbox_messages`: the messages that were decided, or are still held,
//! without that file's result.
use currawong_store::{Result, StateDb};
use rusqlite::{params, OptionalExtension};

const MIGRATIONS: currawong_store::Migrations = &[(
    "sandbox/1",
    "CREATE TABLE sandbox_cache (
        sha256 TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        name TEXT NOT NULL,
        size INTEGER NOT NULL,
        task_id TEXT,
        score REAL,
        detail TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        tried_at INTEGER NOT NULL DEFAULT 0,
        finished_at INTEGER
    ) WITHOUT ROWID;
    CREATE INDEX sandbox_cache_status ON sandbox_cache (status, tried_at);
    CREATE TABLE sandbox_messages (
        message_id TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        since INTEGER NOT NULL,
        reported_at INTEGER,
        PRIMARY KEY (message_id, sha256)
    ) WITHOUT ROWID;
    CREATE INDEX sandbox_messages_sha256 ON sandbox_messages (sha256);",
)];

/// A failed analysis is tried again for the next message after this long.
const FAILED_TTL_SECS: i64 = 3600;
/// Malicious results do not go stale the way clean ones do. Messages are
/// remembered as long, so mail released from quarantine is still covered.
const RETAIN_SECS: i64 = 30 * 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxStatus {
    /// On our disk, waiting to be submitted.
    Queued,
    /// The sandbox is analysing it.
    Submitted,
    Clean,
    Malicious,
    Failed,
}

impl SandboxStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Submitted => "submitted",
            Self::Clean => "clean",
            Self::Malicious => "malicious",
            Self::Failed => "failed",
        }
    }

    pub fn finished(self) -> bool {
        !matches!(self, Self::Queued | Self::Submitted)
    }

    fn parse(text: &str) -> Self {
        match text {
            "queued" => Self::Queued,
            "submitted" => Self::Submitted,
            "clean" => Self::Clean,
            "malicious" => Self::Malicious,
            _ => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Entry {
    pub status: SandboxStatus,
    pub detail: String,
}

/// A row the background pass has work to do on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Job {
    pub sha256: String,
    pub name: String,
    pub task_id: Option<String>,
}

/// Where a held message stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Wait {
    /// Every file has a row and none has finished badly, so scanning the
    /// message again would change nothing yet.
    pub only_waiting: bool,
    /// Unix time the message started to wait.
    pub since: i64,
}

/// A message decided without a result that has since come back malicious.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Late {
    pub message: String,
    pub sha256: String,
    pub detail: String,
    /// When its delivered copies were last reported.
    pub reported_at: Option<i64>,
}

#[derive(Clone)]
pub struct SandboxCache {
    db: StateDb,
}

impl SandboxCache {
    pub fn new(db: StateDb) -> Result<Self> {
        db.migrate(MIGRATIONS)?;
        Ok(Self { db })
    }

    /// Status of a file, for message details in the admin UI.
    pub fn status(&self, sha256: &str) -> Result<Option<SandboxStatus>> {
        Ok(self.entry(sha256)?.map(|entry| entry.status))
    }

    pub(super) fn entry(&self, sha256: &str) -> Result<Option<Entry>> {
        self.db.with(|conn| {
            Ok(conn
                .prepare_cached("SELECT status, detail FROM sandbox_cache WHERE sha256 = ?1")?
                .query_row([sha256], |row| {
                    Ok(Entry {
                        status: SandboxStatus::parse(&row.get::<_, String>(0)?),
                        detail: row.get(1)?,
                    })
                })
                .optional()?)
        })
    }

    /// Add a file whose bytes are already in the queue directory.
    pub(super) fn queue(&self, sha256: &str, name: &str, size: u64, now: i64) -> Result<()> {
        let size = i64::try_from(size).unwrap_or(i64::MAX);
        self.db.with(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO sandbox_cache (sha256, status, name, size, created_at)
                 VALUES (?1, 'queued', ?2, ?3, ?4)",
                params![sha256, name, size, now],
            )?;
            Ok(())
        })
    }

    pub(super) fn queued_bytes(&self) -> Result<u64> {
        self.db.with(|conn| {
            let bytes: i64 = conn.query_row(
                "SELECT COALESCE(SUM(size), 0) FROM sandbox_cache WHERE status = 'queued'",
                [],
                |row| row.get(0),
            )?;
            Ok(u64::try_from(bytes).unwrap_or(0))
        })
    }

    /// Files queued or being analysed.
    pub fn pending(&self) -> Result<u64> {
        self.db.with(|conn| {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sandbox_cache WHERE status IN ('queued', 'submitted')",
                [],
                |row| row.get(0),
            )?;
            Ok(u64::try_from(count).unwrap_or(0))
        })
    }

    /// Least recently tried first, so one bad file or a rate limit cannot
    /// starve the rest.
    pub(super) fn jobs(&self, status: SandboxStatus) -> Result<Vec<Job>> {
        self.db.with(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT sha256, name, task_id FROM sandbox_cache WHERE status = ?1
                 ORDER BY tried_at, created_at, sha256 LIMIT 500",
            )?;
            let rows = stmt.query_map([status.as_str()], |row| {
                Ok(Job {
                    sha256: row.get(0)?,
                    name: row.get(1)?,
                    task_id: row.get(2)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    pub(super) fn tried(&self, sha256: &str, now: i64) -> Result<()> {
        self.db.with(|conn| {
            conn.execute(
                "UPDATE sandbox_cache SET tried_at = ?2 WHERE sha256 = ?1",
                params![sha256, now],
            )?;
            Ok(())
        })
    }

    pub(super) fn submitted(&self, sha256: &str, task: &str) -> Result<()> {
        self.db.with(|conn| {
            conn.execute(
                "UPDATE sandbox_cache SET status = 'submitted', task_id = ?2 WHERE sha256 = ?1",
                params![sha256, task],
            )?;
            Ok(())
        })
    }

    /// Store a result. Only a malicious one still matters to messages that
    /// were delivered without it.
    pub(super) fn finish(
        &self,
        sha256: &str,
        status: SandboxStatus,
        score: Option<f64>,
        detail: &str,
        now: i64,
    ) -> Result<()> {
        self.db.with(|conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE sandbox_cache SET status = ?2, score = ?3, detail = ?4, finished_at = ?5
                 WHERE sha256 = ?1",
                params![sha256, status.as_str(), score, detail, now],
            )?;
            if status != SandboxStatus::Malicious {
                tx.execute("DELETE FROM sandbox_messages WHERE sha256 = ?1", [sha256])?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    /// Forget a file, so the next message that carries it queues it again.
    pub(super) fn forget(&self, sha256: &str) -> Result<()> {
        self.db.with(|conn| {
            conn.execute("DELETE FROM sandbox_cache WHERE sha256 = ?1", [sha256])?;
            Ok(())
        })
    }

    /// Unfinished files first seen before `before`.
    pub(super) fn overdue(&self, before: i64) -> Result<Vec<String>> {
        self.db.with(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT sha256 FROM sandbox_cache
                 WHERE status IN ('queued', 'submitted') AND created_at < ?1",
            )?;
            let rows = stmt.query_map([before], |row| row.get(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// `message` is being decided without this file's result. Keeps the time
    /// it first was.
    pub(super) fn link(&self, message: &str, sha256: &str, now: i64) -> Result<()> {
        self.db.with(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO sandbox_messages (message_id, sha256, since)
                 VALUES (?1, ?2, ?3)",
                params![message, sha256, now],
            )?;
            Ok(())
        })
    }

    /// The decision about `message` now takes this file's result into account.
    pub(super) fn unlink(&self, message: &str, sha256: &str) -> Result<()> {
        self.db.with(|conn| {
            conn.execute(
                "DELETE FROM sandbox_messages WHERE message_id = ?1 AND sha256 = ?2",
                [message, sha256],
            )?;
            Ok(())
        })
    }

    /// `copy` carries the same files as `message` and was not scanned itself.
    pub(super) fn copy_links(&self, message: &str, copy: &str) -> Result<()> {
        self.db.with(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO sandbox_messages (message_id, sha256, since)
                 SELECT ?2, sha256, since FROM sandbox_messages WHERE message_id = ?1",
                [message, copy],
            )?;
            Ok(())
        })
    }

    /// `None` when the message is not waiting for anything.
    pub(super) fn wait(&self, message: &str) -> Result<Option<Wait>> {
        self.db.with(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT m.since, c.status FROM sandbox_messages m
                 LEFT JOIN sandbox_cache c ON c.sha256 = m.sha256 WHERE m.message_id = ?1",
            )?;
            let rows = stmt
                .query_map([message], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, Option<String>>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let Some(since) = rows.iter().map(|(since, _)| *since).min() else {
                return Ok(None);
            };
            let only_waiting = rows.iter().all(|(_, status)| {
                status
                    .as_deref()
                    .is_some_and(|s| !SandboxStatus::parse(s).finished())
            });
            Ok(Some(Wait {
                only_waiting,
                since,
            }))
        })
    }

    pub(super) fn late(&self) -> Result<Vec<Late>> {
        self.db.with(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT m.message_id, m.sha256, c.detail, m.reported_at FROM sandbox_messages m
                 JOIN sandbox_cache c ON c.sha256 = m.sha256 WHERE c.status = 'malicious'",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(Late {
                    message: row.get(0)?,
                    sha256: row.get(1)?,
                    detail: row.get(2)?,
                    reported_at: row.get(3)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    pub(super) fn reported(&self, message: &str, sha256: &str, now: i64) -> Result<()> {
        self.db.with(|conn| {
            conn.execute(
                "UPDATE sandbox_messages SET reported_at = ?3
                 WHERE message_id = ?1 AND sha256 = ?2",
                params![message, sha256, now],
            )?;
            Ok(())
        })
    }

    /// Drop results that are too old to reuse and messages too old to matter.
    pub(super) fn purge(&self, clean_secs: i64, now: i64) -> Result<()> {
        self.db.with(|conn| {
            for (status, keep) in [
                (SandboxStatus::Clean, clean_secs),
                (SandboxStatus::Failed, FAILED_TTL_SECS),
                (SandboxStatus::Malicious, RETAIN_SECS),
            ] {
                conn.execute(
                    "DELETE FROM sandbox_cache WHERE status = ?1 AND finished_at < ?2",
                    params![status.as_str(), now - keep],
                )?;
            }
            conn.execute(
                "DELETE FROM sandbox_messages WHERE since < ?1",
                [now - RETAIN_SECS],
            )?;
            Ok(())
        })
    }
}
