//! Which messages a policy in a dry run would have acted on, so that whoever
//! tries one can look before they let it act.
//!
//! A policy can match every message, so only the latest matches of each are
//! kept, and beside them a count. Results are those of one version of a policy:
//! [`TrialLog::begin`] drops the others.
use crate::{messages, recipients::normalise, MessageRow, Migrations, Result, Scope, StateDb};
use rusqlite::{params, types::Value as Sql};

const MIGRATIONS: Migrations = &[(
    "trials/1",
    "CREATE TABLE policy_trials (
        owner TEXT NOT NULL,
        policy TEXT NOT NULL,
        version TEXT NOT NULL,
        message_id TEXT NOT NULL,
        recipient TEXT NOT NULL,
        at INTEGER NOT NULL,
        PRIMARY KEY (owner, policy, version, message_id, recipient)
    ) WITHOUT ROWID;
    CREATE INDEX policy_trials_at ON policy_trials (owner, policy, version, at);
    CREATE TABLE policy_trial_counts (
        owner TEXT NOT NULL,
        policy TEXT NOT NULL,
        version TEXT NOT NULL,
        since INTEGER NOT NULL,
        matches INTEGER NOT NULL,
        PRIMARY KEY (owner, policy, version)
    ) WITHOUT ROWID;",
)];

/// Matches kept of one policy, and how often the rest are dropped.
const KEEP: i64 = 1000;
const TRIM_EVERY: i64 = 100;

/// One version of a policy that is tried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trial {
    /// The tenant whose policy it is. `None` for the platform's.
    pub owner: Option<String>,
    pub policy: String,
    pub version: String,
}

impl Trial {
    fn owner(&self) -> &str {
        self.owner.as_deref().unwrap_or_default()
    }
}

/// How often a policy would have acted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrialCount {
    /// Unix seconds: when the gateway began to try this version.
    pub since: i64,
    /// One for each recipient of a message.
    pub matches: i64,
}

#[derive(Clone)]
pub struct TrialLog {
    db: StateDb,
}

impl TrialLog {
    pub fn new(db: StateDb) -> Result<Self> {
        db.migrate(MIGRATIONS)?;
        Ok(Self { db })
    }

    /// The policies that are tried from now on. Those that are tried already go
    /// on, and what is left of any other is dropped.
    pub fn begin(&self, trials: &[Trial], now: i64) -> Result<()> {
        self.db.with(|conn| {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TEMP TABLE IF NOT EXISTS tried (owner TEXT, policy TEXT, version TEXT);
                 DELETE FROM tried;",
            )?;
            for trial in trials {
                let of = params![trial.owner(), trial.policy, trial.version];
                tx.execute("INSERT INTO tried VALUES (?1, ?2, ?3)", of)?;
                tx.execute(
                    "INSERT OR IGNORE INTO policy_trial_counts
                        (owner, policy, version, since, matches) VALUES (?1, ?2, ?3, ?4, 0)",
                    params![trial.owner(), trial.policy, trial.version, now],
                )?;
            }
            for table in ["policy_trials", "policy_trial_counts"] {
                tx.execute(
                    &format!(
                        "DELETE FROM {table} WHERE (owner, policy, version) NOT IN
                            (SELECT owner, policy, version FROM tried)"
                    ),
                    [],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    /// `matches` are the policies that would have acted on message
    /// `message_id`, each with the recipient. A message that is tried again
    /// counts once.
    pub fn record(&self, message_id: &str, matches: &[(Trial, String)], at: i64) -> Result<()> {
        if matches.is_empty() {
            return Ok(());
        }
        self.db.with(|conn| {
            let tx = conn.transaction()?;
            for (trial, recipient) in matches {
                let new = tx
                    .prepare_cached(
                        "INSERT OR IGNORE INTO policy_trials (owner, policy, version, message_id,
                            recipient, at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    )?
                    .execute(params![
                        trial.owner(),
                        trial.policy,
                        trial.version,
                        message_id,
                        normalise(recipient),
                        at
                    ])?;
                if new == 0 {
                    continue;
                }
                let count: i64 = tx
                    .prepare_cached(
                        "INSERT INTO policy_trial_counts (owner, policy, version, since, matches)
                         VALUES (?1, ?2, ?3, ?4, 1)
                         ON CONFLICT DO UPDATE SET matches = matches + 1 RETURNING matches",
                    )?
                    .query_row(
                        params![trial.owner(), trial.policy, trial.version, at],
                        |row| row.get(0),
                    )?;
                if count > KEEP && count % TRIM_EVERY == 0 {
                    tx.execute(
                        "DELETE FROM policy_trials
                         WHERE owner = ?1 AND policy = ?2 AND version = ?3 AND at < (
                            SELECT at FROM policy_trials
                            WHERE owner = ?1 AND policy = ?2 AND version = ?3
                            ORDER BY at DESC LIMIT 1 OFFSET ?4)",
                        params![trial.owner(), trial.policy, trial.version, KEEP - 1],
                    )?;
                }
            }
            tx.commit()?;
            Ok(())
        })
    }

    /// `None` when the gateway does not try this version, or not yet.
    pub fn count(&self, trial: &Trial) -> Result<Option<TrialCount>> {
        self.db.look(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT since, matches FROM policy_trial_counts
                 WHERE owner = ?1 AND policy = ?2 AND version = ?3",
            )?;
            let mut rows = stmt.query(params![trial.owner(), trial.policy, trial.version])?;
            Ok(match rows.next()? {
                Some(row) => Some(TrialCount {
                    since: row.get(0)?,
                    matches: row.get(1)?,
                }),
                None => None,
            })
        })
    }

    /// The latest messages it matched that are still in the message log and
    /// that the caller may see.
    pub fn examples(&self, scope: &Scope, trial: &Trial, limit: usize) -> Result<Vec<MessageRow>> {
        let mut args: Vec<Sql> = vec![
            trial.owner().to_string().into(),
            trial.policy.clone().into(),
            trial.version.clone().into(),
        ];
        let seen = scope.sql("m.tenant_id", &mut args);
        let columns: Vec<String> = messages::COLUMNS
            .split(',')
            .map(|column| format!("m.{}", column.trim()))
            .collect();
        let sql = format!(
            "SELECT {} FROM policy_trials t JOIN messages m
                ON m.id = t.message_id AND m.recipient = t.recipient
             WHERE t.owner = ?1 AND t.policy = ?2 AND t.version = ?3 AND {seen}
             ORDER BY t.at DESC, t.message_id DESC LIMIT {}",
            columns.join(", "),
            limit.clamp(1, 500)
        );
        self.db.search(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(args), messages::row_from)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Drop matches from before `before`. The counts stay.
    pub fn purge(&self, before: i64) -> Result<usize> {
        self.db
            .with(|conn| Ok(conn.execute("DELETE FROM policy_trials WHERE at < ?1", [before])?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NewMessage, State};
    use currawong_core::{Direction, MessageId};

    fn trial(owner: Option<&str>, version: &str) -> Trial {
        Trial {
            owner: owner.map(str::to_string),
            policy: "p".into(),
            version: version.into(),
        }
    }

    fn message(state: &State, id: &str, tenant: &str, recipient: &str) {
        let row = NewMessage {
            id: &MessageId(id.into()),
            tenant_id: Some(tenant),
            direction: Direction::Inbound,
            mail_from: "a@outside.example",
            recipients: &[recipient.to_string()],
            subject: id,
            internet_message_id: "",
            verdict: "deliver",
            reason: "",
            monitor: false,
            score: None,
            received_at: 1,
        };
        state.messages.record(&row).unwrap();
    }

    #[test]
    fn a_message_counts_once_and_is_shown_to_those_who_may_see_it() {
        let state = State::in_memory().unwrap();
        message(&state, "m1", "acme", "sam@acme.example");
        message(&state, "m2", "globex", "pat@globex.example");
        let trials = &state.trials;
        let ours = trial(None, "1");
        trials.begin(std::slice::from_ref(&ours), 5).unwrap();
        let count = trials.count(&ours).unwrap().unwrap();
        assert_eq!((count.since, count.matches), (5, 0));
        let hit = |to: &str| [(ours.clone(), to.to_string())];
        for _ in 0..3 {
            trials.record("m1", &hit("Sam@acme.example"), 10).unwrap();
        }
        trials.record("m2", &hit("pat@globex.example"), 20).unwrap();
        // Matched, and not in the message log any more.
        trials.record("m3", &hit("x@acme.example"), 30).unwrap();
        let count = trials.count(&ours).unwrap().unwrap();
        assert_eq!((count.since, count.matches), (5, 3));
        let ids = |scope: &Scope| -> Vec<String> {
            let rows = trials.examples(scope, &ours, 10).unwrap();
            rows.into_iter().map(|row| row.id).collect()
        };
        assert_eq!(ids(&Scope::All), ["m2", "m1"]);
        assert_eq!(ids(&Scope::tenant("acme")), ["m1"]);
    }

    #[test]
    fn a_changed_policy_starts_again_and_the_others_go_on() {
        let state = State::in_memory().unwrap();
        let trials = &state.trials;
        let (old, new) = (trial(None, "1"), trial(None, "2"));
        // A tenant's policy of the same name is another one.
        let theirs = trial(Some("acme"), "1");
        trials.begin(&[old.clone(), theirs.clone()], 1).unwrap();
        let hits = [
            (old.clone(), "sam@acme.example".to_string()),
            (theirs.clone(), "sam@acme.example".to_string()),
        ];
        trials.record("m1", &hits, 2).unwrap();
        trials.begin(&[new.clone(), theirs.clone()], 3).unwrap();
        // Mail in hand while it changed: not a match of the new one.
        trials.record("m2", &hits[..1], 4).unwrap();
        let count = trials.count(&new).unwrap().unwrap();
        assert_eq!((count.since, count.matches), (3, 0));
        let count = trials.count(&theirs).unwrap().unwrap();
        assert_eq!((count.since, count.matches), (1, 1));
        trials.begin(&[], 5).unwrap();
        for gone in [&old, &new, &theirs] {
            assert_eq!(trials.count(gone).unwrap(), None);
        }
    }

    #[test]
    fn only_the_latest_matches_are_kept_and_the_count_goes_on() {
        let state = State::in_memory().unwrap();
        let ours = trial(None, "1");
        let hit = [(ours.clone(), "sam@acme.example".to_string())];
        for n in 0..KEEP + 250 {
            state.trials.record(&format!("m{n}"), &hit, n).unwrap();
        }
        let count = state.trials.count(&ours).unwrap().unwrap();
        assert_eq!(count.matches, KEEP + 250);
        // The last trim was at 1,200, which left the latest 1,000.
        assert_eq!(state.trials.purge(i64::MAX).unwrap() as i64, KEEP + 50);
    }
}
