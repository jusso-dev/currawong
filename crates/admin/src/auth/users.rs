//! Accounts, sessions and API tokens in the state database. Passwords are
//! Argon2id hashes, TOTP seeds are sealed, and session and API tokens are
//! stored as SHA-256 digests, so a copy of the database signs nobody in.
use super::{random_token, totp};
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use currawong_quarantine::Role;
use currawong_store::{Migrations, Result as StoreResult, Scope, Sealer, StateDb, StoreError};
use rusqlite::{params, types::Value as Sql, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use utoipa::ToSchema;

const MIGRATIONS: Migrations = &[(
    "admin/1",
    "CREATE TABLE admin_users (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        role TEXT NOT NULL,
        tenant_id TEXT REFERENCES tenants (id),
        password_hash TEXT,
        must_change INTEGER NOT NULL DEFAULT 0,
        totp_secret BLOB,
        totp_last_step INTEGER NOT NULL DEFAULT 0,
        oidc_issuer TEXT,
        oidc_subject TEXT,
        disabled INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        last_login_at INTEGER
    );
    CREATE UNIQUE INDEX admin_users_oidc ON admin_users (oidc_issuer, oidc_subject)
        WHERE oidc_subject IS NOT NULL;
    CREATE TABLE admin_sessions (
        token_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES admin_users (id) ON DELETE CASCADE,
        csrf TEXT NOT NULL,
        stage TEXT NOT NULL,
        enrol_secret BLOB,
        created_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL
    );
    CREATE INDEX admin_sessions_user ON admin_sessions (user_id);
    CREATE TABLE admin_tokens (
        id TEXT PRIMARY KEY,
        token_hash TEXT NOT NULL UNIQUE,
        user_id TEXT NOT NULL REFERENCES admin_users (id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        read_only INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        last_used_at INTEGER
    );",
)];

pub const TOKEN_PREFIX: &str = "cwk_";
pub const MIN_PASSWORD: usize = 12;
const MAX_PASSWORD: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct User {
    pub id: String,
    pub email: String,
    pub name: String,
    /// `platform_admin`, `msp_admin`, `tenant_admin`, `auditor` or `end_user`.
    #[schema(value_type = String)]
    pub role: Role,
    pub tenant_id: Option<String>,
    pub disabled: bool,
    /// Signs in with a password held here, rather than single sign-on only.
    pub has_password: bool,
    pub has_totp: bool,
    pub must_change_password: bool,
    pub sso_linked: bool,
    pub created_at: i64,
    pub last_login_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct NewUser {
    pub email: String,
    pub name: String,
    pub role: Role,
    pub tenant_id: Option<String>,
}

/// How far a session has got. Only `Full` can use the API or the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Password accepted; an authenticator code is needed.
    Totp,
    /// Password accepted; no authenticator is set up yet.
    Enrol,
    /// A one-time password was used and must be replaced.
    ChangePassword,
    Full,
}

impl Stage {
    fn as_str(self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::Enrol => "enrol",
            Self::ChangePassword => "password",
            Self::Full => "full",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [Self::Totp, Self::Enrol, Self::ChangePassword, Self::Full]
            .into_iter()
            .find(|stage| stage.as_str() == text)
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    pub user: User,
    pub csrf: String,
    pub stage: Stage,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ApiToken {
    pub id: String,
    pub name: String,
    pub read_only: bool,
    pub created_at: i64,
    pub expires_at: i64,
    pub last_used_at: Option<i64>,
}

/// Session lifetimes in seconds.
#[derive(Debug, Clone, Copy)]
pub struct Lifetimes {
    pub idle: i64,
    pub max: i64,
}

/// A half-finished sign-in is dropped after this long.
const SIGN_IN_SECS: i64 = 10 * 60;

#[derive(Clone)]
pub struct UserStore {
    db: StateDb,
    sealer: Sealer,
    lifetimes: Lifetimes,
}

fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

pub fn normalise_email(email: &str) -> String {
    email.trim().to_lowercase()
}

pub fn valid_email(email: &str) -> bool {
    let bad = |c: char| c.is_whitespace() || c.is_control() || "<>\"'(),;:\\".contains(c);
    email.len() <= 254
        && !email.contains(bad)
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && domain.contains('.') && !domain.contains('@')
        })
}

/// Length is what matters (NIST SP 800-63B); the address is refused because
/// it is the first guess.
pub fn check_password(password: &str, email: &str) -> Result<(), String> {
    let length = password.chars().count();
    if length < MIN_PASSWORD {
        return Err(format!("use at least {MIN_PASSWORD} characters"));
    }
    if length > MAX_PASSWORD {
        return Err(format!("use at most {MAX_PASSWORD} characters"));
    }
    let lower = password.to_lowercase();
    let local = email.split('@').next().unwrap_or_default();
    if lower.contains(&email.to_lowercase())
        || (local.len() >= 5 && lower.contains(&local.to_lowercase()))
    {
        return Err("do not use your email address in the password".into());
    }
    if lower
        .chars()
        .collect::<std::collections::HashSet<_>>()
        .len()
        < 5
    {
        return Err("use more different characters".into());
    }
    Ok(())
}

/// Slow on purpose: call on a blocking thread.
pub fn hash_password(password: &str) -> StoreResult<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|err| StoreError::Other(err.to_string()))
}

fn password_matches(hash: Option<&str>, password: &str) -> bool {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let dummy = DUMMY.get_or_init(|| hash_password(&random_token()).unwrap_or_default());
    // An unknown account costs the same as a wrong password.
    let verified = PasswordHash::new(hash.unwrap_or(dummy)).is_ok_and(|parsed| {
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    });
    verified && hash.is_some()
}

impl UserStore {
    /// The tenants table must exist first.
    pub fn new(db: StateDb, sealer: Sealer, lifetimes: Lifetimes) -> StoreResult<Self> {
        db.migrate(MIGRATIONS)?;
        Ok(Self {
            db,
            sealer,
            lifetimes,
        })
    }

    /// `Ok(None)` when the address is taken.
    pub fn create(&self, new: &NewUser, password: Option<&str>) -> StoreResult<Option<User>> {
        let hash = password.map(hash_password).transpose()?;
        let id = ulid::Ulid::new().to_string();
        let added = self.db.with(|conn| {
            Ok(conn.execute(
                "INSERT OR IGNORE INTO admin_users
                    (id, email, name, role, tenant_id, password_hash, must_change, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    id,
                    normalise_email(&new.email),
                    new.name.trim(),
                    new.role.as_str(),
                    new.tenant_id,
                    hash,
                    hash.is_some(),
                    now()
                ],
            )?)
        })?;
        if added == 0 {
            return Ok(None);
        }
        self.get(&id)
    }

    pub fn get(&self, id: &str) -> StoreResult<Option<User>> {
        self.one("id", id)
    }

    pub fn by_email(&self, email: &str) -> StoreResult<Option<User>> {
        self.one("email", &normalise_email(email))
    }

    fn one(&self, column: &str, value: &str) -> StoreResult<Option<User>> {
        self.db.with(|conn| {
            Ok(conn
                .query_row(
                    &format!("SELECT {USER_COLUMNS} FROM admin_users u WHERE u.{column} = ?1"),
                    [value],
                    |row| user_from(row, 0),
                )
                .optional()?)
        })
    }

    pub fn list(&self, scope: &Scope) -> StoreResult<Vec<User>> {
        let mut args: Vec<Sql> = Vec::new();
        let sql = format!(
            "SELECT {USER_COLUMNS} FROM admin_users u WHERE {} ORDER BY u.email",
            scope.sql("u.tenant_id", &mut args)
        );
        self.db.with(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(args), |row| user_from(row, 0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Name, role, tenant and disabled. Signs the user out everywhere when
    /// anything but the name changed. `false` when it would leave no working
    /// platform administrator.
    pub fn update(&self, user: &User) -> StoreResult<bool> {
        self.guarded(&user.id, |tx| {
            tx.execute(
                "DELETE FROM admin_sessions WHERE user_id = ?1 AND EXISTS (
                    SELECT 1 FROM admin_users WHERE id = ?1
                    AND (role <> ?2 OR tenant_id IS NOT ?3 OR disabled <> ?4))",
                params![user.id, user.role.as_str(), user.tenant_id, user.disabled],
            )?;
            tx.execute(
                "UPDATE admin_users SET name = ?2, role = ?3, tenant_id = ?4, disabled = ?5
                 WHERE id = ?1",
                params![
                    user.id,
                    user.name.trim(),
                    user.role.as_str(),
                    user.tenant_id,
                    user.disabled
                ],
            )?;
            Ok(())
        })
    }

    pub fn delete(&self, id: &str) -> StoreResult<bool> {
        self.guarded(id, |tx| {
            tx.execute("DELETE FROM admin_users WHERE id = ?1", [id])?;
            Ok(())
        })
    }

    /// Apply `change`, then keep it only if a platform administrator who can
    /// sign in is left, or there was none before.
    fn guarded(
        &self,
        _id: &str,
        change: impl FnOnce(&rusqlite::Transaction) -> rusqlite::Result<()>,
    ) -> StoreResult<bool> {
        const ADMINS: &str = "SELECT COUNT(*) FROM admin_users
             WHERE role = 'platform_admin' AND NOT disabled";
        self.db.with(|conn| {
            let tx = conn.transaction()?;
            let count = |tx: &rusqlite::Transaction| -> rusqlite::Result<i64> {
                tx.query_row(ADMINS, [], |row| row.get(0))
            };
            let before = count(&tx)?;
            change(&tx)?;
            if before > 0 && count(&tx)? == 0 {
                return Ok(false);
            }
            tx.commit()?;
            Ok(true)
        })
    }

    /// Whether anyone can administer the platform yet.
    pub fn has_platform_admin(&self) -> StoreResult<bool> {
        self.db.with(|conn| {
            Ok(conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM admin_users
                    WHERE role = 'platform_admin' AND NOT disabled)",
                [],
                |row| row.get(0),
            )?)
        })
    }

    /// Set a password. `one_time` ones must be replaced at the next sign-in,
    /// and end the account's API tokens as well: whoever had the old password
    /// may have made some. Every session ends.
    pub fn set_password(&self, id: &str, password: &str, one_time: bool) -> StoreResult<()> {
        let hash = hash_password(password)?;
        self.db.with(|conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE admin_users SET password_hash = ?2, must_change = ?3 WHERE id = ?1",
                params![id, hash, one_time],
            )?;
            tx.execute("DELETE FROM admin_sessions WHERE user_id = ?1", [id])?;
            if one_time {
                tx.execute("DELETE FROM admin_tokens WHERE user_id = ?1", [id])?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    /// The next sign-in sets up a new authenticator. Every session ends.
    pub fn clear_totp(&self, id: &str) -> StoreResult<()> {
        self.db.with(|conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE admin_users SET totp_secret = NULL, totp_last_step = 0 WHERE id = ?1",
                [id],
            )?;
            tx.execute("DELETE FROM admin_sessions WHERE user_id = ?1", [id])?;
            tx.commit()?;
            Ok(())
        })
    }

    /// The user, if the password is right and the account is enabled. Slow:
    /// call on a blocking thread.
    pub fn check_login(&self, email: &str, password: &str) -> StoreResult<Option<User>> {
        let user = self.by_email(email)?;
        let hash = self.password_hash(user.as_ref())?;
        let ok = password_matches(hash.as_deref(), password);
        Ok(user.filter(|user| ok && !user.disabled))
    }

    pub fn check_own_password(&self, user: &User, password: &str) -> StoreResult<bool> {
        let hash = self.password_hash(Some(user))?;
        Ok(password_matches(hash.as_deref(), password))
    }

    fn password_hash(&self, user: Option<&User>) -> StoreResult<Option<String>> {
        let Some(user) = user else {
            return Ok(None);
        };
        self.db.with(|conn| {
            Ok(conn.query_row(
                "SELECT password_hash FROM admin_users WHERE id = ?1",
                [&user.id],
                |row| row.get(0),
            )?)
        })
    }

    /// The account linked to an identity provider's subject.
    pub fn by_subject(&self, issuer: &str, subject: &str) -> StoreResult<Option<User>> {
        self.db.with(|conn| {
            Ok(conn
                .query_row(
                    &format!(
                        "SELECT {USER_COLUMNS} FROM admin_users u
                         WHERE u.oidc_issuer = ?1 AND u.oidc_subject = ?2"
                    ),
                    [issuer, subject],
                    |row| user_from(row, 0),
                )
                .optional()?)
        })
    }

    /// Link an account on its first single sign-on. `false` when it is
    /// linked already: a second identity with the same address is refused.
    pub fn link_subject(&self, id: &str, issuer: &str, subject: &str) -> StoreResult<bool> {
        self.db.with(|conn| {
            Ok(conn.execute(
                "UPDATE admin_users SET oidc_issuer = ?2, oidc_subject = ?3
                 WHERE id = ?1 AND oidc_subject IS NULL",
                [id, issuer, subject],
            )? == 1)
        })
    }

    pub fn unlink_subject(&self, id: &str) -> StoreResult<()> {
        self.db.with(|conn| {
            conn.execute(
                "UPDATE admin_users SET oidc_issuer = NULL, oidc_subject = NULL WHERE id = ?1",
                [id],
            )?;
            Ok(())
        })
    }

    // ------------------------------------------------------------ sessions

    /// A new session; returns its token for the cookie.
    pub fn start_session(&self, user: &User, stage: Stage) -> StoreResult<String> {
        let token = random_token();
        let now = now();
        self.db.with(|conn| {
            conn.execute(
                "DELETE FROM admin_sessions WHERE created_at < ?1 OR last_seen_at < ?2",
                [now - self.lifetimes.max, now - self.lifetimes.idle],
            )?;
            conn.execute(
                "INSERT INTO admin_sessions
                    (token_hash, user_id, csrf, stage, created_at, last_seen_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                params![
                    hash_token(&token),
                    user.id,
                    random_token(),
                    stage.as_str(),
                    now
                ],
            )?;
            if stage == Stage::Full {
                conn.execute(
                    "UPDATE admin_users SET last_login_at = ?2 WHERE id = ?1",
                    params![user.id, now],
                )?;
            }
            Ok(())
        })?;
        Ok(token)
    }

    /// The live session for a cookie, marking it used. A disabled account
    /// has none.
    pub fn session(&self, token: &str) -> StoreResult<Option<Session>> {
        let (hash, now) = (hash_token(token), now());
        let (idle, max) = (now - self.lifetimes.idle, now - self.lifetimes.max);
        self.db.with(|conn| {
            let found = conn
                .query_row(
                    &format!(
                        "SELECT s.csrf, s.stage, s.last_seen_at, {USER_COLUMNS}
                         FROM admin_sessions s JOIN admin_users u ON u.id = s.user_id
                         WHERE s.token_hash = ?1 AND NOT u.disabled
                           AND s.created_at >= ?2 AND s.last_seen_at >= ?3
                           AND (s.stage = 'full' OR s.created_at >= ?4)"
                    ),
                    params![hash, max, idle, now - SIGN_IN_SECS],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                            user_from(row, 3)?,
                        ))
                    },
                )
                .optional()?;
            let Some((csrf, stage, seen, user)) = found else {
                return Ok(None);
            };
            let Some(stage) = Stage::parse(&stage) else {
                return Ok(None);
            };
            // Not on every request: a page load makes several.
            if now - seen >= 60 {
                conn.execute(
                    "UPDATE admin_sessions SET last_seen_at = ?2 WHERE token_hash = ?1",
                    params![hash, now],
                )?;
            }
            Ok(Some(Session { user, csrf, stage }))
        })
    }

    pub fn end_session(&self, token: &str) -> StoreResult<()> {
        self.db.with(|conn| {
            conn.execute(
                "DELETE FROM admin_sessions WHERE token_hash = ?1",
                [hash_token(token)],
            )?;
            Ok(())
        })
    }

    /// The seed being set up in this session, made on first use.
    pub fn enrolment(&self, token: &str) -> StoreResult<Vec<u8>> {
        let hash = hash_token(token);
        let name = format!("enrol/{hash}");
        self.db.with(|conn| {
            let sealed: Option<Vec<u8>> = conn.query_row(
                "SELECT enrol_secret FROM admin_sessions WHERE token_hash = ?1",
                [&hash],
                |row| row.get(0),
            )?;
            if let Some(sealed) = sealed {
                return Ok(self.sealer.open(&name, &sealed)?.to_vec());
            }
            let secret = totp::new_secret();
            conn.execute(
                "UPDATE admin_sessions SET enrol_secret = ?2 WHERE token_hash = ?1",
                params![hash, self.sealer.seal(&name, &secret)?],
            )?;
            Ok(secret)
        })
    }

    /// Store the seed once the user has proved their app has it.
    pub fn finish_enrolment(&self, token: &str, user: &User, code: &str) -> StoreResult<bool> {
        let secret = self.enrolment(token)?;
        let Some(step) = totp::verify(&secret, code, now().max(0) as u64, 0) else {
            return Ok(false);
        };
        let sealed = self.sealer.seal(&totp_name(&user.id), &secret)?;
        self.db.with(|conn| {
            // Only for an account without one, so a second half-finished
            // sign-in cannot replace an authenticator already in use.
            Ok(conn.execute(
                "UPDATE admin_users SET totp_secret = ?2, totp_last_step = ?3
                 WHERE id = ?1 AND totp_secret IS NULL",
                params![user.id, sealed, step as i64],
            )? == 1)
        })
    }

    /// Check and use up an authenticator code.
    pub fn check_totp(&self, user: &User, code: &str) -> StoreResult<bool> {
        self.db.with(|conn| {
            let tx = conn.transaction()?;
            let (sealed, last): (Option<Vec<u8>>, i64) = tx.query_row(
                "SELECT totp_secret, totp_last_step FROM admin_users WHERE id = ?1",
                [&user.id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let Some(sealed) = sealed else {
                return Ok(false);
            };
            let secret = self.sealer.open(&totp_name(&user.id), &sealed)?;
            let now = now().max(0) as u64;
            let Some(step) = totp::verify(&secret, code, now, last.max(0) as u64) else {
                return Ok(false);
            };
            tx.execute(
                "UPDATE admin_users SET totp_last_step = ?2 WHERE id = ?1",
                params![user.id, step as i64],
            )?;
            tx.commit()?;
            Ok(true)
        })
    }

    // ---------------------------------------------------------- API tokens

    /// Returns the token itself, which is shown once and never stored.
    pub fn create_token(
        &self,
        user: &User,
        name: &str,
        read_only: bool,
        days: u32,
    ) -> StoreResult<(ApiToken, String)> {
        let token = format!("{TOKEN_PREFIX}{}", random_token());
        let record = ApiToken {
            id: ulid::Ulid::new().to_string(),
            name: name.trim().to_string(),
            read_only,
            created_at: now(),
            expires_at: now() + i64::from(days) * 86_400,
            last_used_at: None,
        };
        self.db.with(|conn| {
            conn.execute(
                "INSERT INTO admin_tokens
                    (id, token_hash, user_id, name, read_only, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    record.id,
                    hash_token(&token),
                    user.id,
                    record.name,
                    read_only,
                    record.created_at,
                    record.expires_at
                ],
            )?;
            Ok(())
        })?;
        Ok((record, token))
    }

    pub fn tokens(&self, user_id: &str) -> StoreResult<Vec<ApiToken>> {
        self.db.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, read_only, created_at, expires_at, last_used_at
                 FROM admin_tokens WHERE user_id = ?1 ORDER BY created_at DESC",
            )?;
            let rows = stmt.query_map([user_id], |row| {
                Ok(ApiToken {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    read_only: row.get(2)?,
                    created_at: row.get(3)?,
                    expires_at: row.get(4)?,
                    last_used_at: row.get(5)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    pub fn revoke_token(&self, user_id: &str, id: &str) -> StoreResult<bool> {
        self.db.with(|conn| {
            Ok(conn.execute(
                "DELETE FROM admin_tokens WHERE id = ?1 AND user_id = ?2",
                [id, user_id],
            )? == 1)
        })
    }

    /// The user a bearer token acts as, and whether it is read only.
    pub fn token_user(&self, token: &str) -> StoreResult<Option<(User, bool)>> {
        if !token.starts_with(TOKEN_PREFIX) {
            return Ok(None);
        }
        let (hash, now) = (hash_token(token), now());
        self.db.with(|conn| {
            let found = conn
                .query_row(
                    &format!(
                        "SELECT t.read_only, t.last_used_at, {USER_COLUMNS}
                         FROM admin_tokens t JOIN admin_users u ON u.id = t.user_id
                         WHERE t.token_hash = ?1 AND t.expires_at > ?2 AND NOT u.disabled"
                    ),
                    params![hash, now],
                    |row| {
                        Ok((
                            row.get::<_, bool>(0)?,
                            row.get::<_, Option<i64>>(1)?,
                            user_from(row, 2)?,
                        ))
                    },
                )
                .optional()?;
            let Some((read_only, used, user)) = found else {
                return Ok(None);
            };
            if used.is_none_or(|used| now - used >= 60) {
                conn.execute(
                    "UPDATE admin_tokens SET last_used_at = ?2 WHERE token_hash = ?1",
                    params![hash, now],
                )?;
            }
            Ok(Some((user, read_only)))
        })
    }
}

fn totp_name(user_id: &str) -> String {
    format!("totp/{user_id}")
}

const USER_COLUMNS: &str = "u.id, u.email, u.name, u.role, u.tenant_id, u.disabled, \
     u.password_hash IS NOT NULL, u.totp_secret IS NOT NULL, u.must_change, \
     u.oidc_subject IS NOT NULL, u.created_at, u.last_login_at";

fn user_from(row: &rusqlite::Row, at: usize) -> rusqlite::Result<User> {
    let role: String = row.get(at + 3)?;
    Ok(User {
        id: row.get(at)?,
        email: row.get(at + 1)?,
        name: row.get(at + 2)?,
        // An unknown stored role gets the least access.
        role: crate::rbac::parse_role(&role).unwrap_or(Role::EndUser),
        tenant_id: row.get(at + 4)?,
        disabled: row.get(at + 5)?,
        has_password: row.get(at + 6)?,
        has_totp: row.get(at + 7)?,
        must_change_password: row.get(at + 8)?,
        sso_linked: row.get(at + 9)?,
        created_at: row.get(at + 10)?,
        last_login_at: row.get(at + 11)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use currawong_store::State;

    fn store() -> (State, UserStore, User) {
        let state = State::in_memory().unwrap();
        let lifetimes = Lifetimes {
            idle: 1800,
            max: 43_200,
        };
        let users = UserStore::new(state.db.clone(), state.sealer.clone(), lifetimes).unwrap();
        let new = NewUser {
            email: "Root@Example.com.au".into(),
            name: "Root".into(),
            role: Role::PlatformAdmin,
            tenant_id: None,
        };
        let root = users
            .create(&new, Some("correct horse battery"))
            .unwrap()
            .unwrap();
        assert!(users.create(&new, None).unwrap().is_none(), "address taken");
        (state, users, root)
    }

    #[test]
    fn passwords_and_disabled_accounts() {
        let (_state, users, mut root) = store();
        assert!(root.must_change_password);
        let login = |password: &str| users.check_login("root@example.com.au", password).unwrap();
        assert!(login("correct horse battery").is_some());
        assert!(login("wrong").is_none());
        assert!(users
            .check_login("nobody@example.com.au", "x")
            .unwrap()
            .is_none());
        // The only platform administrator cannot be disabled or removed.
        root.disabled = true;
        assert!(!users.update(&root).unwrap());
        assert!(!users.delete(&root.id).unwrap());
        assert!(login("correct horse battery").is_some());
    }

    #[test]
    fn a_session_ends_with_a_role_change_and_expires() {
        let (state, users, _root) = store();
        let new = NewUser {
            email: "two@example.com.au".into(),
            name: "Two".into(),
            role: Role::PlatformAdmin,
            tenant_id: None,
        };
        let mut two = users.create(&new, None).unwrap().unwrap();
        let token = users.start_session(&two, Stage::Full).unwrap();
        assert_eq!(
            users.session(&token).unwrap().unwrap().user.email,
            two.email
        );
        assert!(users.session("other").unwrap().is_none());
        two.role = Role::Auditor;
        assert!(users.update(&two).unwrap());
        assert!(users.session(&token).unwrap().is_none(), "role changed");

        let token = users.start_session(&two, Stage::Full).unwrap();
        let age = |column: &str, secs: i64| {
            let sql = format!("UPDATE admin_sessions SET {column} = {column} - {secs}");
            state.db.with(|c| Ok(c.execute(&sql, [])?)).unwrap();
        };
        age("last_seen_at", 1801);
        assert!(users.session(&token).unwrap().is_none(), "idle");
        let token = users.start_session(&two, Stage::Full).unwrap();
        age("created_at", 43_201);
        assert!(users.session(&token).unwrap().is_none(), "too old");
        let token = users.start_session(&two, Stage::Totp).unwrap();
        age("created_at", SIGN_IN_SECS + 1);
        assert!(
            users.session(&token).unwrap().is_none(),
            "sign-in abandoned"
        );
    }

    #[test]
    fn totp_enrolment_is_proved_and_happens_once() {
        let (_state, users, root) = store();
        let first = users.start_session(&root, Stage::Enrol).unwrap();
        let second = users.start_session(&root, Stage::Enrol).unwrap();
        let secret = users.enrolment(&first).unwrap();
        assert_eq!(
            secret,
            users.enrolment(&first).unwrap(),
            "stable across reloads"
        );
        assert_ne!(secret, users.enrolment(&second).unwrap());
        let code = |secret: &[u8]| totp::code_now(secret, now() as u64);
        assert!(!users.finish_enrolment(&first, &root, "000000x").unwrap());
        assert!(users
            .finish_enrolment(&first, &root, &code(&secret))
            .unwrap());
        assert!(
            !users.check_totp(&root, &code(&secret)).unwrap(),
            "already used"
        );
        let other = users.enrolment(&second).unwrap();
        assert!(!users
            .finish_enrolment(&second, &root, &code(&other))
            .unwrap());
    }

    #[test]
    fn api_tokens_follow_their_user() {
        let (state, users, root) = store();
        let (record, token) = users.create_token(&root, "ci", true, 30).unwrap();
        assert!(token.starts_with("cwk_"));
        let (user, read_only) = users.token_user(&token).unwrap().unwrap();
        assert_eq!((user.id.as_str(), read_only), (root.id.as_str(), true));
        assert!(users.token_user("cwk_nope").unwrap().is_none());
        assert!(!users.revoke_token("someone-else", &record.id).unwrap());
        state
            .db
            .with(|c| Ok(c.execute("UPDATE admin_tokens SET expires_at = 1", [])?))
            .unwrap();
        assert!(users.token_user(&token).unwrap().is_none(), "expired");
        assert!(users.revoke_token(&root.id, &record.id).unwrap());
        assert!(users.tokens(&root.id).unwrap().is_empty());
    }

    #[test]
    fn weak_passwords_are_refused() {
        let check = |password: &str| check_password(password, "sam.smith@example.com.au");
        assert!(check("a long enough phrase").is_ok());
        for bad in [
            "short",
            "aaaaaaaaaaaaaaa",
            "sam.smith-2026!",
            "Sam.Smith@example.com.au",
        ] {
            assert!(check(bad).is_err(), "{bad}");
        }
        for bad in [
            "",
            "x",
            "a@b",
            "a b@c.example",
            "a@b@c.example",
            "<a@b.example>",
        ] {
            assert!(!valid_email(bad), "{bad}");
        }
    }
}
