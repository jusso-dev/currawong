//! DKIM private keys encrypted at rest. A key is pending until its TXT
//! record is confirmed in DNS, then active (it signs), then retired; a
//! retired selector stays published for seven days so mail in flight still
//! verifies.
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use currawong_core::secret::{create_key_file, private_database};
use rand::RngCore;
use rusqlite::{params, Connection};
use std::{
    collections::HashMap,
    fmt, fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub const RETIRED_PUBLISH_SECS: u64 = 7 * 24 * 60 * 60;
/// Decrypted signing keys are reused this long. Another process (the CLI)
/// activating a key is seen within this window.
const SIGNING_CACHE: Duration = Duration::from_secs(60);
/// Blob format: magic, 12-byte nonce, AES-256-GCM ciphertext with the row id
/// as associated data, so a blob moved to another row does not decrypt.
const BLOB_MAGIC: &[u8; 4] = b"CWK2";

/// Tenant that owns the gateway's own keys. ARC sets are sealed with the
/// active key stored under this tenant for the authserv-id domain.
pub const GATEWAY_TENANT: &str = "_gateway";

#[derive(Clone)]
pub struct StoredKey {
    pub id: String,
    pub tenant_id: String,
    pub domain: String,
    pub selector: String,
    pub algorithm: String,
    /// PKCS#8 DER. Wiped on drop and never printed by `Debug`.
    pub private_key: Zeroizing<Vec<u8>>,
    pub public_txt: String,
    pub created_at: u64,
    pub retired_at: Option<u64>,
    pub active: bool,
}

impl fmt::Debug for StoredKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredKey")
            .field("id", &self.id)
            .field("tenant_id", &self.tenant_id)
            .field("domain", &self.domain)
            .field("selector", &self.selector)
            .field("algorithm", &self.algorithm)
            .field("private_key", &"<redacted>")
            .field("created_at", &self.created_at)
            .field("retired_at", &self.retired_at)
            .field("active", &self.active)
            .finish()
    }
}

impl StoredKey {
    /// DNS name to publish, e.g. `sel._domainkey.example.test`.
    pub fn dns_name(&self) -> String {
        format!("{}._domainkey.{}", self.selector, self.domain)
    }

    pub fn state(&self) -> &'static str {
        match (self.active, self.retired_at) {
            (_, Some(_)) => "retired",
            (true, None) => "active",
            (false, None) => "pending",
        }
    }
}

/// New pending key for `tenant_id`/`domain`/`selector`. `algorithm` is
/// `ed25519` or `rsa` (always RSA-2048). It signs only after
/// [`KeyStore::activate`].
pub fn generate(
    tenant_id: &str,
    domain: &str,
    selector: &str,
    algorithm: &str,
) -> Result<StoredKey, String> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() || selector.is_empty() || tenant_id.is_empty() {
        return Err("tenant, domain and selector are required".into());
    }
    if !selector
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return Err(format!("selector {selector:?} is not a DNS label"));
    }
    let (algorithm, private_key, public_txt) = match algorithm {
        "ed25519" => {
            let (der, txt) = crate::sign::ed25519_material()?;
            ("ed25519", der, txt)
        }
        "rsa" | "rsa-sha256" => {
            let (der, txt) = crate::sign::rsa_material()?;
            ("rsa-sha256", der, txt)
        }
        other => return Err(format!("unknown DKIM algorithm {other}")),
    };
    Ok(StoredKey {
        id: format!("{tenant_id}:{domain}:{selector}"),
        tenant_id: tenant_id.into(),
        domain,
        selector: selector.into(),
        algorithm: algorithm.into(),
        private_key,
        public_txt,
        created_at: now_secs(),
        retired_at: None,
        active: false,
    })
}

type SigningCache = HashMap<(String, String), (Instant, Vec<StoredKey>)>;

pub struct KeyStore {
    path: PathBuf,
    kek: Zeroizing<[u8; 32]>,
    signing: Mutex<SigningCache>,
}

impl KeyStore {
    /// Opens the store. A missing key-encryption key is only created when
    /// the store holds no keys; otherwise every key would be undecryptable.
    pub fn open(database: &Path, kek_path: &Path) -> Result<Self, String> {
        // First, so that a key that cannot be made does not leave an empty
        // database behind, which then looks like one in use.
        if !database.exists() {
            load_kek(kek_path, false)?;
        }
        if let Some(parent) = database.parent() {
            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        private_database(database).map_err(|err| err.to_string())?;
        let conn = Connection::open(database).map_err(|err| err.to_string())?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS dkim_keys (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                domain TEXT NOT NULL,
                selector TEXT NOT NULL,
                algorithm TEXT NOT NULL,
                private_key_enc BLOB NOT NULL,
                public_txt TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                retired_at INTEGER,
                active INTEGER NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS dkim_keys_selector ON dkim_keys(domain, selector);",
        )
        .map_err(|err| err.to_string())?;
        let stored: i64 = conn
            .query_row("SELECT COUNT(*) FROM dkim_keys", [], |row| row.get(0))
            .map_err(|err| err.to_string())?;
        let kek = load_kek(kek_path, stored > 0)?;
        Ok(Self {
            path: database.to_path_buf(),
            kek,
            signing: Mutex::new(HashMap::new()),
        })
    }

    pub fn insert(&self, key: &StoredKey) -> Result<(), String> {
        self.invalidate();
        self.with_conn(|conn| insert_row(conn, &self.kek, key))
    }

    /// Store `key` as a new one, named after `month` with a letter behind it
    /// when that is taken: a selector is used once for a domain, whoever has
    /// it. `None` when the tenant has a key that waits already.
    pub fn insert_new(&self, mut key: StoredKey, month: &str) -> Result<Option<StoredKey>, String> {
        self.invalidate();
        self.with_conn(|conn| {
            let text = |err: rusqlite::Error| err.to_string();
            conn.busy_timeout(Duration::from_secs(5)).map_err(text)?;
            conn.execute_batch("BEGIN IMMEDIATE").map_err(text)?;
            let tx = Rollback(conn);
            let waits: bool = conn
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM dkim_keys WHERE tenant_id = ?1 AND domain = ?2
                        AND active = 0 AND retired_at IS NULL)",
                    params![key.tenant_id, key.domain],
                    |row| row.get(0),
                )
                .map_err(text)?;
            if waits {
                return Ok(None);
            }
            let taken: Vec<String> = conn
                .prepare("SELECT selector FROM dkim_keys WHERE domain = ?1")
                .and_then(|mut stmt| {
                    stmt.query_map(params![key.domain], |row| row.get(0))?
                        .collect()
                })
                .map_err(text)?;
            key.selector = std::iter::once(month.to_string())
                .chain(('b'..='z').map(|letter| format!("{month}{letter}")))
                .find(|name| !taken.contains(name))
                .ok_or("too many keys were made for this domain this month")?;
            key.id = format!("{}:{}:{}", key.tenant_id, key.domain, key.selector);
            insert_row(conn, &self.kek, &key)?;
            conn.execute_batch("COMMIT").map_err(text)?;
            std::mem::forget(tx);
            Ok(Some(key))
        })
    }

    /// Sign no more for `domain`, or with `None` for any domain, as this
    /// tenant. Mail on its way can still be checked for as long as DNS has the
    /// records.
    pub fn retire_all(
        &self,
        tenant_id: &str,
        domain: Option<&str>,
        now: u64,
    ) -> Result<(), String> {
        self.invalidate();
        let domain = domain.map(|domain| domain.trim_end_matches('.').to_ascii_lowercase());
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE dkim_keys SET active = 0, retired_at = ?3
                 WHERE tenant_id = ?1 AND (?2 IS NULL OR domain = ?2) AND retired_at IS NULL",
                params![tenant_id, domain, now as i64],
            )
            .map_err(|err| err.to_string())?;
            Ok(())
        })
    }

    /// Makes a pending key active and retires the active keys of the same
    /// algorithm for its tenant and domain, in one transaction. Callers
    /// confirm the TXT record is published first.
    pub fn activate(&self, id: &str, now: u64) -> Result<(), String> {
        self.invalidate();
        self.with_conn(|conn| {
            let tx = conn
                .unchecked_transaction()
                .map_err(|err| err.to_string())?;
            let (tenant_id, domain, algorithm): (String, String, String) = tx
                .query_row(
                    "SELECT tenant_id, domain, algorithm FROM dkim_keys WHERE id = ?1 AND retired_at IS NULL",
                    params![id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .map_err(|_| format!("no pending or active key {id}"))?;
            tx.execute(
                "UPDATE dkim_keys SET active = 0, retired_at = ?4
                 WHERE tenant_id = ?1 AND domain = ?2 AND algorithm = ?3 AND active = 1 AND id <> ?5",
                params![tenant_id, domain, algorithm, now as i64, id],
            )
            .map_err(|err| err.to_string())?;
            tx.execute(
                "UPDATE dkim_keys SET active = 1 WHERE id = ?1",
                params![id],
            )
            .map_err(|err| err.to_string())?;
            tx.commit().map_err(|err| err.to_string())
        })
    }

    pub fn find(
        &self,
        tenant_id: &str,
        domain: &str,
        selector: &str,
    ) -> Result<Option<StoredKey>, String> {
        Ok(self
            .list(tenant_id, domain)?
            .into_iter()
            .find(|key| key.selector == selector))
    }

    /// Active keys, decrypted once and reused for [`SIGNING_CACHE`].
    pub fn signing_keys(
        &self,
        tenant_id: &str,
        domain: &str,
        _now: u64,
    ) -> Result<Vec<StoredKey>, String> {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        let cache_key = (tenant_id.to_string(), domain.clone());
        if let Some((at, keys)) = self.signing.lock().expect("key cache").get(&cache_key) {
            if at.elapsed() < SIGNING_CACHE {
                return Ok(keys.clone());
            }
        }
        let listed = match self.list(tenant_id, &domain) {
            Ok(listed) => listed,
            Err(err) => {
                // Better the keys of a minute ago than mail that waits.
                let cache = self.signing.lock().expect("key cache");
                let Some((_, keys)) = cache.get(&cache_key) else {
                    return Err(err);
                };
                tracing::error!(%err, "DKIM keys not read, using those from before");
                return Ok(keys.clone());
            }
        };
        let keys: Vec<StoredKey> = listed
            .into_iter()
            .filter(|key| key.state() == "active")
            .collect();
        self.signing
            .lock()
            .expect("key cache")
            .insert(cache_key, (Instant::now(), keys.clone()));
        Ok(keys)
    }

    /// Every key that signs, whoever's it is.
    pub fn active(&self) -> Result<Vec<StoredKey>, String> {
        let owners: Vec<(String, String)> = self.with_conn(|conn| {
            conn.prepare(
                "SELECT DISTINCT tenant_id, domain FROM dkim_keys WHERE active = 1 ORDER BY 2, 1",
            )
            .and_then(|mut stmt| {
                stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect()
            })
            .map_err(|err| err.to_string())
        })?;
        let mut all = Vec::new();
        for (tenant, domain) in owners {
            let keys = self.list(&tenant, &domain)?;
            all.extend(keys.into_iter().filter(|key| key.state() == "active"));
        }
        Ok(all)
    }

    /// Pending, active and recently retired keys: everything that should be
    /// in DNS now.
    pub fn publishable_keys(
        &self,
        tenant_id: &str,
        domain: &str,
        now: u64,
    ) -> Result<Vec<StoredKey>, String> {
        Ok(self
            .list(tenant_id, domain)?
            .into_iter()
            .filter(|key| publishable(key, now))
            .collect())
    }

    pub fn retire(&self, id: &str, now: u64) -> Result<(), String> {
        self.invalidate();
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE dkim_keys SET active = 0, retired_at = ?2 WHERE id = ?1",
                params![id, now as i64],
            )
            .map_err(|err| err.to_string())?;
            Ok(())
        })
    }

    fn invalidate(&self) {
        self.signing.lock().expect("key cache").clear();
    }

    fn list(&self, tenant_id: &str, domain: &str) -> Result<Vec<StoredKey>, String> {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare("SELECT id, tenant_id, domain, selector, algorithm, private_key_enc, public_txt, created_at, retired_at, active FROM dkim_keys WHERE tenant_id = ?1 AND domain = ?2 ORDER BY created_at")
                .map_err(|err| err.to_string())?;
            let rows = stmt
                .query_map(params![tenant_id, domain], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, Vec<u8>>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, i64>(7)?,
                        row.get::<_, Option<i64>>(8)?,
                        row.get::<_, i64>(9)?,
                    ))
                })
                .map_err(|err| err.to_string())?;
            let mut out = Vec::new();
            for row in rows {
                let (id, tenant_id, domain, selector, algorithm, enc, public_txt, created_at, retired_at, active) = row.map_err(|err| err.to_string())?;
                let private_key = decrypt(&self.kek, &id, &enc)?;
                out.push(StoredKey {
                    id,
                    tenant_id,
                    domain,
                    selector,
                    algorithm,
                    private_key,
                    public_txt,
                    created_at: created_at as u64,
                    retired_at: retired_at.map(|v| v as u64),
                    active: active != 0,
                });
            }
            Ok(out)
        })
    }

    fn with_conn<T>(&self, f: impl FnOnce(&Connection) -> Result<T, String>) -> Result<T, String> {
        let conn = Connection::open(&self.path).map_err(|err| err.to_string())?;
        f(&conn)
    }
}

/// Ends the transaction it was made in, unless that was committed.
struct Rollback<'a>(&'a Connection);

impl Drop for Rollback<'_> {
    fn drop(&mut self) {
        let _ = self.0.execute_batch("ROLLBACK");
    }
}

fn insert_row(conn: &Connection, kek: &[u8; 32], key: &StoredKey) -> Result<(), String> {
    let enc = encrypt(kek, &key.id, &key.private_key)?;
    conn.execute(
        "INSERT INTO dkim_keys (id, tenant_id, domain, selector, algorithm, private_key_enc, public_txt, created_at, retired_at, active)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            key.id,
            key.tenant_id,
            key.domain,
            key.selector,
            key.algorithm,
            enc,
            key.public_txt,
            key.created_at as i64,
            key.retired_at.map(|v| v as i64),
            key.active as i64
        ],
    )
    .map_err(|err| err.to_string())?;
    Ok(())
}

/// Pending and active keys are published; retired ones for seven days.
pub fn publishable(key: &StoredKey, now: u64) -> bool {
    match key.retired_at {
        Some(retired) => now.saturating_sub(retired) <= RETIRED_PUBLISH_SECS,
        None => true,
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_secs()
}

fn load_kek(path: &Path, keys_exist: bool) -> Result<Zeroizing<[u8; 32]>, String> {
    let fail = |err: std::io::Error| format!("dkim kek {}: {err}", path.display());
    if !path.exists() {
        if keys_exist {
            return Err(format!(
                "dkim kek {} is missing but the key store holds keys; restore it rather than generating a new one",
                path.display()
            ));
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(fail)?;
        }
        let mut kek = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(kek.as_mut());
        match create_key_file(path, kek.as_ref()) {
            Ok(()) => return Ok(kek),
            // Another process created it first; read theirs.
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => return Err(fail(err)),
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path).map_err(fail)?.permissions().mode();
        if mode & 0o077 != 0 {
            tracing::warn!(path = %path.display(), mode = format!("{:o}", mode & 0o777), "dkim kek is readable by group or others; chmod 600 it");
        }
    }
    let bytes = Zeroizing::new(fs::read(path).map_err(fail)?);
    let kek: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| "dkim kek must be 32 bytes".to_string())?;
    Ok(Zeroizing::new(kek))
}

fn encrypt(kek: &[u8; 32], id: &str, plain: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new_from_slice(kek).map_err(|err| err.to_string())?;
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plain,
                aad: id.as_bytes(),
            },
        )
        .map_err(|err| err.to_string())?;
    let mut out = BLOB_MAGIC.to_vec();
    out.extend_from_slice(&nonce_bytes);
    out.extend(ct);
    Ok(out)
}

fn decrypt(kek: &[u8; 32], id: &str, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let Some(rest) = blob.strip_prefix(BLOB_MAGIC) else {
        return Err(format!(
            "key {id} is in the legacy format without row binding; generate a replacement"
        ));
    };
    if rest.len() < 12 {
        return Err(format!("encrypted key {id} is truncated"));
    }
    let cipher = Aes256Gcm::new_from_slice(kek).map_err(|err| err.to_string())?;
    cipher
        .decrypt(
            Nonce::from_slice(&rest[..12]),
            Payload {
                msg: &rest[12..],
                aad: id.as_bytes(),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| format!("key {id} does not decrypt with this kek or belongs to another row"))
}
