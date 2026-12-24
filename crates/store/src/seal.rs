//! AES-256-GCM sealing for secrets kept in the state database (app
//! passwords, TOTP seeds), and keys derived for other uses.
use crate::{Migrations, Result, StateDb, StoreError};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use hmac::{Hmac, Mac};
use rand::RngCore;
use rusqlite::{params, OptionalExtension};
use sha2::Sha256;
use std::{fs, io::Write, path::Path, sync::Arc};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"CWS1";
const KEY_LEN: usize = 32;

/// The key-encryption key in `state.key_path`. Clones share one copy.
#[derive(Clone)]
pub struct Sealer {
    key: Arc<Zeroizing<[u8; KEY_LEN]>>,
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sealer(<redacted>)")
    }
}

impl Sealer {
    /// Reads the 32-byte key, creating it with mode 0600 when missing. A key
    /// every user on the host can read is refused.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        let fail = |err: String| StoreError::Other(format!("state key {}: {err}", path.display()));
        if !path.exists() {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|err| fail(err.to_string()))?;
            }
            let sealer = Self::random();
            let mut file = create_private(path).map_err(|err| fail(err.to_string()))?;
            let written = file
                .write_all(sealer.key.as_ref().as_ref())
                .and_then(|_| file.sync_all());
            if let Err(err) = written {
                // A short key file would be refused on every later start.
                let _ = fs::remove_file(path);
                return Err(fail(err.to_string()));
            }
            return Ok(sealer);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(path)
                .map_err(|err| fail(err.to_string()))?
                .permissions()
                .mode();
            if mode & 0o007 != 0 {
                return Err(fail(format!(
                    "mode {:o} lets every user read it; chmod 600 it",
                    mode & 0o777
                )));
            }
        }
        let bytes = Zeroizing::new(fs::read(path).map_err(|err| fail(err.to_string()))?);
        let key: [u8; KEY_LEN] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| fail(format!("must be {KEY_LEN} bytes")))?;
        Ok(Self {
            key: Arc::new(Zeroizing::new(key)),
        })
    }

    pub fn random() -> Self {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        rand::rngs::OsRng.fill_bytes(key.as_mut());
        Self { key: Arc::new(key) }
    }

    /// A separate key for `label`, so one file serves several purposes.
    pub fn derive(&self, label: &str) -> Zeroizing<[u8; KEY_LEN]> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(self.key.as_ref().as_ref())
            .expect("any key length");
        mac.update(b"currawong/");
        mac.update(label.as_bytes());
        Zeroizing::new(mac.finalize().into_bytes().into())
    }

    /// `name` is authenticated with the data, so a sealed value moved to
    /// another name does not open.
    pub fn seal(&self, name: &str, plain: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let sealed = self
            .cipher()
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plain,
                    aad: name.as_bytes(),
                },
            )
            .map_err(|_| StoreError::Other("sealing failed".into()))?;
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&nonce);
        out.extend(sealed);
        Ok(out)
    }

    pub fn open(&self, name: &str, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let fail = || {
            StoreError::Other(format!(
                "secret {name} does not open with this state key; enter it again"
            ))
        };
        let rest = blob
            .strip_prefix(MAGIC)
            .filter(|rest| rest.len() > 12)
            .ok_or_else(fail)?;
        self.cipher()
            .decrypt(
                Nonce::from_slice(&rest[..12]),
                Payload {
                    msg: &rest[12..],
                    aad: name.as_bytes(),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| fail())
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(self.key.as_ref().as_ref()).expect("32-byte key")
    }
}

/// An empty file only its owner can read.
pub(crate) fn create_private(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

const MIGRATIONS: Migrations = &[(
    "secrets/1",
    "CREATE TABLE sealed_secrets (
        name TEXT PRIMARY KEY,
        value BLOB NOT NULL,
        updated_at INTEGER NOT NULL
    );",
)];

/// Named secrets, sealed at rest. Names look like `m365/<tenant>/client_secret`.
#[derive(Clone)]
pub struct SecretStore {
    db: StateDb,
    sealer: Sealer,
}

impl SecretStore {
    pub fn new(db: StateDb, sealer: Sealer) -> Result<Self> {
        db.migrate(MIGRATIONS)?;
        Ok(Self { db, sealer })
    }

    pub fn put(&self, name: &str, value: &[u8]) -> Result<()> {
        let sealed = self.sealer.seal(name, value)?;
        self.db.with(|conn| {
            conn.execute(
                "INSERT INTO sealed_secrets (name, value, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT (name) DO UPDATE SET value = ?2, updated_at = ?3",
                params![name, sealed, crate::now()],
            )?;
            Ok(())
        })
    }

    pub fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let blob: Option<Vec<u8>> = self.db.with(|conn| {
            Ok(conn
                .query_row(
                    "SELECT value FROM sealed_secrets WHERE name = ?1",
                    [name],
                    |row| row.get(0),
                )
                .optional()?)
        })?;
        blob.map(|blob| self.sealer.open(name, &blob)).transpose()
    }

    pub fn exists(&self, name: &str) -> Result<bool> {
        self.db.with(|conn| {
            Ok(conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM sealed_secrets WHERE name = ?1)",
                [name],
                |row| row.get(0),
            )?)
        })
    }

    /// Every secret of a tenant that is no more. Its id is the second part of
    /// their names, and holds no wildcard.
    pub fn forget(&self, tenant: &str) -> Result<()> {
        self.db.with(|conn| {
            let sql = "DELETE FROM sealed_secrets WHERE name LIKE '%/' || ?1 || '/%'";
            conn.execute(sql, [tenant])?;
            Ok(())
        })
    }

    pub fn delete(&self, name: &str) -> Result<bool> {
        self.db.with(|conn| {
            Ok(conn.execute("DELETE FROM sealed_secrets WHERE name = ?1", [name])? > 0)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_values_open_only_under_their_own_name_and_key() {
        let sealer = Sealer::random();
        let blob = sealer.seal("a", b"value").unwrap();
        assert!(!blob.windows(5).any(|w| w == b"value"));
        assert_eq!(sealer.open("a", &blob).unwrap().as_slice(), b"value");
        assert!(sealer.open("b", &blob).is_err());
        assert!(Sealer::random().open("a", &blob).is_err());
        assert!(sealer.open("a", &blob[..10]).is_err());
        assert_ne!(*sealer.derive("x"), *sealer.derive("y"));
        assert_eq!(format!("{sealer:?}"), "Sealer(<redacted>)");
    }

    #[cfg(unix)]
    #[test]
    fn a_world_readable_key_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.key");
        Sealer::load_or_create(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let err = Sealer::load_or_create(&path).unwrap_err();
        assert!(err.to_string().contains("chmod 600"), "{err}");
    }
}
