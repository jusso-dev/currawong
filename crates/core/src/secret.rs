//! Secret values that must never appear in logs, and the files keys live in.
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{fs, io, io::Write, path::Path};

/// Write a new key file, readable only by its owner. The bytes are synced to
/// a temporary file that is then linked into place, so a crash leaves either
/// the whole key or none, and never a short one that every later start would
/// refuse. An existing file is not replaced: that is an `AlreadyExists`
/// error, and the caller reads the key that is there. The parent directory
/// must exist.
pub fn create_key_file(path: &Path, key: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = parent.join(format!(".{name}.{}.tmp", std::process::id()));
    // From an earlier process with this id that crashed here.
    let _ = fs::remove_file(&tmp);
    let written = write_private(&tmp, key).and_then(|()| match fs::hard_link(&tmp, path) {
        // No hard links here, as on some network volumes.
        Err(err) if err.kind() != io::ErrorKind::AlreadyExists && !path.exists() => {
            fs::rename(&tmp, path)
        }
        linked => linked,
    });
    let _ = fs::remove_file(&tmp);
    written.map_err(|err| match err.kind() {
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => io::Error::new(
            err.kind(),
            format!(
                "{err}. The gateway makes this key itself, so the path has to be in a \
                 directory that it can write to, such as /var/lib/currawong"
            ),
        ),
        _ => err,
    })?;
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = new_private_file(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn new_private_file(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Call before SQLite opens the database at `path`. SQLite would create it
/// readable by every user on the host under the usual umask, and gives its
/// `-wal` and `-journal` files the same mode. A new database is readable by
/// its owner only. One that is already there keeps its group's access, which
/// a backup job may rely on, and loses everybody else's.
pub fn private_database(path: &Path) -> io::Result<()> {
    match new_private_file(path) {
        Ok(_) => return Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => {
            let message = format!("{}: {err}", path.display());
            return Err(io::Error::new(err.kind(), message));
        }
    }
    #[cfg(unix)]
    for suffix in ["", "-wal", "-shm", "-journal"] {
        use std::os::unix::fs::PermissionsExt;
        let mut file = path.as_os_str().to_owned();
        file.push(suffix);
        let Ok(mode) = fs::metadata(&file).map(|meta| meta.permissions().mode()) else {
            continue;
        };
        if mode & 0o007 != 0 {
            let closed = fs::Permissions::from_mode(mode & 0o770);
            if let Err(err) = fs::set_permissions(&file, closed) {
                tracing::warn!(file = %Path::new(&file).display(), %err, "database can be read by every user on this host; chmod o= it");
            }
        }
    }
    Ok(())
}

/// A value whose `Debug` output and serialised form are always `***`.
///
/// Use [`Secret::expose`] at the single call site that needs the raw value.
/// Do not log that call site.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret<T>(T);

impl<T> Serialize for Secret<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str("***")
    }
}

/// The redaction marker is not a secret. Loading a config that was written
/// from a serialised (redacted) one fails instead of using `***` as the key.
impl<'de> Deserialize<'de> for Secret<String> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        if value == "***" {
            return Err(serde::de::Error::custom(
                "\"***\" is the redaction marker, not a secret value",
            ));
        }
        Ok(Self(value))
    }
}

impl<T> Secret<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &T {
        &self.0
    }
}

impl<T> std::fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("***")
    }
}

#[cfg(test)]
mod tests {
    use super::{create_key_file, private_database, Secret};

    #[cfg(unix)]
    #[test]
    fn databases_are_closed_to_other_users() {
        use std::{fs, os::unix::fs::PermissionsExt, path::Path};
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let dir = tempfile::tempdir().unwrap();
        let new = dir.path().join("new.sqlite");
        private_database(&new).unwrap();
        assert_eq!(mode(&new), 0o600);
        // From an earlier build: the content and the group's access stay.
        let old = dir.path().join("old.sqlite");
        let wal = dir.path().join("old.sqlite-wal");
        for file in [&old, &wal] {
            fs::write(file, "rows").unwrap();
            fs::set_permissions(file, fs::Permissions::from_mode(0o644)).unwrap();
        }
        private_database(&old).unwrap();
        assert_eq!((mode(&old), mode(&wal)), (0o640, 0o640));
        assert_eq!(fs::read(&old).unwrap(), b"rows");
        let err = private_database(&dir.path().join("missing/x.sqlite")).unwrap_err();
        assert!(err.to_string().contains("missing/x.sqlite"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_key_that_cannot_be_made_there_says_where_it_can() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode = |mode| std::fs::set_permissions(dir.path(), PermissionsExt::from_mode(mode));
        mode(0o500).unwrap();
        let made = create_key_file(&dir.path().join("a.key"), &[7; 32]);
        mode(0o700).unwrap();
        // Root writes there all the same.
        if let Err(err) = made {
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(err.to_string().contains("/var/lib/currawong"), "{err}");
        }
    }

    #[test]
    fn key_files_are_private_whole_and_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.key");
        create_key_file(&path, &[7; 32]).unwrap();
        let err = create_key_file(&path, &[8; 32]).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), [7; 32]);
        // No temporary file stays behind, from either call.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn secret_debug_redacts() {
        let secret = Secret::new(String::from("super-secret-value"));
        let rendered = format!("{secret:?}");
        assert_eq!(rendered, "***");
        assert!(!rendered.contains("super"));
        assert_eq!(secret.expose(), "super-secret-value");
    }

    #[test]
    fn secret_serialises_redacted_and_still_deserialises() {
        let secret = Secret::new(String::from("super-secret-value"));
        assert_eq!(serde_json::to_string(&secret).unwrap(), "\"***\"");
        let parsed: Secret<String> = serde_json::from_str("\"from-config\"").unwrap();
        assert_eq!(parsed.expose(), "from-config");
        let err = serde_json::from_str::<Secret<String>>("\"***\"").expect_err("marker rejected");
        assert!(err.to_string().contains("redaction marker"), "{err}");
    }

    #[test]
    fn serialised_config_does_not_leak_a_dqs_key() {
        let mut cfg = crate::Config::default();
        cfg.checks.dnsbl.push(crate::config::DnsblZone {
            zone: "zen.dq.spamhaus.net".into(),
            dqs_key: Some(Secret::new("super-secret-value".into())),
            listings: Vec::new(),
        });
        let text = serde_json::to_string(&cfg).unwrap();
        assert!(!text.contains("super-secret-value"), "{text}");
    }
}
