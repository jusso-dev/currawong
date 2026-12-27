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
    written?;
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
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
    use super::{create_key_file, Secret};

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
