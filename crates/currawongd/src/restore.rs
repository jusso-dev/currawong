//! `currawongd restore`: put a backup back where it came from.
//!
//! A new installation has already made its own databases. Copied over by hand,
//! an old one is read together with the log that the new one left beside it,
//! and comes up empty without an error. So this clears those logs, and looks
//! at the audit log when it is done.
use crate::{
    admin::{self, AdminCommand},
    backup::{is_database, Manifest, CONFIG, DATA_DIR, SIDE_FILES},
    check_config,
};
use rusqlite::{Connection, OpenFlags};
use std::{
    fs,
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
    time::Duration,
};

/// `replace` is needed where a gateway is in use.
pub fn run(from: &Path, replace: bool) -> Result<String, String> {
    let manifest = Manifest::read(from)?;
    match in_place(&manifest.state_database) {
        InPlace::Running => return Err("the gateway is running, stop it first".into()),
        InPlace::Used(entries) if !replace => {
            return Err(format!(
                "the gateway on this machine is in use: its audit log has {entries} entries. \
                 Restoring replaces its configuration, databases and keys. Make a backup of \
                 it, then add --replace"
            ))
        }
        InPlace::Unreadable(err) if !replace => {
            return Err(format!(
                "{}: {err}. Add --replace to restore over it",
                manifest.state_database.display()
            ))
        }
        _ => {}
    }
    let mut files = Vec::new();
    for part in [CONFIG, DATA_DIR] {
        let root = from.join(part);
        if root.is_dir() {
            list(&root, Path::new("/"), part == CONFIG, &mut files)
                .map_err(|err| format!("{}: {err}", root.display()))?;
        }
    }
    let state = &manifest.state_database;
    if !files.iter().any(|file| file.to == *state) {
        return Err(format!("the backup has no {}", state.display()));
    }
    let gateway = Gateway::find(state)?;
    let mut put = 0;
    for file in &files {
        let failed = |err: std::io::Error| {
            format!(
                "{}: {err}. The restore is not complete, run it again with --replace",
                file.to.display()
            )
        };
        put += u64::from(file.put_back(&gateway).map_err(failed)?);
    }
    // SAFETY: no arguments, cannot fail.
    #[cfg(unix)]
    unsafe {
        libc::sync()
    };
    let cfg = check_config(&manifest.config_file)
        .map_err(|err| format!("the files are back, but the gateway would not start: {err}"))?;
    let audit = admin::run(&cfg, AdminCommand::VerifyAudit)
        .map_err(|err| format!("the files are back, but not as they were: {err}"))?;
    Ok(format!(
        "{put} files restored, {} were the same already\n{audit}",
        files.len() as u64 - put
    ))
}

/// The gateway that is on this machine now.
enum InPlace {
    /// None, or one that nobody has used yet.
    New,
    /// With so many entries in its audit log.
    Used(i64),
    Running,
    /// Damaged, which may be why somebody restores.
    Unreadable(rusqlite::Error),
}

fn in_place(state: &Path) -> InPlace {
    if !state.exists() {
        return InPlace::New;
    }
    let entries = || -> rusqlite::Result<i64> {
        let db = Connection::open_with_flags(state, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.busy_timeout(Duration::from_secs(2))?;
        // SQLite allows this change only to the one connection there is, and
        // a running gateway always has one.
        db.query_row("PRAGMA journal_mode = DELETE", [], |_| Ok(()))?;
        let made: bool = db.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'audit_log')",
            [],
            |row| row.get(0),
        )?;
        match made {
            true => db.query_row("SELECT COUNT(*) FROM audit_log", [], |row| row.get(0)),
            false => Ok(0),
        }
    };
    match entries() {
        Ok(0) => InPlace::New,
        Ok(entries) => InPlace::Used(entries),
        Err(err) if err.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy) => {
            InPlace::Running
        }
        Err(err) => InPlace::Unreadable(err),
    }
}

struct Restored {
    from: PathBuf,
    to: PathBuf,
    config: bool,
}

fn list(dir: &Path, at: &Path, config: bool, found: &mut Vec<Restored>) -> std::io::Result<()> {
    let mut entries = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let (from, to) = (entry.path(), at.join(entry.file_name()));
        let kind = entry.file_type()?;
        if kind.is_dir() {
            list(&from, &to, config, found)?;
        } else if kind.is_file() {
            found.push(Restored { from, to, config });
        }
    }
    Ok(())
}

impl Restored {
    /// Whether it had to be written.
    fn put_back(&self, gateway: &Gateway) -> std::io::Result<bool> {
        let dir = self.to.parent().unwrap_or(Path::new("/"));
        gateway.make_dir(dir, self.config)?;
        let database = is_database(&self.from);
        if database {
            for end in SIDE_FILES {
                let mut side = self.to.as_os_str().to_os_string();
                side.push(end);
                match fs::remove_file(PathBuf::from(side)) {
                    Err(err) if err.kind() != ErrorKind::NotFound => return Err(err),
                    _ => {}
                }
            }
        }
        // Configuration is often mounted read-only, and then already there.
        if same(&self.from, &self.to)? {
            return Ok(false);
        }
        let mut part = self.to.as_os_str().to_os_string();
        part.push(".restoring");
        let part = PathBuf::from(part);
        fs::copy(&self.from, &part)?;
        gateway.give(&part, dir, self.config)?;
        fs::rename(&part, &self.to)?;
        Ok(true)
    }
}

fn same(a: &Path, b: &Path) -> std::io::Result<bool> {
    let (len, other) = (fs::metadata(a)?.len(), fs::metadata(b));
    match other {
        Ok(meta) if meta.is_file() && meta.len() == len => {}
        Err(err) if err.kind() != ErrorKind::NotFound => return Err(err),
        _ => return Ok(false),
    }
    let open =
        |path| fs::File::open(path).map(|file| std::io::BufReader::with_capacity(1 << 16, file));
    let (mut a, mut b) = (open(a)?.bytes(), open(b)?.bytes());
    loop {
        match (a.next().transpose()?, b.next().transpose()?) {
            (None, None) => return Ok(true),
            (x, y) if x != y => return Ok(false),
            _ => {}
        }
    }
}

/// The user and group the gateway runs as on this machine, which may have
/// other numbers than where the backup was made. `None` unless root runs
/// this: nobody else can give files away.
struct Gateway(Option<(u32, u32)>);

#[cfg(unix)]
impl Gateway {
    fn find(state: &Path) -> Result<Self, String> {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: no arguments, cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            return Ok(Self(None));
        }
        let dir = state.parent().unwrap_or(Path::new("/"));
        let meta = fs::metadata(dir).map_err(|err| {
            format!(
                "{}: {err}. Install the gateway first: its files go to the user that owns \
                 this directory",
                dir.display()
            )
        })?;
        Ok(Self(Some((meta.uid(), meta.gid()))))
    }

    /// Like the directory it is in when the gateway can use that one. In any
    /// other it gets the data, and reads the configuration through its group.
    fn owner(&self, dir: &Path, config: bool) -> std::io::Result<Option<(u32, u32)>> {
        use std::os::unix::fs::MetadataExt;
        let Some((uid, gid)) = self.0 else {
            return Ok(None);
        };
        let meta = fs::metadata(dir)?;
        Ok(Some(match (meta.uid(), meta.gid()) {
            near if near.0 == uid || near.1 == gid => near,
            _ if config => (0, gid),
            _ => (uid, gid),
        }))
    }

    fn give(&self, file: &Path, dir: &Path, config: bool) -> std::io::Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let Some((uid, gid)) = self.owner(dir, config)? else {
            return Ok(());
        };
        std::os::unix::fs::chown(file, Some(uid), Some(gid))?;
        let mut mode = fs::metadata(file)?.mode() & 0o777;
        if self.0.is_some_and(|gateway| gateway.0 != uid) {
            mode |= 0o040;
        }
        fs::set_permissions(file, fs::Permissions::from_mode(mode))
    }

    fn make_dir(&self, dir: &Path, config: bool) -> std::io::Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        if dir.is_dir() {
            return Ok(());
        }
        let above = dir.parent().unwrap_or(Path::new("/"));
        self.make_dir(above, config)?;
        fs::DirBuilder::new().mode(0o750).create(dir)?;
        match self.owner(above, config)? {
            Some((uid, gid)) => std::os::unix::fs::chown(dir, Some(uid), Some(gid)),
            None => Ok(()),
        }
    }
}

#[cfg(not(unix))]
impl Gateway {
    fn find(_: &Path) -> Result<Self, String> {
        Ok(Self(None))
    }

    fn give(&self, _: &Path, _: &Path, _: bool) -> std::io::Result<()> {
        Ok(())
    }

    fn make_dir(&self, dir: &Path, _: bool) -> std::io::Result<()> {
        fs::create_dir_all(dir)
    }
}
