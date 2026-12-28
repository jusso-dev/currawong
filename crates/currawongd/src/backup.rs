//! `currawongd backup`: a copy of what the gateway keeps, made while it runs.
//!
//! What to copy is read off the configuration: every file and directory it
//! names, so that a new setting is in the backup from the day it exists.
use currawong_core::config::Config;
use rusqlite::{
    backup::{Backup, StepResult},
    Connection, OpenFlags,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File},
    io::{ErrorKind, Read},
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

/// How long to wait for a database that somebody else is writing to.
const BUSY: Duration = Duration::from_secs(60);
/// Named by the configuration and no part of a backup: a program, and events
/// on their way to a SIEM.
const NOT_KEPT: [&str; 2] = ["worker_binary", "overflow_dir"];
/// Settings that name what the gateway collects. The rest is configuration.
const DATA: [&str; 3] = ["dir", "report_dir", "click_log"];

/// The two halves of a backup, and the file that says where it belongs.
pub(crate) const CONFIG: &str = "config";
pub(crate) const DATA_DIR: &str = "data";
pub(crate) const MANIFEST: &str = "backup.json";
/// What SQLite keeps beside a database.
pub(crate) const SIDE_FILES: [&str; 3] = ["-wal", "-shm", "-journal"];

/// What a restore has to know before it can read the configuration.
#[derive(Serialize, Deserialize)]
pub(crate) struct Manifest {
    /// Of the gateway that made it.
    version: String,
    /// RFC 3339.
    made_at: String,
    pub config_file: PathBuf,
    pub state_database: PathBuf,
}

impl Manifest {
    pub fn read(dir: &Path) -> Result<Self, String> {
        let path = dir.join(MANIFEST);
        let bytes = fs::read(&path).map_err(|err| {
            format!(
                "{}: {err}. Is this a backup made by currawongd?",
                path.display()
            )
        })?;
        serde_json::from_slice(&bytes).map_err(|err| format!("{}: {err}", path.display()))
    }
}

/// Copy everything to `target`, which must not exist yet. It is there under
/// that name only once it is complete.
pub fn run(cfg: &Config, config_file: &Path, target: &Path) -> Result<String, String> {
    let absolute =
        |path: &Path| std::path::absolute(path).map_err(|err| format!("{}: {err}", path.display()));
    let target = absolute(target)?;
    if target.symlink_metadata().is_ok() {
        return Err(format!("{} is there already", target.display()));
    }
    let config_file = absolute(config_file)?;
    let mut named = named(cfg)?;
    named.insert(config_file.clone(), false);
    let now = time::OffsetDateTime::now_utc();
    let manifest = Manifest {
        version: env!("CARGO_PKG_VERSION").into(),
        made_at: now
            .format(&time::format_description::well_known::Rfc3339)
            .map_err(|err| err.to_string())?,
        config_file,
        state_database: absolute(&cfg.state.database)?,
    };
    let manifest = serde_json::to_vec_pretty(&manifest).map_err(|err| err.to_string())?;
    let name = target
        .file_name()
        .ok_or_else(|| format!("{} is not a name for a directory", target.display()))?;
    let parent = target.parent().unwrap_or(Path::new("/"));
    let real = parent
        .canonicalize()
        .map_err(|err| format!("{}: {err}", parent.display()))?;
    for dir in named.keys().filter(|path| path.is_dir()) {
        let dir = dir.canonicalize().unwrap_or_else(|_| dir.clone());
        if real.starts_with(&dir) {
            return Err(format!(
                "{} is part of what is copied, choose a place outside it",
                dir.display()
            ));
        }
    }
    let mut part = name.to_os_string();
    part.push(".part");
    let part = parent.join(part);
    private_dir(&part)?;
    let copied = Copy::new(&part, &named).all(&named);
    let done = copied.and_then(|copied| {
        fs::write(part.join(MANIFEST), manifest).map_err(|err| format!("{MANIFEST}: {err}"))?;
        // One flush for all of it, before it gets its name.
        #[cfg(unix)]
        // SAFETY: no arguments, cannot fail.
        unsafe {
            libc::sync()
        };
        fs::rename(&part, &target).map_err(|err| format!("{}: {err}", target.display()))?;
        Ok(copied)
    });
    let (files, bytes) = done.inspect_err(|_| {
        let _ = fs::remove_dir_all(&part);
    })?;
    let mut out = format!(
        "{files} files, {:.1} MB, copied to {}\n",
        bytes as f64 / 1e6,
        target.display()
    );
    if cfg.quarantine.blob_store.kind == "s3" {
        out.push_str("held mail is in the S3 bucket and was not copied\n");
    }
    Ok(out)
}

/// The files and directories that the configuration names and that are there.
/// `true` for what the gateway collects.
fn named(cfg: &Config) -> Result<BTreeMap<PathBuf, bool>, String> {
    let mut all = serde_json::to_value(cfg).map_err(|err| err.to_string())?;
    // Mail on its way is left out: restored, it would be sent twice.
    all["spool"] = Value::Null;
    all["quarantine"]["dir"] = serde_json::json!(cfg.quarantine_dir());
    let mut found = BTreeMap::new();
    collect("", &all, &mut found);
    Ok(found)
}

fn collect(key: &str, value: &Value, found: &mut BTreeMap<PathBuf, bool>) {
    match value {
        Value::Object(fields) => {
            for (key, value) in fields {
                collect(key, value, found);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect(key, item, found);
            }
        }
        Value::String(text) if text.contains('/') && !NOT_KEPT.contains(&key) => {
            let Ok(path) = std::path::absolute(text) else {
                return;
            };
            // Not a socket, and not a network such as 10.0.0.0/8.
            if path.is_file() || path.is_dir() {
                let data = DATA.contains(&key) || is_database(&path);
                found.insert(path, data);
            }
        }
        _ => {}
    }
}

/// By what is in it, or, when that is still in the log beside it, by the log.
pub(crate) fn is_database(path: &Path) -> bool {
    let mut log = path.as_os_str().to_os_string();
    log.push("-wal");
    let mut start = [0u8; 16];
    File::open(path)
        .and_then(|mut file| file.read_exact(&mut start))
        .is_ok_and(|()| &start == b"SQLite format 3\0")
        || Path::new(&log).is_file()
}

struct Copy {
    config: PathBuf,
    data: PathBuf,
    /// Copied on their own, so left out of the directory they are in.
    named: HashSet<PathBuf>,
    files: u64,
    bytes: u64,
}

impl Copy {
    fn new(part: &Path, named: &BTreeMap<PathBuf, bool>) -> Self {
        Self {
            config: part.join(CONFIG),
            data: part.join(DATA_DIR),
            named: named.keys().cloned().collect(),
            files: 0,
            bytes: 0,
        }
    }

    fn all(mut self, named: &BTreeMap<PathBuf, bool>) -> Result<(u64, u64), String> {
        for (path, data) in named {
            let root = if *data { &self.data } else { &self.config }.clone();
            if path.is_dir() {
                self.directory(path, &root)?;
            } else {
                self.file(path, &root)
                    .map_err(|err| format!("{}: {err}", path.display()))?;
            }
        }
        Ok((self.files, self.bytes))
    }

    fn directory(&mut self, dir: &Path, root: &Path) -> Result<(), String> {
        let failed = |path: &Path, err: std::io::Error| format!("{}: {err}", path.display());
        let mut entries = Vec::new();
        match fs::read_dir(dir) {
            Ok(found) => {
                for entry in found {
                    entries.push(entry.map_err(|err| failed(dir, err))?.path());
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(failed(dir, err)),
        }
        // The index of held mail goes before the mail. What comes in between
        // the two is then a file nobody asks for, and not a missing one.
        entries.sort_by_cached_key(|path| (!is_database(path), path.clone()));
        for path in entries {
            let name = path.to_string_lossy();
            let passing = SIDE_FILES.iter().chain(&[".tmp"]);
            if self.named.contains(&path) || passing.into_iter().any(|end| name.ends_with(end)) {
                continue;
            }
            let copied = match fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_dir() => {
                    self.directory(&path, root)?;
                    Ok(())
                }
                Ok(_) if path.is_file() => self.file(&path, root),
                Ok(_) => Ok(()),
                Err(err) => Err(err),
            };
            match copied {
                // Released, delivered or expired since the directory was read.
                Err(err) if err.kind() == ErrorKind::NotFound && !path.exists() => {}
                other => other.map_err(|err| failed(&path, err))?,
            }
        }
        Ok(())
    }

    /// Under `root` at the path it has now.
    fn file(&mut self, from: &Path, root: &Path) -> std::io::Result<()> {
        let to = place(from, root)?;
        if is_database(from) {
            private_file(&to)?;
            copy_database(from, &to)
                .map_err(|err| std::io::Error::other(format!("not copied: {err}")))?;
        } else {
            fs::copy(from, &to)?;
        }
        same_owner_and_mode(from, &to)?;
        self.files += 1;
        self.bytes += fs::metadata(&to)?.len();
        Ok(())
    }
}

/// `from` below `root`, with the directories above it made like the originals.
fn place(from: &Path, root: &Path) -> std::io::Result<PathBuf> {
    let (mut at, mut to) = (PathBuf::from("/"), root.to_path_buf());
    fs::create_dir_all(root)?;
    let parts: Vec<&std::ffi::OsStr> = from
        .components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();
    let (file, dirs) = parts
        .split_last()
        .ok_or_else(|| std::io::Error::other("not a file"))?;
    for dir in dirs {
        at.push(dir);
        to.push(dir);
        match fs::create_dir(&to) {
            Ok(()) => same_owner_and_mode(&at, &to)?,
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    Ok(to.join(file))
}

/// One consistent state of a database that others may be writing to.
fn copy_database(from: &Path, to: &Path) -> Result<(), String> {
    let text = |err: rusqlite::Error| err.to_string();
    let source =
        Connection::open_with_flags(from, OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(text)?;
    let mut copy = Connection::open(to).map_err(text)?;
    {
        let backup = Backup::new(&source, &mut copy).map_err(text)?;
        let began = Instant::now();
        // All pages in one step: a write by another process would otherwise
        // start it again from the first page, for as long as mail comes in.
        while !matches!(backup.step(-1).map_err(text)?, StepResult::Done) {
            if began.elapsed() > BUSY {
                return Err("the database was busy for too long".into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let verdict: String = copy
        .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
        .map_err(text)?;
    match verdict.as_str() {
        "ok" => copy.close().map_err(|(_, err)| err.to_string()),
        problem => Err(format!("the copy is damaged: {problem}")),
    }
}

fn private_dir(dir: &Path) -> Result<(), String> {
    let mut make = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut make, 0o700);
    make.create(dir).map_err(|err| match err.kind() {
        ErrorKind::AlreadyExists => format!(
            "{} is left from a backup that did not finish, delete it first",
            dir.display()
        ),
        _ => format!("{}: {err}", dir.display()),
    })
}

fn private_file(file: &Path) -> std::io::Result<()> {
    let mut make = File::options();
    make.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut make, 0o600);
    make.open(file).map(|_| ())
}

/// So that copying it back is all there is to do. Only root can give a file
/// away; for anyone else it stays theirs.
fn same_owner_and_mode(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = fs::metadata(from)?;
        let mut mode = meta.mode() & 0o777;
        if meta.is_dir() {
            // The rest has to fit in.
            mode |= 0o700;
        }
        // SAFETY: no arguments, cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            std::os::unix::fs::chown(to, Some(meta.uid()), Some(meta.gid()))?;
        }
        fs::set_permissions(to, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = (from, to);
    Ok(())
}
