//! `currawongd dkim` and `currawongd admin` make key and database files, and
//! are often run as root. The files are private to their owner, so one that
//! stayed with root would stop the gateway from starting.
use std::path::{Path, PathBuf};

/// Gives the files a command creates to the user that owns the state
/// directory, which is the one the gateway runs as.
pub struct HandOver {
    /// uid and gid. `None` when there is nothing to do: the command does not
    /// run as root, or the gateway does.
    to: Option<(u32, u32)>,
    /// Files that were not there before the command, or that it replaces.
    ours: Vec<PathBuf>,
}

impl HandOver {
    /// Before the command. `database` is in the state directory; `files` are
    /// all that the command may create.
    pub fn prepare(database: &Path, files: &[&Path]) -> Self {
        // SAFETY: no arguments, cannot fail.
        #[cfg(unix)]
        let root = unsafe { libc::geteuid() } == 0;
        #[cfg(not(unix))]
        let root = false;
        Self::for_user(root, database, files)
    }

    fn for_user(root: bool, database: &Path, files: &[&Path]) -> Self {
        let to = root
            .then(|| database.parent().and_then(owner))
            .flatten()
            .filter(|(uid, _)| *uid != 0);
        let ours = files.iter().filter(|file| !file.exists());
        Self {
            to,
            ours: ours.map(|file| file.to_path_buf()).collect(),
        }
    }

    /// The command puts a new file in the place of `file`.
    pub fn replacing(mut self, file: PathBuf) -> Self {
        self.ours.push(file);
        self
    }

    /// After the command, whether or not it worked.
    pub fn finish(self) -> Result<(), String> {
        let Some((uid, gid)) = self.to else {
            return Ok(());
        };
        for file in self.ours.iter().filter(|file| file.exists()) {
            // Does not follow a link that somebody put there meanwhile.
            #[cfg(unix)]
            std::os::unix::fs::lchown(file, Some(uid), Some(gid)).map_err(|err| {
                format!(
                    "{} belongs to root and the gateway cannot read it: {err}",
                    file.display()
                )
            })?;
            #[cfg(not(unix))]
            let _ = (file, uid, gid);
        }
        Ok(())
    }
}

/// Give a file that was just written to whoever owns the directory it is in.
/// For a command that root may run in a directory of the gateway's.
pub fn like_its_directory(file: &Path) -> Result<(), String> {
    HandOver::prepare(file, &[])
        .replacing(file.to_path_buf())
        .finish()
}

#[cfg(unix)]
fn owner(dir: &Path) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(dir).ok()?;
    Some((meta.uid(), meta.gid()))
}

#[cfg(not(unix))]
fn owner(_: &Path) -> Option<(u32, u32)> {
    None
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn only_new_files_go_to_the_owner_of_the_state_directory() {
        let state = tempfile::tempdir().unwrap();
        let etc = tempfile::tempdir().unwrap();
        let database = state.path().join("dkim.sqlite");
        let key = etc.path().join("dkim.kek");
        let old = state.path().join("old");
        std::fs::write(&old, "").unwrap();
        let files = [database.as_path(), &key, &old];

        let me = owner(state.path()).unwrap();
        let plan = HandOver::for_user(true, &database, &files);
        assert_eq!(plan.ours, [database.clone(), key.clone()]);
        // Where the gateway runs as root, so may its files.
        assert_eq!(plan.to, (me.0 != 0).then_some(me));
        std::fs::write(&key, "key").unwrap();
        let plan = plan.replacing(old.clone());
        assert!(plan.ours.contains(&old));
        // The database was never made, which is not an error.
        plan.finish().unwrap();
        assert_eq!(owner(&key).unwrap().0, me.0);

        assert_eq!(HandOver::for_user(false, &database, &files).to, None);
        let nowhere = Path::new("/nonexistent/state/dkim.sqlite");
        assert_eq!(HandOver::for_user(true, nowhere, &files).to, None);
    }
}
