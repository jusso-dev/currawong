//! `currawongd portal`: help for people who cannot open a message that is
//! held for them.
use currawong_core::config::Config;
use currawong_dlp::encrypt::PortalStore;
use currawong_store::{AuditEntry, State};
use std::path::PathBuf;

#[derive(clap::Subcommand)]
pub enum PortalCommand {
    /// Let the recipient try again after too many wrong codes. First make sure
    /// that it is the recipient who asks.
    Unlock {
        /// The link in the mail they got.
        #[arg(long)]
        link: String,
    },
}

impl PortalCommand {
    /// The file that the command replaces.
    pub fn record(&self, cfg: &Config) -> PathBuf {
        let Self::Unlock { link } = self;
        PortalStore::record_path(&cfg.encrypt.portal.dir, token_of(link))
    }
}

/// The daemon may be running.
pub fn run(cfg: &Config, command: PortalCommand) -> Result<String, String> {
    let portal = &cfg.encrypt.portal;
    if !portal.enabled {
        return Err("the portal is off: encrypt.portal.enabled".into());
    }
    let store = PortalStore::open(&portal.dir, &portal.key_path, portal.retention_days)
        .map_err(|err| err.to_string())?;
    let state = State::open(&cfg.state).map_err(|err| err.to_string())?;
    let PortalCommand::Unlock { link } = command;
    let token = token_of(&link);
    let now = currawong_auth::now_secs();
    let recipient = store.recipient(token, now).map_err(|err| err.to_string())?;
    let entry = AuditEntry::new(
        "command line",
        store.tenant(token).as_deref(),
        "portal.unlock",
        &recipient,
    );
    state.audit.append(&entry).map_err(|err| err.to_string())?;
    store.unlock(token).map_err(|err| err.to_string())?;
    Ok(format!(
        "{recipient} can open the message again, with a new code from the same link\n"
    ))
}

/// The end of `https://host/portal/<token>`, or the token alone.
fn token_of(link: &str) -> &str {
    let path = link.trim().split(['?', '#']).next().unwrap_or_default();
    let path = path.trim_end_matches('/');
    path.rsplit('/').next().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use currawong_dlp::encrypt::{PortalError, Route};

    #[test]
    fn a_locked_message_opens_again_after_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.state.database = dir.path().join("state.sqlite");
        cfg.state.key_path = dir.path().join("state.key");
        cfg.encrypt.portal.enabled = true;
        cfg.encrypt.portal.dir = dir.path().join("portal");
        cfg.encrypt.portal.key_path = dir.path().join("portal.key");
        let portal = &cfg.encrypt.portal;
        // The daemon's own store, open all along.
        let daemon = PortalStore::open(&portal.dir, &portal.key_path, 30).unwrap();
        let now = currawong_auth::now_secs();
        let route = Route {
            tenant_id: Some("acme".into()),
            ..Route::default()
        };
        let token = daemon
            .store("m1", "a@example.com.au", b"mail", &route, now)
            .unwrap();
        daemon.issue_code(&token, now).unwrap();
        while daemon.open_message(&token, "wrong", now) != Err(PortalError::Locked) {}

        let unlock = |link: String| run(&cfg, PortalCommand::Unlock { link });
        let unknown = unlock("0".repeat(64)).unwrap_err();
        assert_eq!(unknown, "no such message");
        let link = format!("https://secure.example.com.au/portal/{token}/?x=1");
        let command = PortalCommand::Unlock { link: link.clone() };
        assert_eq!(
            command.record(&cfg),
            portal.dir.join(format!("{token}.json"))
        );
        let out = unlock(link).unwrap();
        assert!(out.starts_with("a@example.com.au can open"), "{out}");

        let code = daemon.issue_code(&token, now).unwrap().code;
        assert_eq!(daemon.open_message(&token, &code, now).unwrap(), b"mail");
        let state = State::open(&cfg.state).unwrap();
        assert_eq!(state.audit.verify_chain().unwrap(), 1);
    }
}
