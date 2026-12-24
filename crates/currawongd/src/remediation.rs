//! Removing delivered mail and syncing directories: `[mailboxes]` wired to
//! the state database, the classifier's staff directory and shutdown.
use crate::supervise;
use currawong_core::{directory::StaffDirectory, Config, ResidencyGuard};
use currawong_integrations::{
    credentials,
    directory_sync::DirectorySync,
    mailbox::Router,
    remediation::{Options, Remediator},
};
use currawong_store::State;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

/// What the rest of the daemon uses. `remediator` is the
/// [`currawong_core::VerdictSink`] to report changed verdicts to.
pub struct Remediation {
    pub remediator: Arc<Remediator>,
    pub directory: Arc<DirectorySync>,
}

/// `--check-config`: everything about `[mailboxes]` that can be known without
/// a network, including whether this build has EWS support.
pub fn check(cfg: &Config, guard: &Arc<ResidencyGuard>) -> Result<(), String> {
    let mailboxes = &cfg.mailboxes;
    // Nothing is read from this state; the clients only need one to exist.
    let state = State::in_memory().map_err(|err| err.to_string())?;
    Router::from_config(mailboxes, &cfg.relay.tenants, guard, &state)
        .map_err(|err| format!("mailboxes: {err}"))?;
    let files: Vec<&PathBuf> = mailboxes
        .m365
        .iter()
        .filter_map(|c| c.client_secret_file.as_ref())
        .chain(
            mailboxes
                .google_workspace
                .iter()
                .filter_map(|c| c.service_account_key_file.as_ref()),
        )
        .chain(
            mailboxes
                .exchange_ews
                .iter()
                .filter_map(|c| c.password_file.as_ref()),
        )
        .collect();
    for file in files {
        std::fs::File::open(file).map_err(|err| format!("mailboxes: {}: {err}", file.display()))?;
    }
    Ok(())
}

/// Start the removal worker and one directory sync per tenant that has one.
/// Runs with nothing configured too: a changed verdict is still recorded, and
/// a delivered copy that no platform can remove is reported.
pub fn start(
    cfg: &Config,
    guard: &Arc<ResidencyGuard>,
    state: &State,
    staff: Option<Arc<StaffDirectory>>,
    shutdown: &CancellationToken,
) -> Result<Remediation, String> {
    let mailboxes = &cfg.mailboxes;
    let router = Router::from_config(mailboxes, &cfg.relay.tenants, guard, state)
        .map_err(|err| format!("mailboxes: {err}"))?
        .with_live(cfg.overlay.clone());
    for name in credentials::missing(mailboxes, &state.secrets).map_err(|err| err.to_string())? {
        tracing::warn!(secret = %name, "not entered yet, so this mailbox platform cannot be used");
    }
    let router = Arc::new(router);
    let options = Options::from_config(mailboxes, cfg.state.message_retention_days);
    let remediator = Remediator::new(state.clone(), Arc::clone(&router), options)
        .map_err(|err| err.to_string())?;
    let (worker, stop) = (Arc::clone(&remediator), shutdown.clone());
    tokio::spawn(supervise(
        "remediation",
        shutdown.clone(),
        Duration::from_secs(5),
        move || Arc::clone(&worker).run(stop.clone()),
    ));
    let directory =
        DirectorySync::new(state.clone(), router, staff).map_err(|err| err.to_string())?;
    let every = Duration::from_secs(mailboxes.sync_hours.saturating_mul(3600));
    directory.spawn(every, shutdown);
    Ok(Remediation {
        remediator,
        directory,
    })
}
