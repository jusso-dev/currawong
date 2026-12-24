//! Runs the sandbox beside the pipeline: `[sandbox]` in the configuration.
use crate::{supervise, Pipeline};
use currawong_core::{config::Config, ResidencyGuard, VerdictSink};
use currawong_scan::sandbox::{cape::CapeClient, Detonator, Sandbox};
use currawong_store::State;
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

/// The detonator `cfg` describes, talking to `sandbox`.
pub fn detonator(
    cfg: &Config,
    state: &State,
    sandbox: Arc<dyn Sandbox>,
    sink: Arc<dyn VerdictSink>,
) -> Result<Arc<Detonator>, String> {
    let dir = cfg.spool.dir.join("sandbox");
    Detonator::new(cfg.sandbox.clone(), dir, sandbox, state, sink).map(Arc::new)
}

/// Give `pipeline` the configured sandbox and start the background pass that
/// submits files and collects results. A late malicious result goes to
/// `sink`, which removes delivered copies. Does nothing when it is off.
pub fn attach_sandbox(
    pipeline: Pipeline,
    cfg: &Config,
    guard: &Arc<ResidencyGuard>,
    state: &State,
    sink: Arc<dyn VerdictSink>,
    shutdown: &CancellationToken,
) -> Result<Pipeline, String> {
    if !cfg.sandbox.enabled {
        return Ok(pipeline);
    }
    let cape = Arc::new(CapeClient::new(&cfg.sandbox, Arc::clone(guard))?);
    let detonator = detonator(cfg, state, cape, sink)?;
    tracing::info!(url = %cfg.sandbox.url, mode = ?cfg.sandbox.mode, "sandbox enabled");
    let background = Arc::clone(&detonator);
    tokio::spawn(supervise_passes(background, shutdown.clone()));
    Ok(pipeline.with_sandbox(detonator))
}

async fn supervise_passes(detonator: Arc<Detonator>, shutdown: CancellationToken) {
    supervise("sandbox", shutdown, Duration::from_secs(5), move || {
        let detonator = Arc::clone(&detonator);
        async move {
            loop {
                if let Err(err) = detonator.run_pass().await {
                    tracing::error!(%err, "sandbox pass failed");
                }
                tokio::time::sleep(detonator.poll_interval()).await;
            }
        }
    })
    .await;
}
