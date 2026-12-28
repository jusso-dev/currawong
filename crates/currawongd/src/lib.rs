//! Gateway daemon library. The binary is `currawongd`.
pub mod admin;
pub mod backup;
mod business_hours;
pub mod dkim;
mod dmarc;
mod encrypt;
pub mod exchange;
mod feeds;
pub mod handover;
mod health;
mod hybrid;
mod journal;
mod llm;
mod periodic;
mod pipeline;
pub mod portal;
pub mod queue;
mod recall;
pub mod refusals;
pub mod remediation;
pub mod residency;
pub mod restore;
mod sandbox;
mod scheduler;
pub mod smtp_login;
mod stamp;
mod state;

pub use dmarc::{is_public, send_dmarc_reports, supervise, BimiJob, BimiWorker, BIMI_QUEUE};
pub use encrypt::SpoolMailer;
pub use feeds::ThreatIntel;

pub use health::{
    checks_for, reload_certificates, ClamdReady, NotDraining, SignaturesReady, SpoolWritable,
    WorkerReady,
};
pub use hybrid::DirectoryLocator;
pub use journal::{purge_journal_copies, start_monitoring};
pub use llm::attach_llm;
pub use periodic::{
    clamd_signatures, config_digest, prune_reports, purge_finished, record_spool_depth, report_due,
    report_signing_key, report_tick, residency_reports, smime_certificates, spool_depth,
    write_report, LastReport, ReportHealth, REPORT_CHECK,
};
pub use pipeline::{worker_binary, worker_pool, Pipeline};
pub use recall::Recall;
pub use sandbox::{attach_sandbox, detonator};
pub use scheduler::{classify_new, classify_pending, pending_scan, ready_to_deliver};
pub use state::{purge_messages, DirectoryVerifier, LogDeliveries};

use currawong_admin::routes::click::{ClickLimits, ClickLog, ClickState, OwnerOf};
use currawong_core::{config::Config, residency::ResidencyGuard, Config as CoreConfig};
use currawong_scan::engines::yara::{compile_dir, RuleSummary};
use currawong_scan::urls::{LocalBlocklist, UrlReputation, UrlRewriter, UrlSigner};
use currawong_store::State;
use std::{path::Path, sync::Arc};

/// Load and validate. Validation includes the residency check on clamd and
/// every content endpoint.
pub fn check_config(path: &Path) -> Result<CoreConfig, String> {
    let cfg = Config::load(path).map_err(|err| err.to_string())?;
    cfg.validate().map_err(|err| err.to_string())?;
    cfg.check_clamd().map_err(|err| err.to_string())?;
    currawong_smtp::delivery::check_exchange_tls(&cfg)?;
    if cfg.classify.enabled {
        currawong_classify::check_config(&cfg.classify).map_err(|err| err.to_string())?;
    }
    currawong_policy::load_pack(&cfg.policy).map_err(|err| err.to_string())?;
    let guard = ResidencyGuard::from_config(&cfg.residency).map_err(|err| err.to_string())?;
    // The guard checks HTTP URLs; a syslog collector is checked as
    // https://host:port, as the exporter does.
    let sinks: Vec<String> = cfg
        .events
        .destinations()
        .into_iter()
        .map(|sink| match sink.split_once("://") {
            Some(("syslog" | "syslog-tls", rest)) => format!("https://{rest}"),
            _ => sink,
        })
        .collect();
    guard
        .enforce_startup(&sinks)
        .map_err(|err| format!("events: {err}"))?;
    let guard = Arc::new(guard);
    remediation::check(&cfg, &guard)?;
    yara_summary(&cfg)?;
    currawong_integrations::feeds::check_files(&cfg.feeds)?;
    check_scan_services(&cfg, guard)?;
    if cfg.url_rewrite.enabled {
        url_rewriter(&cfg)?;
        click_limits(&cfg)?;
    }
    Ok(cfg)
}

/// The sandbox and language model clients build: their token, key and CA
/// files are readable.
fn check_scan_services(cfg: &CoreConfig, guard: Arc<ResidencyGuard>) -> Result<(), String> {
    if cfg.sandbox.enabled {
        currawong_scan::sandbox::cape::CapeClient::new(&cfg.sandbox, Arc::clone(&guard))?;
    }
    if cfg.llm.enabled {
        currawong_scan::llm::OpenAiCompat::new(&cfg.llm, guard)?;
    }
    Ok(())
}

fn url_rewriter(cfg: &CoreConfig) -> Result<UrlRewriter, String> {
    let urls = &cfg.url_rewrite;
    UrlRewriter::new(
        UrlSigner::from_file(&urls.key_file)?,
        &urls.base_url,
        &urls.allow_domains,
        urls.ttl_days.saturating_mul(86_400),
        urls.max_message_bytes,
    )
}

/// The link rewriter and the click service state for `url_rewrite`.
pub fn url_protection(cfg: &CoreConfig) -> Result<(UrlRewriter, ClickState), String> {
    let urls = &cfg.url_rewrite;
    let rewriter = url_rewriter(cfg)?;
    let signer = rewriter.signer().clone();
    let reputation: Arc<dyn UrlReputation> = Arc::new(local_blocklist(cfg));
    let log = ClickLog::open(&urls.click_log, urls.click_log_max_bytes)
        .map_err(|err| format!("click log {}: {err}", urls.click_log.display()))?;
    Ok((
        rewriter,
        ClickState::new(signer, reputation, log, click_limits(cfg)?),
    ))
}

/// Whose message a clicked link was in: from the message log, or from the
/// recipients once the log has forgotten the message.
pub fn click_owner(cfg: &CoreConfig, state: &State) -> OwnerOf {
    let (cfg, log) = (cfg.clone(), state.messages.clone());
    Arc::new(move |message, recipients| {
        let logged = log.of_message(message).unwrap_or_else(|err| {
            tracing::error!(%err, "message log not read for a click");
            Vec::new()
        });
        if let Some(tenant) = logged.into_iter().find_map(|row| row.tenant_id) {
            return Some(tenant);
        }
        let first = recipients.split(',').next()?;
        cfg.live().owner(first.rsplit_once('@')?.1)
    })
}

/// The operator's own list, `url_rewrite.blocklist`.
fn local_blocklist(cfg: &CoreConfig) -> LocalBlocklist {
    let urls = &cfg.url_rewrite;
    match &urls.blocklist {
        Some(path) => LocalBlocklist::from_file(path),
        None => LocalBlocklist::from_entries(""),
    }
    .with_warn_unknown(urls.warn_unknown)
}

fn click_limits(cfg: &CoreConfig) -> Result<ClickLimits, String> {
    let urls = &cfg.url_rewrite;
    let trusted_proxies = urls
        .trusted_proxies
        .iter()
        .map(|entry| {
            entry
                .parse::<ipnet::IpNet>()
                .or_else(|_| entry.parse::<std::net::IpAddr>().map(ipnet::IpNet::from))
                .map_err(|_| {
                    format!("url_rewrite.trusted_proxies: {entry:?} is not an address or CIDR")
                })
        })
        .collect::<Result<_, _>>()?;
    Ok(ClickLimits {
        per_client: urls.clicks_per_minute_per_client,
        per_link: urls.clicks_per_minute_per_link,
        trusted_proxies,
    })
}

/// Compile the configured YARA rules. `--check-config` prints the summary:
/// rule and tag counts and compiler warnings.
pub fn yara_summary(cfg: &CoreConfig) -> Result<Option<RuleSummary>, String> {
    if cfg.scanner.yara.rules_dir.as_os_str().is_empty() {
        return Ok(None);
    }
    compile_dir(&cfg.scanner.yara.rules_dir).map(|(_, summary)| Some(summary))
}

/// Build the `[events]` sinks and install the process-wide event bus. Does
/// nothing when no sink is configured. Must run inside the Tokio runtime.
pub fn start_events(cfg: &CoreConfig, guard: Arc<ResidencyGuard>) -> Result<(), String> {
    let events = &cfg.events;
    if events.destinations().is_empty() {
        return Ok(());
    }
    let overflow = events
        .overflow_dir
        .clone()
        .unwrap_or_else(|| cfg.spool.dir.join("events"));
    let bus = currawong_integrations::export::EventBus::from_config(
        events,
        guard,
        &cfg.gateway.hostname,
        &overflow,
    )
    .map_err(|err| format!("events: {err}"))?;
    if currawong_integrations::export::install(bus).is_err() {
        return Err("events: an event bus is already installed".into());
    }
    tracing::info!(sinks = ?events.destinations(), "event export started");
    Ok(())
}

pub fn install_tracing(cfg: &CoreConfig) {
    currawong_core::telemetry::init_tracing(&cfg.log);
}
