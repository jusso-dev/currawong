//! currawongd: SMTP listeners, the scan pipeline and outbound delivery.
use clap::Parser;
use currawong_admin::{audit::QuarantineAudit, routes::portal::PortalState};
use currawong_auth::{AuthChecker, DmarcEventStore};
use currawong_core::residency::ResidencyGuard;
use currawong_dlp::encrypt::PortalStore;
use currawong_quarantine::brand::Brands;
use currawong_scan::{ClamdAddress, ClamdClient};
use currawong_smtp::{
    acme::Acme, checks::CheckStack, delivery::Deliverer, dns::HickoryDns, limits::ConnectionLimits,
    relay::Relay, server::SmtpServer, session::SessionContext, tls::TlsManager,
};
use currawong_spool::Spool;
use currawong_store::State;
use currawongd::{
    admin::AdminParts, check_config, checks_for, classify_pending, handover::HandOver,
    purge_finished, purge_messages, report_signing_key, residency_reports, send_dmarc_reports,
    spool_depth, start_monitoring, supervise, BimiWorker, DirectoryLocator, DirectoryVerifier,
    LogDeliveries, Pipeline, Recall, ReportHealth, SpoolMailer, ThreatIntel, BIMI_QUEUE,
    REPORT_CHECK,
};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

/// How long background work gets to finish once the SMTP listeners have
/// drained. The 30 s listener drain, this and [`EVENT_FLUSH`] have to fit in
/// the 60 s that the systemd unit and the Helm chart allow before SIGKILL.
const BACKGROUND_DRAIN: Duration = Duration::from_secs(15);
/// How long events still in the export queue get to go out.
const EVENT_FLUSH: Duration = Duration::from_secs(10);

#[derive(Parser)]
#[command(
    name = "currawongd",
    version,
    about = "Email security gateway for Australian organisations"
)]
struct Args {
    /// Path to the TOML configuration.
    #[arg(long, default_value = "/etc/currawong/currawong.toml")]
    config: PathBuf,
    /// Load and validate the configuration, then exit.
    #[arg(long)]
    check_config: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Manage DKIM and ARC signing keys.
    #[command(subcommand)]
    Dkim(currawongd::dkim::DkimCommand),
    /// Manage admin accounts and check the audit log.
    #[command(subcommand)]
    Admin(currawongd::admin::AdminCommand),
    /// Manage the logins that servers and devices send mail out with.
    #[command(subcommand)]
    SmtpLogin(currawongd::smtp_login::SmtpLoginCommand),
    /// Unlock messages held in the secure portal.
    #[command(subcommand)]
    Portal(currawongd::portal::PortalCommand),
    /// See the mail that waits, and try it again.
    #[command(subcommand)]
    Queue(currawongd::queue::QueueCommand),
    /// Verify a signed residency report. Needs no gateway or configuration.
    #[command(subcommand)]
    Residency(currawongd::residency::ResidencyCommand),
    /// Check Exchange servers, and read their certificates.
    #[command(subcommand)]
    Exchange(currawongd::exchange::ExchangeCommand),
    /// Copy the configuration, keys, databases and held mail to a new
    /// directory. The gateway can go on running.
    Backup {
        /// Where to put it. Must not exist yet.
        dir: PathBuf,
    },
    /// Put a backup back where it came from. Stop the gateway first. Needs no
    /// configuration: it is in the backup.
    Restore {
        /// The directory that `backup` made.
        dir: PathBuf,
        /// Replace a gateway that is in use on this machine.
        #[arg(long)]
        replace: bool,
    },
}

/// glibc keeps large buffers that were freed for the next ones, and after some
/// large mail that was most of the memory the gateway had. From this size on
/// they come from the system, and go back to it.
fn give_back_large_buffers() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: it sets a parameter of malloc, and nothing else.
    unsafe {
        libc::mallopt(libc::M_MMAP_THRESHOLD, 1 << 20);
    }
}

#[tokio::main]
async fn main() {
    give_back_large_buffers();
    let args = Args::parse();
    let command = match args.command {
        // An auditor has a report and a key, and no gateway.
        Some(Command::Residency(command)) => {
            return finish(currawongd::residency::run(command), Ok(()))
        }
        Some(Command::Restore { dir, replace }) => {
            return finish(currawongd::restore::run(&dir, replace), Ok(()))
        }
        other => other,
    };
    let cfg = match check_config(&args.config) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("currawongd: {err}");
            std::process::exit(1);
        }
    };
    if args.check_config {
        if let Ok(Some(summary)) = currawongd::yara_summary(&cfg) {
            println!("yara: {summary}");
            for warning in &summary.warnings {
                println!("yara warning: {warning}");
            }
        }
        // A policy database, once seeded, is checked when the gateway loads it.
        if let Ok(pack) = currawong_policy::load_pack(&cfg.policy) {
            for warning in pack.warnings() {
                println!("policy warning: {warning}");
            }
        }
        if let (Some(cert), Some(key)) = (&cfg.tls.cert, &cfg.tls.key) {
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            if let Some(problem) = currawong_smtp::tls::problem(cert, key, now) {
                println!("tls warning: {problem}");
            }
        }
        println!("configuration ok");
        return;
    }
    if let Some(command) = command {
        let (dkim, state) = (&cfg.dkim, &cfg.state);
        let handover = match &command {
            Command::Dkim(_) => {
                HandOver::prepare(&dkim.database, &[&dkim.database, &dkim.kek_path])
            }
            Command::Portal(command) => {
                let portal = &cfg.encrypt.portal;
                HandOver::prepare(
                    &state.database,
                    &[
                        &state.database,
                        &state.key_path,
                        &portal.dir,
                        &portal.key_path,
                    ],
                )
                .replacing(command.record(&cfg))
            }
            _ => HandOver::prepare(
                &state.database,
                &[&state.database, &state.key_path, &cfg.relay.database],
            ),
        };
        let result = match command {
            Command::Dkim(command) => match AuthChecker::new(&cfg.auth.authserv_id) {
                Ok(dns) => currawongd::dkim::run(&cfg, command, &dns).await,
                Err(err) => Err(err),
            },
            Command::Admin(command) => currawongd::admin::run(&cfg, command),
            Command::SmtpLogin(command) => currawongd::smtp_login::run(&cfg, command),
            Command::Portal(command) => currawongd::portal::run(&cfg, command),
            Command::Queue(command) => currawongd::queue::run(&cfg, command).await,
            Command::Residency(command) => currawongd::residency::run(command),
            Command::Restore { dir, replace } => currawongd::restore::run(&dir, replace),
            Command::Backup { dir } => currawongd::backup::run(&cfg, &args.config, &dir),
            Command::Exchange(command) => match HickoryDns::system() {
                Ok(dns) => currawongd::exchange::run(&cfg, command, Arc::new(dns)).await,
                Err(err) => Err(err.to_string()),
            },
        };
        return finish(result, handover.finish());
    }
    currawongd::install_tracing(&cfg);
    currawong_core::telemetry::install_metrics();
    if let Err(err) = run(cfg).await {
        tracing::error!(%err, "currawongd stopped");
        std::process::exit(1);
    }
}

/// Print what a command had to say, and exit with 1 if anything failed.
fn finish(result: Result<String, String>, handed: Result<(), String>) {
    // Printed whatever became of the files: it may be a password that is
    // shown once.
    if let Ok(out) = &result {
        print!("{out}");
    }
    let errors: Vec<String> = [result.err(), handed.err()].into_iter().flatten().collect();
    for err in &errors {
        eprintln!("currawongd: {err}");
    }
    if !errors.is_empty() {
        std::process::exit(1);
    }
}

async fn run(cfg: currawong_core::Config) -> Result<(), String> {
    // Parser workers run as this user; they must not be able to ptrace the
    // daemon or read /proc/<pid>/mem.
    #[cfg(target_os = "linux")]
    // SAFETY: plain prctl with constant arguments.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err("PR_SET_DUMPABLE failed".into());
    }
    let guard =
        Arc::new(ResidencyGuard::from_config(&cfg.residency).map_err(|err| err.to_string())?);
    guard.enforce_config(&cfg).map_err(|err| err.to_string())?;
    let report_key = report_signing_key(&cfg)?;
    currawongd::start_events(&cfg, Arc::clone(&guard))?;
    let cfg = Arc::new(cfg);
    let shutdown = CancellationToken::new();
    let report_health = ReportHealth::default();
    if let Some(key) = report_key {
        tokio::spawn(residency_reports(
            Arc::clone(&cfg),
            Arc::clone(&guard),
            key,
            report_health.clone(),
            shutdown.clone(),
            time::OffsetDateTime::now_utc,
            REPORT_CHECK,
        ));
    }
    let spool = Arc::new(
        Spool::open(&cfg.spool.dir)
            .await
            .map_err(|err| err.to_string())?,
    );
    spool.recover().await.map_err(|err| err.to_string())?;
    tokio::spawn(spool_depth(
        Arc::clone(&spool),
        Duration::from_secs(cfg.delivery.poll_secs.max(1)),
        shutdown.clone(),
    ));
    tokio::spawn(purge_finished(
        Arc::clone(&spool),
        Duration::from_secs(cfg.spool.keep_finished_hours.saturating_mul(3600)),
        shutdown.clone(),
    ));
    let clamd = &cfg.scanner.clamd.address;
    if cfg.scanner.enabled && !clamd.is_empty() {
        let clamd = ClamdClient::new(ClamdAddress::parse(clamd)?, true);
        tokio::spawn(currawongd::clamd_signatures(
            clamd,
            cfg.limits.max_message_bytes,
            shutdown.clone(),
        ));
    }
    // ACME: answer HTTP-01 from now on, and get a certificate before any TLS
    // listener starts if the cached one is missing or due for renewal.
    let acme = match &cfg.tls.acme {
        Some(acme_cfg) => {
            let acme = Arc::new(Acme::new(acme_cfg.clone()).map_err(|err| err.to_string())?);
            let http = TcpListener::bind(&acme_cfg.http_bind)
                .await
                .map_err(|err| format!("tls.acme.http_bind {}: {err}", acme_cfg.http_bind))?;
            tokio::spawn(Arc::clone(&acme).serve_http01(http, shutdown.clone()));
            acme.ensure().await.map_err(|err| err.to_string())?;
            Some(acme)
        }
        None => None,
    };
    let (cert, key) = match &acme {
        Some(acme) => (Some(acme.cert_path()), Some(acme.key_path())),
        None => (cfg.tls.cert.clone(), cfg.tls.key.clone()),
    };
    let tls = match (&cert, &key) {
        (Some(cert), Some(key)) => Some(Arc::new(
            TlsManager::load(cert, key).map_err(|err| err.to_string())?,
        )),
        _ => None,
    };
    if let (Some(acme), Some(tls)) = (&acme, &tls) {
        tokio::spawn(Arc::clone(acme).renew(Arc::clone(tls), shutdown.clone()));
    }
    let state = State::open(&cfg.state).map_err(|err| err.to_string())?;
    tokio::spawn(currawongd::smime_certificates(
        cfg.encrypt.smime_certs_dir.clone(),
        state.certificates.clone(),
        shutdown.clone(),
    ));
    currawongd::admin::publish_tenants(&cfg, &state)?;
    tokio::spawn(currawongd::admin::count_usage(
        state.clone(),
        shutdown.clone(),
    ));
    tokio::spawn(purge_messages(
        state.clone(),
        cfg.state.message_retention_days,
        shutdown.clone(),
    ));
    start_monitoring(&cfg, &spool, shutdown.clone());
    let dns = Arc::new(HickoryDns::system().map_err(|err| err.to_string())?);
    let mut checks =
        CheckStack::from_checks(&cfg.checks, dns.clone()).map_err(|err| err.to_string())?;
    if cfg.recipients.validate {
        checks =
            checks.with_recipient_verifier(Arc::new(DirectoryVerifier(state.recipients.clone())));
    }
    let intel = ThreatIntel::open(&cfg, &state).await?;
    if let Some(intel) = &intel {
        checks = checks.with_check(intel.clone());
    }
    let (refused, turned_away) = tokio::sync::mpsc::channel(currawongd::refusals::QUEUE);
    checks = checks.with_refusals(refused);
    tokio::spawn(currawongd::refusals::record(
        Arc::clone(&cfg),
        state.clone(),
        turned_away,
        shutdown.clone(),
    ));
    let checks = Arc::new(currawongd::exchange::with_callout(
        checks,
        &cfg,
        dns.clone(),
    ));
    let relay = Arc::new(
        Relay::open(&cfg.relay.database, &cfg.relay.tenants)
            .map_err(|err| err.to_string())?
            .with_live(cfg.overlay.clone()),
    );
    let mut listeners = Vec::new();
    let sockets = currawong_smtp::server::listen(&cfg.listeners)?;
    for (listener, bound) in cfg.listeners.iter().zip(sockets) {
        tracing::info!(name = %listener.name, bind = %listener.bind, "smtp listening");
        listeners.push((bound, listener.mode.clone(), listener.role.clone()));
    }
    let mut readiness = checks_for(&cfg);
    readiness.push(Arc::new(report_health));
    let emit = Arc::new(currawong_integrations::export::emit);
    let exchange =
        currawongd::exchange::ExchangeMonitor::from_config(&cfg, &state, dns.clone(), emit);
    readiness.extend(exchange.iter().map(|monitor| monitor.readiness()));
    readiness.push(Arc::new(currawongd::NotDraining(shutdown.clone())));
    currawong_core::telemetry::serve(
        cfg.metrics_addr().map_err(|err| err.to_string())?,
        readiness,
    )
    .map_err(|err| format!("metrics.listen {}: {err}", cfg.metrics.listen))?;
    if let Some(intel) = &intel {
        intel.spawn(&shutdown).await;
    }
    let board = exchange.as_ref().map(|m| m.board()).unwrap_or_default();
    if let Some(monitor) = exchange {
        monitor.spawn(shutdown.clone());
    }
    if cfg.scanner.enabled && currawongd::worker_binary(&cfg).is_none() {
        return Err("parser worker binary not found: set scanner.worker_binary".into());
    }
    let auth = AuthChecker::new(&cfg.auth.authserv_id)?;
    checks.spawn_housekeeping_with_shutdown(shutdown.clone());
    let mut pipeline = Pipeline::new(Arc::clone(&cfg), auth)
        .with_checks(Arc::clone(&checks))
        .with_threat_intel(intel.clone())
        .with_state(state.clone());
    let staff = pipeline.classifier.as_ref().map(|c| c.staff());
    let remediation = currawongd::remediation::start(&cfg, &guard, &state, staff, &shutdown)?;
    pipeline = currawongd::attach_sandbox(
        pipeline,
        &cfg,
        &guard,
        &state,
        remediation.remediator.clone(),
        &shutdown,
    )?;
    pipeline = currawongd::attach_llm(pipeline, &cfg, &guard)?;
    if let Some(pool) = &pipeline.pool {
        pool.self_test()
            .await
            .map_err(|err| format!("parser worker self-test failed: {err}"))?;
    }
    // Opened though there may be no key yet: the first is then used as soon as
    // it is active.
    if cfg.dkim.sign_outbound || cfg.dkim.seal_arc {
        let there = cfg.dkim.database.exists();
        match currawong_auth::KeyStore::open(&cfg.dkim.database, &cfg.dkim.kek_path) {
            Ok(keys) => pipeline = pipeline.with_keys(keys),
            Err(err) if there => return Err(err),
            // Never needed here so far, so no reason to turn mail away.
            Err(err) => tracing::warn!(%err, "no DKIM key store; outbound mail is not signed"),
        }
    }
    if let Some(keys) = pipeline.keys.clone() {
        tokio::spawn(currawongd::admin::watch_signing_keys(
            keys,
            Arc::clone(&dns),
            AuthChecker::new(&cfg.auth.authserv_id)?,
            shutdown.clone(),
        ));
    }
    let brands = Brands::new(state.branding.clone());
    // Work that shutdown lets finish, for up to `BACKGROUND_DRAIN`.
    let mut background = Vec::new();
    let portal = &cfg.encrypt.portal;
    if portal.enabled {
        let store = Arc::new(
            PortalStore::open(&portal.dir, &portal.key_path, portal.retention_days)
                .map_err(|err| err.to_string())?,
        );
        pipeline = pipeline.with_portal(Arc::clone(&store));
        let mailer = Arc::new(SpoolMailer {
            spool: Arc::clone(&spool),
            cfg: Arc::clone(&cfg),
        });
        let proxies = portal
            .trusted_proxies
            .iter()
            .map(|cidr| cidr.parse())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| format!("encrypt.portal.trusted_proxies: {err}"))?;
        let state = PortalState::new(
            Arc::clone(&store),
            mailer,
            portal.requests_per_minute,
            proxies,
        )
        .with_brands(brands.clone());
        let listener = TcpListener::bind(&portal.listen)
            .await
            .map_err(|err| format!("encrypt.portal.listen {}: {err}", portal.listen))?;
        tracing::info!(bind = %portal.listen, "encryption portal listening");
        background.push(tokio::spawn(
            currawong_admin::routes::portal::serve_with_shutdown(listener, state, shutdown.clone()),
        ));
        let portal_purge_stop = shutdown.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(3600));
            loop {
                tokio::select! {
                    _ = portal_purge_stop.cancelled() => break,
                    _ = tick.tick() => {}
                }
                let store = Arc::clone(&store);
                let now = time_now();
                match tokio::task::spawn_blocking(move || store.purge_expired(now)).await {
                    Ok(Ok(0)) => {}
                    Ok(Ok(removed)) => tracing::info!(removed, "expired portal messages removed"),
                    Ok(Err(err)) => tracing::warn!(%err, "portal purge failed"),
                    Err(err) => tracing::warn!(%err, "portal purge failed"),
                }
            }
        });
    }
    if cfg.url_rewrite.enabled {
        let (rewriter, mut clicks) = currawongd::url_protection(&cfg)?;
        if let Some(intel) = &intel {
            clicks.reputation = intel.clone();
        }
        let clicks = clicks.with_tenants(brands.clone(), currawongd::click_owner(&cfg, &state));
        pipeline = pipeline.with_url_rewriter(rewriter);
        let listener = TcpListener::bind(&cfg.url_rewrite.listen)
            .await
            .map_err(|err| format!("{}: {err}", cfg.url_rewrite.listen))?;
        tracing::info!(bind = %cfg.url_rewrite.listen, "click service listening");
        background.push(tokio::spawn(
            currawong_admin::routes::click::serve_with_shutdown(listener, clicks, shutdown.clone()),
        ));
    }
    pipeline.reload_policies().await?;
    tracing::info!(
        count = pipeline.policies().policies.len(),
        "policies loaded"
    );
    if cfg.auth.dmarc_reports.enabled {
        let store = DmarcEventStore::open(&cfg.auth.dmarc_reports)?;
        pipeline = pipeline.with_dmarc_events(store.clone());
        spawn_dmarc_reports(
            Arc::clone(&cfg),
            Arc::clone(&spool),
            store,
            shutdown.clone(),
        )?;
    }
    let quarantine_dir = cfg.quarantine_dir();
    let blobs =
        currawong_quarantine::open_blob_store(&cfg.quarantine.blob_store, &guard, &quarantine_dir)?;
    let quarantine = currawong_quarantine::QuarantineStore::open(&quarantine_dir)
        .map_err(|err| err.to_string())?
        .with_config(&cfg.quarantine)
        .with_blobs(blobs)
        .with_brands(brands)
        .with_audit(Arc::new(QuarantineAudit(state.audit.clone())));
    currawongd::admin::start(
        AdminParts {
            cfg: Arc::clone(&cfg),
            state: state.clone(),
            quarantine: quarantine.clone(),
            spool: Arc::clone(&spool),
            tls: tls.clone(),
            remediator: Arc::clone(&remediation.remediator),
            directory: Arc::clone(&remediation.directory),
            relay: Arc::clone(&relay),
            exchange: board,
            feeds: intel.clone(),
            portal: pipeline.portal.clone(),
            keys: pipeline.keys.clone().filter(|_| cfg.dkim.sign_outbound),
        },
        shutdown.clone(),
    )
    .await?;
    spawn_quarantine(
        Arc::clone(&cfg),
        Arc::clone(&spool),
        quarantine.clone(),
        shutdown.clone(),
    )
    .await?;
    if cfg.auth.bimi {
        // Its own resolver and queue: lookups never wait in the classify loop.
        let (jobs, queue) = tokio::sync::mpsc::channel(BIMI_QUEUE);
        pipeline = pipeline.with_bimi(jobs);
        let txt = AuthChecker::new(&cfg.auth.authserv_id)?;
        tokio::spawn(BimiWorker::default().run(txt, quarantine.clone(), queue));
    }
    // DANE needs DNSSEC-validated answers for MX, address and TLSA lookups.
    let delivery_dns = if cfg.delivery.dane {
        HickoryDns::validating()
    } else {
        HickoryDns::system()
    };
    let recall_store = quarantine.clone();
    let deliverer = Arc::new(
        Deliverer::new(
            Arc::clone(&spool),
            Arc::clone(&cfg),
            Arc::new(delivery_dns.map_err(|err| err.to_string())?),
        )
        .with_locator(Arc::new(DirectoryLocator::new(
            state.recipients.clone(),
            &cfg,
        )))
        .with_observer(Arc::new(
            LogDeliveries::new(state.messages.clone()).with_late(remediation.remediator.clone()),
        ))
        .with_recall(Arc::new(Recall {
            messages: state.messages.clone(),
            quarantine: recall_store,
        })),
    );
    let poll = Duration::from_secs(cfg.delivery.poll_secs.max(1));
    // Classification, delivery and TLS-RPT each run on their own loop, so a
    // slow or failing one cannot hold up the others.
    let (pipeline, quarantine) = (Arc::new(pipeline), Arc::new(quarantine));
    background.push(tokio::spawn(handle_arrivals(
        Arc::clone(&spool),
        Arc::clone(&pipeline),
        Arc::clone(&quarantine),
        Arc::clone(&deliverer),
        shutdown.clone(),
    )));
    let spool_loop = Arc::clone(&spool);
    background.push(every("pipeline", poll, shutdown.clone(), move || {
        let (spool, pipeline, quarantine) = (
            Arc::clone(&spool_loop),
            Arc::clone(&pipeline),
            Arc::clone(&quarantine),
        );
        async move {
            match pipeline.reload_policies().await {
                Ok(true) => {
                    tracing::info!("policies reloaded");
                    // Who changed them, when it was the admin API, is in the
                    // audit log.
                    currawong_integrations::export::emit(
                        currawong_integrations::export::Event::new(
                            None,
                            currawong_integrations::export::EventKind::AdminAction {
                                actor: "policy-store".into(),
                                action: "policy.reload".into(),
                                target: format!("{} policies", pipeline.policies().policies.len()),
                            },
                        ),
                    );
                }
                Ok(false) => {}
                Err(err) => {
                    tracing::error!(%err, "policy reload failed, keeping the previous policies")
                }
            }
            classify_pending(&spool, &pipeline, &quarantine).await
        }
    }));
    let delivery = Arc::clone(&deliverer);
    background.push(every("delivery", poll, shutdown.clone(), move || {
        let deliverer = Arc::clone(&delivery);
        async move { deliverer.start_due().await }
    }));
    let reports = Arc::clone(&deliverer);
    background.push(every(
        "TLS-RPT",
        Duration::from_secs(600),
        shutdown.clone(),
        move || {
            let deliverer = Arc::clone(&reports);
            async move { deliverer.send_tls_reports().await.map(|_| ()) }
        },
    ));
    let tls_reload = tls.clone();
    let shutdown_signal = shutdown.clone();
    tokio::spawn(async move {
        wait_for_signals(shutdown_signal, tls_reload, cert, key).await;
    });
    let mut set = tokio::task::JoinSet::new();
    let limits = ConnectionLimits::new(
        cfg.limits.max_connections,
        cfg.limits.max_connections_per_ip as u32,
    );
    for (listener, mode, role) in listeners {
        let ctx = Arc::new(SessionContext {
            cfg: Arc::clone(&cfg),
            spool: Arc::clone(&spool),
            tls: tls.clone(),
            checks: Arc::clone(&checks),
            relay: Arc::clone(&relay),
            role,
        });
        let shutdown = shutdown.clone();
        let limits = Arc::clone(&limits);
        set.spawn(async move {
            SmtpServer::with_limits(ctx, limits)
                .run(listener, shutdown, mode)
                .await;
        });
    }
    while set.join_next().await.is_some() {}
    // A pass cut short is safe, since its mail is still in the spool, but one
    // that finishes does not have to be repeated on the next start.
    let finish = futures::future::join_all(background);
    if tokio::time::timeout(BACKGROUND_DRAIN, finish)
        .await
        .is_err()
    {
        tracing::warn!("background work was still running at shutdown");
    }
    // Events not sent by now stay in the overflow and go out on the next start.
    currawong_integrations::export::flush(EVENT_FLUSH).await;
    Ok(())
}

/// The report pass runs on its own supervised task with its own resolver,
/// so slow or hostile DNS for `rua` checks cannot stall classification or
/// delivery, and a panic restarts it. Shutdown cancels a pass mid-way: the
/// claim ledger makes that safe.
fn spawn_dmarc_reports(
    cfg: Arc<currawong_core::Config>,
    spool: Arc<Spool>,
    store: DmarcEventStore,
    shutdown: CancellationToken,
) -> Result<(), String> {
    let auth = Arc::new(AuthChecker::new(&cfg.auth.authserv_id)?);
    let dns = Arc::new(HickoryDns::system().map_err(|err| err.to_string())?);
    tokio::spawn(supervise(
        "dmarc reports",
        shutdown,
        Duration::from_secs(5),
        move || {
            let (cfg, spool, store, auth, dns) = (
                Arc::clone(&cfg),
                Arc::clone(&spool),
                store.clone(),
                Arc::clone(&auth),
                Arc::clone(&dns),
            );
            async move {
                loop {
                    let now = time::OffsetDateTime::now_utc();
                    if let Err(err) =
                        send_dmarc_reports(&spool, &auth, &store, &cfg, dns.as_ref(), now).await
                    {
                        tracing::error!(%err, "dmarc report pass failed");
                    }
                    tokio::time::sleep(Duration::from_secs(300)).await;
                }
            }
        },
    ));
    Ok(())
}

/// Hourly retention purge and digests on their own supervised task, and the
/// digest-link and release endpoints when `quarantine.listen` is set.
async fn spawn_quarantine(
    cfg: Arc<currawong_core::Config>,
    spool: Arc<Spool>,
    store: currawong_quarantine::QuarantineStore,
    shutdown: CancellationToken,
) -> Result<(), String> {
    use currawong_quarantine::{digest, http, LinkSigner};
    let q = &cfg.quarantine;
    let links =
        if q.digests || q.listen.is_some() {
            Some(LinkSigner::load_or_create(&q.link_key_path).map_err(|err| {
                format!("quarantine link key {}: {err}", q.link_key_path.display())
            })?)
        } else {
            None
        };
    if let (Some(listen), Some(links)) = (&q.listen, &links) {
        let listener = TcpListener::bind(listen)
            .await
            .map_err(|err| format!("{listen}: {err}"))?;
        tracing::info!(bind = %listen, "quarantine endpoints listening");
        if listener
            .local_addr()
            .is_ok_and(|addr| !addr.ip().is_loopback())
        {
            tracing::warn!(bind = %listen, "quarantine endpoints serve plain HTTP off loopback; put a TLS proxy in front and bind to loopback");
        }
        let app = http::router(http::HttpState {
            store: store.clone(),
            spool: Arc::clone(&spool),
            links: links.clone(),
        });
        let stop = shutdown.clone();
        tokio::spawn(async move {
            let serve = axum::serve(listener, app).with_graceful_shutdown(stop.cancelled_owned());
            if let Err(err) = serve.await {
                tracing::error!(%err, "quarantine endpoints stopped");
            }
        });
    }
    let digests = q.digests.then(|| digest::DigestSettings::from_config(&cfg));
    tokio::spawn(supervise(
        "quarantine maintenance",
        shutdown,
        Duration::from_secs(5),
        move || {
            let (store, spool, links, digests) = (
                store.clone(),
                Arc::clone(&spool),
                links.clone(),
                digests.clone(),
            );
            async move {
                // Every five minutes, so that digests go at their hour and
                // notices soon, and once an hour the purge.
                for round in (0..12).cycle() {
                    let now = time::OffsetDateTime::now_utc();
                    if round == 0 {
                        match store.purge(now).await {
                            Ok(0) => {}
                            Ok(count) => tracing::info!(count, "expired quarantine items purged"),
                            Err(err) => tracing::error!(%err, "quarantine purge failed"),
                        }
                    }
                    if let (Some(settings), Some(links)) = (&digests, &links) {
                        if let Err(err) =
                            digest::send_digests(&store, &spool, links, settings, now).await
                        {
                            tracing::error!(%err, "quarantine digests failed");
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(300)).await;
                }
            }
        },
    ));
    Ok(())
}

/// Scan and deliver mail as it comes in, each message by itself: one that waits
/// for a slow name server holds up nobody else's. The passes over the whole
/// spool do the retries, and what is left from before a restart.
async fn handle_arrivals(
    spool: Arc<Spool>,
    pipeline: Arc<Pipeline>,
    quarantine: Arc<currawong_quarantine::QuarantineStore>,
    deliverer: Arc<Deliverer<HickoryDns>>,
    shutdown: CancellationToken,
) {
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        let ids = tokio::select! {
            _ = shutdown.cancelled() => break,
            Some(done) = tasks.join_next() => {
                if let Err(err) = done {
                    tracing::error!(%err, "message not handled, will retry");
                }
                continue;
            }
            ids = spool.arrived() => ids,
        };
        for id in ids {
            let (spool, pipeline, quarantine, deliverer) = (
                Arc::clone(&spool),
                Arc::clone(&pipeline),
                Arc::clone(&quarantine),
                Arc::clone(&deliverer),
            );
            tasks.spawn(async move {
                currawongd::classify_new(&spool, &pipeline, &quarantine, &id).await;
                deliverer.start_now(id).await;
            });
        }
    }
    // Finish what is in hand. What waits for its turn stays in the spool.
    pipeline.close();
    while tasks.join_next().await.is_some() {}
}

/// Run `pass` every `period` until shutdown. Each pass is its own task, so
/// an error or a panic is logged and the next pass still runs.
fn every<F, Fut>(
    name: &'static str,
    period: Duration,
    shutdown: CancellationToken,
    pass: F,
) -> tokio::task::JoinHandle<()>
where
    F: Fn() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<(), String>> + Send + 'static,
{
    tokio::spawn(async move {
        while !shutdown.is_cancelled() {
            match tokio::spawn(pass()).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => tracing::error!(%err, "{name} pass failed"),
                Err(err) => tracing::error!(%err, "{name} pass panicked"),
            }
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = tokio::time::sleep(period) => {}
            }
        }
    })
}

/// Wait for `signal`, or for ever when it could not be registered: a missing
/// handler must not read as a signal (an instant shutdown, or a SIGHUP reload
/// in a busy loop).
#[cfg(unix)]
async fn recv_or_pending(signal: Option<&mut tokio::signal::unix::Signal>) {
    match signal {
        Some(signal) => {
            signal.recv().await;
        }
        None => std::future::pending().await,
    }
}

async fn wait_for_signals(
    shutdown: CancellationToken,
    tls: Option<Arc<TlsManager>>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate()).ok();
        let mut hangup = signal(SignalKind::hangup()).ok();
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    shutdown.cancel();
                    break;
                }
                _ = recv_or_pending(terminate.as_mut()) => {
                    shutdown.cancel();
                    break;
                }
                _ = recv_or_pending(hangup.as_mut()) => {
                    if let (Some(tls), Some(cert), Some(key)) = (&tls, &cert, &key) {
                        if let Err(err) = currawongd::reload_certificates(tls, cert, key) {
                            tracing::error!(%err, "SIGHUP certificate reload failed");
                        } else {
                            tracing::info!("reloaded TLS certificate");
                        }
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tls;
        let _ = cert;
        let _ = key;
        let _ = tokio::signal::ctrl_c().await;
        shutdown.cancel();
    }
}

fn time_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}
