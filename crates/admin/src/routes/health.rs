//! How the gateway itself is doing, and the parts outside it: Exchange
//! servers, mail flow, directory syncs, threat feeds and the sandbox.
use crate::{
    auth::Actor, error::ApiError, openapi::Errors, rbac::Permission, state::AppState,
    tenant::TenantScope,
};
use axum::{
    extract::{Path, State},
    Json,
};
use currawong_core::{disk::gib, vitals::Vitals, Direction};
use currawong_integrations::{
    directory_sync::SyncStatus,
    feeds::{FeedStatus, FeedStore},
};
use currawong_scan::sandbox::SandboxCache;
use currawong_smtp::exchange_health::ProbeResult;
use currawong_store::Scope;
use serde::Serialize;
use utoipa::ToSchema;

/// The last look at one Exchange server for one domain.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ServerCheck {
    pub tenant_id: Option<String>,
    pub domain: String,
    /// `host` or `host:port`.
    pub host: String,
    pub ok: bool,
    /// Unix seconds.
    pub checked_at: i64,
    /// What is wrong and what to do about it.
    pub problem: Option<String>,
    /// Mail flows, but this needs attention soon.
    pub warning: Option<String>,
    pub certificate_names: Vec<String>,
    /// Negative once it has expired.
    pub certificate_days_left: Option<i64>,
    /// For the route's `tls_pins`: pins the certificate's key, so it still
    /// matches after a renewal that keeps the key.
    pub key_pin: Option<String>,
    pub latency_ms: u64,
}

impl ServerCheck {
    pub fn new(tenant_id: Option<String>, domain: &str, at: i64, result: ProbeResult) -> Self {
        Self {
            tenant_id,
            domain: domain.into(),
            ok: result.passed(),
            checked_at: at,
            certificate_days_left: result.cert_expiry_days,
            key_pin: result
                .certificate
                .as_ref()
                .map(|seen| seen.key_pin.to_string()),
            certificate_names: result
                .certificate
                .map(|seen| seen.names)
                .unwrap_or_default(),
            host: result.host,
            problem: result.problem,
            warning: result.warning,
            latency_ms: result.latency_ms,
        }
    }
}

/// When mail last flowed between the gateway and a tenant's Exchange servers.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Flow {
    pub tenant_id: String,
    /// `inbound` or `outbound`.
    pub direction: String,
    /// Unix seconds. Absent when none has been seen.
    pub last: Option<i64>,
    /// Nothing for longer than `exchange.health.flow_window_mins` of
    /// business hours.
    pub stalled: bool,
}

/// ClamAV publishes signatures every day.
const SIGNATURE_DAYS: i64 = 7;
/// New mail is scanned and tried at once, so this is long for it.
const HELD_UP_SECS: u64 = 3600;
/// Expiry is looked at when a message is next tried, which is every hour.
const BOUNCE_SLACK_SECS: u64 = 2 * 3600;

/// One thing about the gateway itself.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct GatewayCheck {
    /// `queue`, `disk`, `clamd`, `certificate`, `smime`, `dkim` or `files`.
    pub name: &'static str,
    /// `good`, `idle` (nothing to judge), `soon` (somebody has to see to it) or
    /// `failed` (mail is affected now).
    pub level: &'static str,
    /// The state in a word or two.
    pub state: &'static str,
    /// What was seen.
    pub seen: String,
    /// Unix seconds, where a moment belongs to it: when the certificate
    /// expires.
    pub at: Option<i64>,
    /// What is wrong, and what to do about it.
    pub advice: Option<String>,
}

/// The first few of `names`, and how many more there are.
fn some_of(names: &[&str]) -> String {
    const SHOWN: usize = 3;
    let shown = names[..names.len().min(SHOWN)].join(", ");
    match names.len().saturating_sub(SHOWN) {
        0 => shown,
        more => format!("{shown} and {more} more"),
    }
}

fn dkim_check(dkim: &currawong_core::vitals::Dkim) -> GatewayCheck {
    let missing: Vec<&str> = dkim.missing.iter().map(String::as_str).collect();
    let (level, state, advice) = match missing.is_empty() {
        false => {
            let advice = format!("DNS does not have every DKIM key that mail is signed with, so other servers see a broken signature and may treat that mail as forged. Missing or different: {}. Check the DNS records on the domain's page to see what to publish.", some_of(&missing));
            ("failed", "Not in DNS", Some(advice))
        }
        // Looked up again within the hour, so nobody has to do anything.
        true if dkim.unknown > 0 => ("idle", "DNS did not answer", None),
        true if dkim.good == 0 => ("idle", "None yet", None),
        true => ("good", "Good", None),
    };
    GatewayCheck {
        name: "dkim",
        level,
        state,
        seen: counted(
            dkim.good + dkim.unknown + missing.len() as u64,
            "signing key",
            "signing keys",
        ),
        at: None,
        advice,
    }
}

fn smime_check(smime: &currawong_core::vitals::Smime, now: i64, setup: &Setup) -> GatewayCheck {
    let dir = &setup.smime_dir;
    let place = match dir.is_empty() {
        true => "under Policies, S/MIME certificates".to_string(),
        false => format!("under Policies, S/MIME certificates, or in {dir} if they are there"),
    };
    let instead = match setup.portal {
        true => "goes through the secure portal instead",
        false => "is held in quarantine",
    };
    let total = smime.good + (smime.soon.len() + smime.unusable.len()) as u64;
    let seen = counted(total, "certificate", "certificates");
    let (level, state, advice) = if smime.unreadable {
        let advice = format!("The S/MIME certificates in {dir} cannot be read, so mail that should be encrypted with one {instead}. Check that the gateway's user may read that directory.");
        ("failed", "Not readable", Some(advice))
    } else if !smime.unusable.is_empty() {
        let names: Vec<&str> = smime.unusable.iter().map(String::as_str).collect();
        let advice = format!("S/MIME certificates have expired or cannot be used, so mail that should be encrypted with one {instead}. They are those of {}. Ask for new ones and replace them {place}.", some_of(&names));
        ("failed", "Not usable", Some(advice))
    } else if let Some((_, first)) = smime.soon.first() {
        let names: Vec<&str> = smime.soon.iter().map(|(name, _)| name.as_str()).collect();
        let when = span(first.saturating_sub(now).unsigned_abs());
        let advice = format!("S/MIME certificates of recipients expire soon, the first in {when}. They are those of {}. Ask for new ones and replace them {place}.", some_of(&names));
        ("soon", "Expires soon", Some(advice))
    } else if total == 0 {
        ("idle", "None yet", None)
    } else {
        ("good", "Good", None)
    };
    GatewayCheck {
        name: "smime",
        level,
        state,
        seen,
        at: None,
        advice,
    }
}

/// What the advice depends on.
struct Setup<'a> {
    max_age_days: u64,
    poll_secs: u64,
    spool: std::path::Display<'a>,
    space_needed: u64,
    max_message: u64,
    clamd_required: bool,
    acme: bool,
    smime_dir: String,
    portal: bool,
}

fn counted(count: u64, one: &str, many: &str) -> String {
    match count {
        1 => format!("1 {one}"),
        _ => format!("{} {many}", super::ui::grouped(count as i64)),
    }
}

/// `3 hours`: the largest unit that fits.
fn span(secs: u64) -> String {
    match (secs / 86_400, secs / 3600, secs / 60) {
        (0, 0, 0) => "less than a minute".into(),
        (0, 0, minutes) => counted(minutes, "minute", "minutes"),
        (0, hours, _) => counted(hours, "hour", "hours"),
        (days, ..) => counted(days, "day", "days"),
    }
}

fn checks(seen: &Vitals, now: i64, setup: &Setup) -> Vec<GatewayCheck> {
    let mut all = vec![queue_check(seen, now, setup)];
    all.extend(seen.spool_free.map(|free| disk_check(free, setup)));
    if let Some(clamd) = seen.clamd {
        all.push(clamd_check(clamd, now, setup));
    }
    if let Some(certificate) = seen.certificate {
        all.push(certificate_check(certificate, now, setup));
    }
    if let Some(smime) = &seen.smime {
        all.push(smime_check(smime, now, setup));
    }
    if let Some(dkim) = &seen.dkim {
        all.push(dkim_check(dkim));
    }
    let set_aside = seen.queue.map_or(0, |queue| queue.bad_files);
    if set_aside > 0 {
        let files = counted(set_aside, "file was", "files were");
        all.push(GatewayCheck {
            name: "files",
            level: "soon",
            state: "Check",
            seen: counted(set_aside, "file", "files"),
            at: None,
            advice: Some(format!(
                "{files} set aside in {}/bad when the gateway started. An .eml file there may be a message that was never delivered. Check whether it arrived, and send it on if not. Then move the files elsewhere to clear this.",
                setup.spool
            )),
        });
    }
    all
}

fn queue_check(seen: &Vitals, now: i64, setup: &Setup) -> GatewayCheck {
    let check = |level, state, seen: String, advice: Option<String>| GatewayCheck {
        name: "queue",
        level,
        state,
        seen,
        at: None,
        advice,
    };
    let Some(queue) = seen.queue else {
        return check("idle", "Not known", "Not counted yet".into(), None);
    };
    let age = u64::try_from(now - queue.counted_at).unwrap_or(0);
    let what = match queue.waiting {
        0 => "No mail is waiting".into(),
        1 => format!("1 message, for {}", span(queue.oldest_secs)),
        waiting => format!(
            "{}, the oldest for {}",
            counted(waiting, "message", "messages"),
            span(queue.oldest_secs)
        ),
    };
    let days = setup.max_age_days;
    if age > 300.max(3 * setup.poll_secs) {
        let advice = format!("The queue has not been counted for {}. Look for \"spool depth not updated\" in the gateway's log.", span(age));
        return check("soon", "Not known", what, Some(advice));
    }
    if queue.oldest_new_secs > HELD_UP_SECS {
        let advice = "New mail has waited more than an hour to be scanned or sent. Check that clamd is running, then look for errors in the gateway's log.";
        return check("failed", "Held up", what, Some(advice.into()));
    }
    if queue.oldest_secs > days.saturating_mul(86_400) + BOUNCE_SLACK_SECS {
        let advice = format!("A message has waited more than {days} days and should have bounced by now. Run \"currawongd queue list\" on the gateway, then search its log for the id of the first one.");
        return check("failed", "Stuck", what, Some(advice));
    }
    let state = if queue.waiting == 0 {
        "Empty"
    } else {
        "Waiting"
    };
    check("idle", state, what, None)
}

fn disk_check(free: u64, setup: &Setup) -> GatewayCheck {
    let needed = gib(setup.space_needed);
    let spool = &setup.spool;
    let (level, state, advice) = if free < setup.space_needed {
        let advice = format!("The disk is full, so all mail is put off until {needed} are free. Make room on the disk that holds {spool}.");
        ("failed", "Full", Some(advice))
    } else if free < setup.space_needed.saturating_mul(2) {
        let advice = format!("The disk is nearly full. Below {needed} the gateway takes no mail. Make room on the disk that holds {spool}.");
        ("soon", "Nearly full", Some(advice))
    } else {
        ("good", "Good", None)
    };
    GatewayCheck {
        name: "disk",
        level,
        state,
        seen: format!("{} free", gib(free)),
        at: None,
        advice,
    }
}

fn clamd_check(clamd: currawong_core::vitals::Clamd, now: i64, setup: &Setup) -> GatewayCheck {
    let days = clamd.signatures_built_at.map(|at| (now - at) / 86_400);
    let seen = match days {
        None => "Signature date not known".into(),
        Some(days) if days < 2 => "Signatures less than 2 days old".into(),
        Some(days) => format!("Signatures about {days} days old"),
    };
    let (level, state, advice) = match (clamd.answers, days) {
        (None, _) => ("idle", "Not checked yet", None),
        (Some(false), _) => (
            "failed",
            "Not answering",
            Some(format!(
                "ClamAV is not answering, so mail {}. Check that clamd is running.",
                if setup.clamd_required {
                    "is waiting to be scanned"
                } else {
                    "is delivered without its virus scan"
                }
            )),
        ),
        (Some(true), _) if clamd.takes_largest == Some(false) => (
            "soon",
            "Limit too low",
            Some(format!("ClamAV does not read messages as large as {}, which the gateway takes, so they go to quarantine. Run \"currawong-setup --clamd-limits\" on the gateway, or raise StreamMaxLength, MaxFileSize and MaxScanSize in clamd.conf.", gib(setup.max_message))),
        ),
        (Some(true), Some(days)) if days > SIGNATURE_DAYS => (
            "soon",
            "Out of date",
            Some(format!("ClamAV's virus signatures are about {days} days old, so new malware is missed. Check that freshclam is running.")),
        ),
        (Some(true), _) => ("good", "Good", None),
    };
    GatewayCheck {
        name: "clamd",
        level,
        state,
        seen,
        at: None,
        advice,
    }
}

fn certificate_check(
    certificate: currawong_core::vitals::Certificate,
    now: i64,
    setup: &Setup,
) -> GatewayCheck {
    let left = certificate.until - now;
    let next = if setup.acme {
        "Check that the CA can reach port 80 on this gateway, and look for errors about ACME in its log."
    } else {
        "Replace the files in tls.cert and tls.key, then reload the gateway."
    };
    let (level, state, advice) = if left <= 0 {
        let advice = format!("The gateway's certificate has expired, so servers and devices that check it do not connect. {next}");
        ("failed", "Expired", Some(advice))
    } else if certificate.ends_soon(now) {
        let when = span(left.unsigned_abs());
        let advice = format!("The gateway's certificate expires in {when}. {next}");
        ("soon", "Expires soon", Some(advice))
    } else {
        ("good", "Good", None)
    };
    GatewayCheck {
        name: "certificate",
        level,
        state,
        seen: if left <= 0 { "Expired" } else { "Expires" }.into(),
        at: Some(certificate.until),
        advice,
    }
}

/// `None` for people who do not run the gateway.
pub fn gateway(state: &AppState, actor: &Actor) -> Option<Vec<GatewayCheck>> {
    let cfg = &state.cfg;
    actor.can(Permission::PlatformRead).then(|| {
        let setup = Setup {
            max_age_days: cfg.delivery.max_age_days,
            poll_secs: cfg.delivery.poll_secs,
            spool: cfg.spool.dir.display(),
            space_needed: cfg.limits.free_space_needed(),
            max_message: cfg.limits.max_message_bytes,
            clamd_required: cfg.scanner.clamd.required,
            acme: cfg.tls.acme.is_some(),
            smime_dir: cfg
                .encrypt
                .smime_certs_dir
                .as_ref()
                .map(|dir| dir.display().to_string())
                .unwrap_or_default(),
            portal: cfg.encrypt.portal.enabled,
        };
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        checks(&currawong_core::vitals::read(), now, &setup)
    })
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Health {
    /// The gateway itself. Platform administrators only.
    pub gateway: Option<Vec<GatewayCheck>>,
    pub servers: Vec<ServerCheck>,
    pub flows: Vec<Flow>,
    pub directories: Vec<SyncStatus>,
    /// Shared by every tenant, so shown to platform administrators only.
    pub feeds: Option<Vec<FeedStatus>>,
    /// Files waiting for a sandbox result. Platform administrators only.
    pub sandbox_pending: Option<u64>,
}

pub async fn look(state: &AppState, actor: &Actor, scope: Scope) -> Result<Health, ApiError> {
    let platform = actor.can(Permission::PlatformRead);
    let mut servers: Vec<ServerCheck> = state
        .exchange
        .hosts()
        .into_iter()
        .filter(|host| scope.allows(host.tenant_id.as_deref()))
        .map(|host| ServerCheck::new(host.tenant_id, &host.domain, host.checked_at, host.result))
        .collect();
    servers.sort_by(|a, b| (a.ok, &a.domain, &a.host).cmp(&(b.ok, &b.domain, &b.host)));
    let flows = state
        .exchange
        .flows()
        .into_iter()
        .filter(|flow| scope.allows(Some(&flow.tenant_id)))
        .map(|flow| Flow {
            direction: match flow.direction {
                Direction::Inbound => "inbound",
                Direction::Outbound => "outbound",
            }
            .into(),
            tenant_id: flow.tenant_id,
            last: flow.last,
            stalled: flow.stalled,
        })
        .collect();
    let (directories, sandbox_pending) = state
        .run(move |s| {
            let pending = (platform && s.cfg.sandbox.enabled)
                .then(|| SandboxCache::new(s.store.db.clone())?.pending())
                .transpose()?;
            Ok((s.directory.status(&scope)?, pending))
        })
        .await?;
    let feeds = if platform {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let store = FeedStore::new(state.store.db.clone())?;
        Some(store.statuses(now).await?)
    } else {
        None
    };
    Ok(Health {
        gateway: gateway(state, actor),
        servers,
        flows,
        directories,
        feeds,
        sandbox_pending,
    })
}

pub async fn import_feed(state: &AppState, actor: &Actor, name: &str) -> Result<usize, ApiError> {
    if !state.cfg.feeds.iter().any(|feed| feed.name == name) {
        return Err(ApiError::NotFound);
    }
    let Some(feeds) = &state.feeds else {
        return Err(ApiError::NotFound);
    };
    state
        .audit(actor, None, "feed.import", name, serde_json::Value::Null)
        .await?;
    feeds
        .import(name)
        .await
        .map_err(|err| ApiError::Conflict(format!("{name} was not imported: {err}")))
}

/// Health of everything the gateway relies on
///
/// The results of the last scheduled checks.
#[utoipa::path(get, path = "/api/v1/health", tag = "health",
    responses((status = 200, description = "Servers with problems first", body = Health), Errors))]
pub async fn get(
    State(state): State<AppState>,
    actor: Actor,
    TenantScope(scope): TenantScope,
) -> Result<Json<Health>, ApiError> {
    look(&state, &actor, scope).await.map(Json)
}

#[derive(Serialize, ToSchema)]
pub struct Imported {
    /// The feed's indicators in use after the import.
    pub indicators: usize,
}

/// Import a threat feed now
#[utoipa::path(post, path = "/api/v1/feeds/{name}/import", tag = "health",
    params(("name" = String, Path, description = "The feed's name in the configuration")),
    responses((status = 200, description = "Imported", body = Imported), Errors))]
pub async fn import(
    State(state): State<AppState>,
    actor: Actor,
    Path(name): Path<String>,
) -> Result<Json<Imported>, ApiError> {
    let indicators = import_feed(&state, &actor, &name).await?;
    Ok(Json(Imported { indicators }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use currawong_core::vitals::{Certificate, Clamd, Dkim, Queue, Smime};

    const NOW: i64 = 1_800_000_000;
    const DAY: i64 = 86_400;

    fn look(change: impl FnOnce(&mut Vitals), required: bool) -> Vec<(&'static str, &'static str)> {
        let mut seen = Vitals {
            certificate: Some(Certificate {
                from: NOW - 30 * DAY,
                until: NOW + 60 * DAY,
            }),
            clamd: Some(Clamd {
                answers: Some(true),
                signatures_built_at: Some(NOW - DAY),
                takes_largest: Some(true),
            }),
            queue: Some(Queue {
                counted_at: NOW - 20,
                waiting: 3,
                oldest_secs: 4 * DAY as u64,
                oldest_new_secs: 5,
                bad_files: 0,
            }),
            spool_free: None,
            smime: None,
            dkim: None,
        };
        change(&mut seen);
        let setup = Setup {
            max_age_days: 5,
            poll_secs: 30,
            spool: std::path::Path::new("/var/spool/currawong").display(),
            space_needed: 1 << 30,
            max_message: 50 << 20,
            clamd_required: required,
            acme: false,
            smime_dir: "/etc/currawong/smime".into(),
            portal: false,
        };
        let found = checks(&seen, NOW, &setup);
        for check in &found {
            // The Overview takes the first sentence, so it has to stand alone.
            assert_eq!(
                check.advice.is_some(),
                ["soon", "failed"].contains(&check.level)
            );
        }
        found
            .iter()
            .map(|check| (check.level, check.state))
            .collect()
    }

    #[test]
    fn the_gateway_is_not_called_good_while_mail_is_held_up() {
        let good = [("idle", "Waiting"), ("good", "Good"), ("good", "Good")];
        assert_eq!(look(|_| {}, true), good);
        // clamd went away: its last signature date must not keep it green.
        let away = |seen: &mut Vitals| seen.clamd.as_mut().unwrap().answers = Some(false);
        assert_eq!(look(away, true)[1], ("failed", "Not answering"));
        let queue = |edit: fn(&mut Queue)| look(|seen| edit(seen.queue.as_mut().unwrap()), true)[0];
        assert_eq!(queue(|q| q.oldest_new_secs = 4000), ("failed", "Held up"));
        assert_eq!(queue(|q| q.counted_at = NOW - 400), ("soon", "Not known"));
        // A message is looked at every hour, so it can bounce a little late.
        assert_eq!(queue(|q| q.oldest_secs = 5 * 86_400 + 3000).0, "idle");
        assert_eq!(queue(|q| q.oldest_secs = 6 * 86_400), ("failed", "Stuck"));
        assert_eq!(
            look(|seen| seen.queue = None, true)[0],
            ("idle", "Not known")
        );
        let disk = |free: u64| look(|seen| seen.spool_free = Some(free), true)[1];
        assert_eq!(disk(1 << 29), ("failed", "Full"));
        assert_eq!(disk(3 << 29), ("soon", "Nearly full"));
        assert_eq!(disk(2 << 30), ("good", "Good"));
        let bad = look(|seen| seen.queue.as_mut().unwrap().bad_files = 1, true);
        assert_eq!(bad[3], ("soon", "Check"));
    }

    #[test]
    fn certificates_and_signatures_warn_in_time() {
        let certificate = |lifetime: i64, left: i64| {
            let until = NOW + left;
            let from = until - lifetime * DAY;
            look(
                |seen| seen.certificate = Some(Certificate { from, until }),
                true,
            )[2]
        };
        assert_eq!(certificate(90, 20 * DAY).0, "good");
        assert_eq!(certificate(90, 13 * DAY), ("soon", "Expires soon"));
        assert_eq!(certificate(90, -1), ("failed", "Expired"));
        // Six-day certificates are renewed with two days left.
        assert_eq!(certificate(6, 3 * DAY).0, "good");
        assert_eq!(certificate(6, DAY / 2).0, "soon");
        let clamd = |answers, built: Option<i64>| {
            let signatures_built_at = built.map(|days| NOW - days * DAY);
            let clamd = Clamd {
                answers,
                signatures_built_at,
                takes_largest: None,
            };
            look(|seen| seen.clamd = Some(clamd), false)[1]
        };
        assert_eq!(clamd(Some(true), Some(9)), ("soon", "Out of date"));
        assert_eq!(clamd(Some(true), None), ("good", "Good"));
        assert_eq!(clamd(None, None), ("idle", "Not checked yet"));
        let small = |seen: &mut Vitals| seen.clamd.as_mut().unwrap().takes_largest = Some(false);
        assert_eq!(look(small, true)[1], ("soon", "Limit too low"));
        // No TLS and no clamd: nothing to say about them.
        let bare = look(|seen| (seen.certificate, seen.clamd) = (None, None), true);
        assert_eq!(bare.len(), 1);
    }

    #[test]
    fn smime_certificates_warn_before_mail_goes_another_way() {
        let smime = |change: fn(&mut Smime)| {
            let mut all = Smime {
                good: 4,
                ..Smime::default()
            };
            change(&mut all);
            look(|seen| seen.smime = Some(all), true)[3]
        };
        assert_eq!(smime(|_| {}), ("good", "Good"));
        assert_eq!(smime(|all| all.good = 0), ("idle", "None yet"));
        let soon = |all: &mut Smime| all.soon = vec![("a@b.example".into(), NOW + DAY)];
        assert_eq!(smime(soon), ("soon", "Expires soon"));
        let bad = |all: &mut Smime| all.unusable = vec!["a@b.example".into()];
        assert_eq!(smime(bad), ("failed", "Not usable"));
        assert_eq!(
            smime(|all| all.unreadable = true),
            ("failed", "Not readable")
        );
        assert_eq!(some_of(&["a", "b"]), "a, b");
        assert_eq!(some_of(&["a", "b", "c", "d", "e"]), "a, b, c and 2 more");
    }

    #[test]
    fn a_signing_key_that_left_dns_is_noticed() {
        let dkim = |good, unknown, missing: &[&str]| {
            let missing = missing.iter().map(|name| name.to_string()).collect();
            let found = Dkim {
                good,
                missing,
                unknown,
            };
            look(|seen| seen.dkim = Some(found), true)[3]
        };
        assert_eq!(dkim(2, 0, &[]), ("good", "Good"));
        assert_eq!(dkim(0, 0, &[]), ("idle", "None yet"));
        assert_eq!(dkim(0, 2, &[]), ("idle", "DNS did not answer"));
        let gone = ["cw202612._domainkey.a.example"];
        assert_eq!(dkim(2, 1, &gone), ("failed", "Not in DNS"));
    }
}
