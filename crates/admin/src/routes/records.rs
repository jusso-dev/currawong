//! Whether a domain's DNS records suit mail that comes and goes through this
//! gateway: MX, SPF, DKIM and DMARC. Looks them up when asked and changes
//! nothing.
use super::domains::{self, Tenant};
use crate::{
    auth::Actor,
    error::ApiError,
    openapi::Errors,
    state::{AppState, SigningKey},
};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use futures::future::join_all;
use serde::Serialize;
use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};
use utoipa::ToSchema;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Record {
    /// `MX`, `SPF`, `DKIM` or `DMARC`.
    pub kind: String,
    /// `good`, `attention`, `bad`, or `unknown` when it could not be checked.
    pub state: String,
    pub text: String,
    /// What DNS has now.
    pub found: Vec<String>,
    /// A record to publish: its name and value.
    pub publish: Option<Publish>,
    /// What to know when you publish it.
    pub notes: Vec<String>,
    /// DKIM only: the key that waits to be activated.
    pub selector: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Publish {
    pub kind: String,
    pub name: String,
    pub value: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Records {
    pub records: Vec<Record>,
}

fn record(kind: &str, state: &str, text: impl Into<String>, found: Vec<String>) -> Record {
    Record {
        kind: kind.into(),
        state: state.into(),
        text: text.into(),
        found,
        publish: None,
        notes: Vec::new(),
        selector: None,
    }
}

impl Record {
    fn publish(mut self, kind: &str, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.publish = Some(Publish {
            kind: kind.into(),
            name: name.into(),
            value: value.into(),
        });
        self
    }
}

/// What was not looked up, with the reason in the log: it can name files and
/// servers of the gateway's.
fn unknown(kind: &str, err: &str) -> Record {
    tracing::warn!(kind, %err, "a domain's records could not be checked");
    let text = match kind {
        "DKIM" => {
            "The signing keys could not be checked. Try again in a minute, or ask whoever runs \
                   this gateway."
        }
        _ => "DNS did not answer. Try again in a minute.",
    };
    record(kind, "unknown", text, Vec::new())
}

/// How the domain is set up here.
#[derive(Clone, Copy)]
struct Here<'a> {
    domain: &'a str,
    gateway: &'a str,
    active: bool,
    /// It says where to deliver. Without, that is where the MX points.
    routed: bool,
}

fn mx(here: Here, found: Result<Vec<String>, String>) -> Record {
    let hosts: Vec<String> = match found {
        Ok(hosts) => hosts
            .iter()
            .map(|host| host.trim_end_matches('.').to_lowercase())
            .collect(),
        Err(err) => return unknown("MX", &err),
    };
    // RFC 7505.
    if matches!(&hosts[..], [only] if only.is_empty()) {
        let text = "This domain is set to receive no mail.";
        return record("MX", "good", text, vec![".".into()]);
    }
    let ours = |host: &String| host.eq_ignore_ascii_case(here.gateway);
    let some_ours = hosts.iter().any(ours);
    if !here.active {
        if some_ours {
            let text = "Mail for this domain comes to Currawong, but the domain is not active, so \
                        it is refused. Activate it now.";
            return record("MX", "bad", text, hosts);
        }
        let text =
            "Mail does not come to Currawong. Activate the domain first, then change the MX \
                    record.";
        return record("MX", "attention", text, hosts);
    }
    if !here.routed {
        let text = "Currawong has not been told where to deliver this domain's mail, and would \
                    follow its MX record. Set its mail server before the record points here.";
        let state = if some_ours { "bad" } else { "attention" };
        return record("MX", state, text, hosts);
    }
    let value = format!("10 {}.", here.gateway);
    if hosts.is_empty() {
        let text = "There is no MX record, so other servers try the domain's own address instead. \
                    If Currawong receives this domain's mail, publish this one.";
        return record("MX", "attention", text, hosts).publish("MX", here.domain, value);
    }
    if hosts.iter().all(ours) {
        return record(
            "MX",
            "good",
            "Mail for this domain comes to Currawong.",
            hosts,
        );
    }
    if some_ours {
        let text = "Some mail can go around Currawong. Remove the other servers, unless they are \
                    gateways of yours too.";
        return record("MX", "attention", text, hosts);
    }
    let text = "The MX record does not name this gateway. That is right if Currawong handles only \
                outgoing mail, or if these are other gateways of yours. If not, change it.";
    record("MX", "attention", text, hosts).publish("MX", here.domain, value)
}

fn is_spf(text: &str) -> bool {
    let first = text.split_ascii_whitespace().next().unwrap_or_default();
    first.eq_ignore_ascii_case("v=spf1")
}

fn mechanism(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => format!("ip4:{ip}"),
        IpAddr::V6(ip) => format!("ip6:{ip}"),
    }
}

type SpfResult = Result<String, String>;

/// `results` has what SPF says of each address the gateway sends from, and
/// `stranger` what it says of one that nobody sends from. SPF stops at the
/// first match, so only that one gets to the end of the record.
fn spf(
    domain: &str,
    found: Result<Vec<String>, String>,
    results: &[(IpAddr, SpfResult)],
    stranger: SpfResult,
) -> Record {
    let records: Vec<String> = match found {
        Ok(all) => all.into_iter().filter(|text| is_spf(text)).collect(),
        Err(err) => return unknown("SPF", &err),
    };
    let only = match &records[..] {
        [] => {
            let all: Vec<String> = results.iter().map(|(ip, _)| mechanism(ip)).collect();
            let text = "There is no SPF record. If all of this domain's mail goes out through \
                        Currawong, publish this one. If other services send for it too, such as \
                        Microsoft 365, add them first. If it sends no mail, publish v=spf1 -all \
                        instead.";
            if all.is_empty() {
                let text = "There is no SPF record, so other servers cannot tell which servers may \
                            send for this domain. Publish one that lists them all, or v=spf1 -all if \
                            it sends no mail.";
                return record("SPF", "attention", text, records);
            }
            let value = format!("v=spf1 {} ~all", all.join(" "));
            return record("SPF", "attention", text, records).publish("TXT", domain, value);
        }
        [only] => only.trim().to_string(),
        _ => {
            let text =
                "There is more than one SPF record, and other servers then ignore them all. \
                        Merge them into one.";
            return record("SPF", "bad", text, records);
        }
    };
    let rest = only.get("v=spf1".len()..).unwrap_or_default();
    if rest.trim().eq_ignore_ascii_case("-all") {
        return record(
            "SPF",
            "good",
            "This domain is set to send no mail.",
            records,
        );
    }
    match stranger.as_deref() {
        Ok("permerror") => {
            let text =
                "The SPF record has an error, or needs more than ten lookups. Mail from any \
                        service in it can fail.";
            return record("SPF", "bad", text, records);
        }
        Ok("pass") => {
            let text = "This SPF record lets anyone send as this domain.";
            return record("SPF", "bad", text, records);
        }
        Ok("temperror") => return unknown("SPF", "temperror"),
        Err(err) => return unknown("SPF", err),
        Ok(_) => {}
    }
    if results.is_empty() {
        let text = "There is an SPF record. Whether it allows Currawong cannot be checked until \
                    whoever runs this gateway sets gateway.addresses.";
        return record("SPF", "unknown", text, records);
    }
    let mut missing = Vec::new();
    for (ip, result) in results {
        match result.as_deref() {
            Ok("pass") => {}
            Ok("temperror") => return unknown("SPF", "temperror"),
            Err(err) => return unknown("SPF", err),
            Ok(_) => missing.push(mechanism(ip)),
        }
    }
    if missing.is_empty() {
        let text = "Currawong may send mail for this domain.";
        return record("SPF", "good", text, records);
    }
    let missing = missing.join(" ");
    let text = format!(
        "The SPF record does not allow Currawong. If this domain's mail goes out through it, add \
         {missing} right after v=spf1."
    );
    let value = format!("v=spf1 {missing}{rest}");
    record("SPF", "attention", text, records).publish("TXT", domain, value)
}

fn dkim(signs: bool, found: Result<Vec<SigningKey>, String>) -> Record {
    if !signs {
        let text = "This gateway does not sign outgoing mail. That is fine if your mail platform \
                    does. Whoever runs this gateway can turn it on with dkim.sign_outbound.";
        return record("DKIM", "attention", text, Vec::new());
    }
    let keys = match found {
        Ok(keys) => keys,
        Err(err) => return unknown("DKIM", &err),
    };
    let names = |state: &str| -> Vec<&SigningKey> {
        keys.iter().filter(|key| key.state == state).collect()
    };
    let (active, pending) = (names("active"), names("pending"));
    let broken = active.iter().find(|key| key.published == Ok(false));
    let ready = pending.iter().find(|key| key.published == Ok(true));
    if let (Some(_), Some(new)) = (broken, ready) {
        let text = "DNS no longer has the key that signs now, but it has the new one. Sign with \
                    the new key now.";
        return key_record("bad", text, new, true);
    }
    if let Some(key) = broken {
        let text = "Currawong signs this domain's mail, but DNS does not have the key, so other \
                    servers see a broken signature. Publish it again.";
        return key_record("bad", text, key, false);
    }
    if let Some(key) = ready.or(pending.last()) {
        let text = match (&key.published, active.is_empty()) {
            (Ok(true), _) => "The new key is in DNS. Sign with it now.",
            (_, true) => "Publish this key, then sign with it. Nothing is signed until then.",
            (_, false) => {
                "Publish this new key, then sign with it. Until then, mail is signed with the \
                 current key."
            }
        };
        return key_record("attention", text, key, true);
    }
    if let Some(Err(err)) = active
        .iter()
        .map(|key| &key.published)
        .find(|found| found.is_err())
    {
        return unknown("DKIM", err);
    }
    if active.is_empty() {
        let text =
            "Currawong does not sign this domain's mail. That is fine if your mail platform \
                    does. If not, make a signing key.";
        return record("DKIM", "attention", text, Vec::new());
    }
    let found: Vec<String> = active.iter().map(|key| key.name.clone()).collect();
    let mut good = record(
        "DKIM",
        "good",
        "Currawong signs this domain's mail, and DNS has the key.",
        found,
    );
    for key in names("retired") {
        let day = key
            .until
            .and_then(|until| time::OffsetDateTime::from_unix_timestamp(until).ok())
            .map(|until| format!("{} {} {}", until.day(), until.month(), until.year()));
        if let Some(day) = day {
            let name = &key.name;
            let note =
                format!("Keep {name} in DNS until {day}: mail on its way was signed with it.");
            good.notes.push(note);
        }
    }
    good
}

/// What to publish for `key`, and how when a DNS host is particular.
fn key_record(state: &str, text: &str, key: &SigningKey, waits: bool) -> Record {
    let mut new = record("DKIM", state, text, Vec::new()).publish("TXT", &key.name, &key.value);
    new.selector = waits.then(|| key.selector.clone());
    if key.published != Ok(true) {
        new.notes = vec![
            format!(
                "Some DNS hosts add the domain to the name themselves. Then enter only \
                 {}._domainkey.",
                key.selector
            ),
            "The value is longer than 255 characters. If your DNS host refuses it, split it into \
             two quoted strings in the same record."
                .into(),
        ];
    }
    new
}

fn tag(record: &str, name: &str) -> Option<String> {
    record.split(';').find_map(|part| {
        let (key, value) = part.split_once('=')?;
        (key.trim().eq_ignore_ascii_case(name)).then(|| value.trim().to_lowercase())
    })
}

/// `at` is the domain that has the records: this one, or one above it.
fn dmarc(domain: &str, at: &str, found: Result<Vec<String>, String>) -> Record {
    let records = match found {
        Ok(records) => records,
        Err(err) => return unknown("DMARC", &err),
    };
    let inherited = at != domain;
    let policy = match &records[..] {
        [] => {
            let text = "There is no DMARC record, so other servers are not told what to do with \
                        mail that only pretends to be from this domain. Publish this one, with a \
                        mailbox that exists. Reports sent there show who sends as this domain. Go on \
                        to quarantine, then reject, only when they show all your own mail passing.";
            let value = format!("v=DMARC1; p=none; rua=mailto:dmarc@{domain}");
            let name = format!("_dmarc.{domain}");
            return record("DMARC", "bad", text, records).publish("TXT", name, value);
        }
        [only] => tag(only, "sp")
            .filter(|_| inherited)
            .or_else(|| tag(only, "p")),
        _ => {
            let text = "There is more than one DMARC record, and other servers then ignore them \
                        all. Keep one.";
            return record("DMARC", "bad", text, records);
        }
    };
    let from = match inherited {
        true => format!(" The policy comes from {at}."),
        false => String::new(),
    };
    let testing = tag(&records[0], "t").as_deref() == Some("y")
        || tag(&records[0], "pct").is_some_and(|pct| pct.parse().unwrap_or(100) < 100);
    if testing && matches!(policy.as_deref(), Some("reject" | "quarantine")) {
        let text = format!(
            "The policy is only being tested, or covers only some of the mail (t= or pct=).{from}"
        );
        return record("DMARC", "attention", text, records);
    }
    match policy.as_deref() {
        Some("reject") => {
            let text = format!("Other servers refuse mail that only pretends to be yours.{from}");
            record("DMARC", "good", text, records)
        }
        Some("quarantine") => {
            let text = format!("Mail that only pretends to be yours goes to spam.{from}");
            record("DMARC", "good", text, records)
        }
        Some("none") => {
            let text = format!(
                "The policy is none, so mail that only pretends to be yours is still delivered. Go \
                 on to quarantine, then reject, once the DMARC reports show all your own mail \
                 passing.{from}"
            );
            record("DMARC", "attention", text, records)
        }
        _ => {
            let text = format!("The DMARC record has no valid policy (p=).{from}");
            record("DMARC", "bad", text, records)
        }
    }
}

/// The DMARC records of `domain`, or, where it has none, of the organisation's
/// own domain above it.
async fn find_dmarc(state: &AppState, domain: &str) -> (String, Result<Vec<String>, String>) {
    let look = async |at: &str| {
        let all = within(state.dns.txt(&format!("_dmarc.{at}"))).await?;
        let ours = |text: &String| tag(text, "v").as_deref() == Some("dmarc1");
        Ok::<_, String>(all.into_iter().filter(ours).collect::<Vec<_>>())
    };
    let found = look(domain).await;
    let above = psl::domain_str(domain).filter(|above| *above != domain);
    if let (Ok([]), Some(above)) = (found.as_deref(), above) {
        match look(above).await {
            Ok(records) if records.is_empty() => {}
            found => return (above.into(), found),
        }
    }
    (domain.into(), found)
}

/// Longer than a working name server takes, and short enough to wait for.
const PATIENCE: Duration = Duration::from_secs(10);

async fn within<T>(asked: impl Future<Output = Result<T, String>>) -> Result<T, String> {
    match tokio::time::timeout(PATIENCE, asked).await {
        Ok(answer) => answer,
        Err(_) => Err("no answer in time".into()),
    }
}

/// `look` for a signing key that waits: see [`SendingCheck::signing_keys`].
///
/// [`SendingCheck::signing_keys`]: crate::state::SendingCheck::signing_keys
pub async fn check(
    state: &AppState,
    actor: &Actor,
    at: &Tenant,
    domain: &str,
    look: bool,
) -> Result<Vec<Record>, ApiError> {
    let info = domains::one(state, actor, at, domain).await?;
    let domain = info.domain.as_str();
    let tenant = info.tenant_id.as_deref().unwrap_or_default();
    let Some(sending) = &state.sending else {
        return Err(ApiError::Conflict("this gateway cannot look at DNS".into()));
    };
    // Each check is some twenty lookups.
    let _slot = state
        .dns_slots
        .acquire()
        .await
        .map_err(ApiError::internal)?;
    let addresses = state.cfg.gateway.addresses.iter();
    let allowed = join_all(addresses.map(async |ip| (*ip, within(sending.spf(domain, *ip)).await)));
    let (hosts, texts, allowed, stranger, keys, (dmarc_at, policy)) = tokio::join!(
        within(sending.mx(domain)),
        within(state.dns.txt(domain)),
        allowed,
        within(sending.spf(domain, STRANGER)),
        within(sending.signing_keys(tenant, domain, look)),
        find_dmarc(state, domain)
    );
    let here = Here {
        domain,
        gateway: &state.cfg.gateway.hostname,
        active: info.active,
        routed: info.route.is_some(),
    };
    Ok(vec![
        mx(here, hosts),
        spf(domain, texts, &allowed, stranger),
        dkim(sending.signs(), keys),
        dmarc(domain, &dmarc_at, policy),
    ])
}

/// Kept for documentation (RFC 5737), so no mail comes from it.
const STRANGER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

/// The tenant whose keys sign for `domain`, and the domain as it is stored.
/// Only for a domain that is the tenant's beyond doubt.
async fn signer(
    state: &AppState,
    actor: &Actor,
    at: &Tenant,
    domain: &str,
) -> Result<(String, String), ApiError> {
    if !state
        .sending
        .as_ref()
        .is_some_and(|sending| sending.signs())
    {
        return Err(ApiError::Conflict(
            "this gateway does not sign outgoing mail: dkim.sign_outbound is off".into(),
        ));
    }
    let info = domains::one(state, actor, at, domain).await?;
    let proved = info.source == "file" || info.verified_at.is_some();
    match info.tenant_id {
        Some(tenant) if proved => Ok((tenant, info.domain)),
        Some(_) => Err(ApiError::Conflict(
            "prove that you own the domain first".into(),
        )),
        None => Err(ApiError::Conflict(
            "the domain belongs to no tenant, and mail is signed for tenants".into(),
        )),
    }
}

pub async fn make_key(
    state: &AppState,
    actor: &Actor,
    at: &Tenant,
    domain: &str,
) -> Result<SigningKey, ApiError> {
    let (tenant, domain) = signer(state, actor, at, domain).await?;
    let sending = state.sending.as_ref().ok_or(ApiError::NotFound)?;
    // `cw202612`, so that DNS shows how old a key is.
    let now = time::OffsetDateTime::now_utc();
    let month = format!("cw{}{:02}", now.year(), u8::from(now.month()));
    let change = async {
        let made = sending.make_key(&tenant, &domain, &month).await;
        made.map_err(ApiError::internal)?.ok_or_else(|| {
            ApiError::Conflict("there is a new key already: publish it and sign with it".into())
        })
    };
    let details = serde_json::Value::Null;
    state
        .audited(
            actor,
            Some(&tenant),
            "dkim.create",
            &domain,
            details,
            change,
        )
        .await
}

pub async fn activate(
    state: &AppState,
    actor: &Actor,
    at: &Tenant,
    domain: &str,
    selector: &str,
) -> Result<(), ApiError> {
    let (tenant, domain) = signer(state, actor, at, domain).await?;
    let sending = state.sending.as_ref().ok_or(ApiError::NotFound)?;
    let keys = within(sending.signing_keys(&tenant, &domain, true)).await;
    let keys = keys.map_err(ApiError::internal)?;
    let waits = |key: &&SigningKey| key.selector == selector && key.state == "pending";
    let key = keys.iter().find(waits).ok_or(ApiError::NotFound)?;
    let not_yet = || {
        ApiError::Conflict(format!(
            "DNS does not have {} yet, or has another value. If you have just published it, this \
             can take an hour or more",
            key.name
        ))
    };
    if key.published != Ok(true) {
        return Err(not_yet());
    }
    let change = async {
        match within(sending.activate_key(&tenant, &domain, selector)).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(not_yet()),
            Err(err) => Err(ApiError::internal(err)),
        }
    };
    let details = serde_json::json!({ "selector": selector });
    state
        .audited(
            actor,
            Some(&tenant),
            "dkim.activate",
            &domain,
            details,
            change,
        )
        .await
}

/// Check a domain's DNS records
///
/// Looks up MX, SPF, DKIM and DMARC and says whether they suit mail through
/// this gateway. Nothing is changed.
#[utoipa::path(get, path = "/api/v1/domains/{domain}/records", tag = "domains",
    params(("domain" = String, Path, description = "Domain name"), Tenant),
    responses((status = 200, description = "One finding for each kind of record", body = Records), Errors))]
pub async fn get(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Query(at): Query<Tenant>,
) -> Result<Json<Records>, ApiError> {
    let records = check(&state, &actor, &at, &domain, true).await?;
    Ok(Json(Records { records }))
}

/// Make a DKIM signing key
///
/// Publish the record in the answer, then activate the key. Nothing is signed
/// with it until then.
#[utoipa::path(post, path = "/api/v1/domains/{domain}/dkim", tag = "domains",
    params(("domain" = String, Path, description = "Domain name"), Tenant),
    responses((status = 201, description = "The key that waits", body = NewKey), Errors))]
pub async fn create_key(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Query(at): Query<Tenant>,
) -> Result<(StatusCode, Json<NewKey>), ApiError> {
    let key = make_key(&state, &actor, &at, &domain).await?;
    let publish = Publish {
        kind: "TXT".into(),
        name: key.name,
        value: key.value,
    };
    let selector = key.selector;
    Ok((StatusCode::CREATED, Json(NewKey { selector, publish })))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct NewKey {
    pub selector: String,
    pub publish: Publish,
}

/// Sign with a new DKIM key
///
/// Checks that DNS has the key. The one before is retired: keep its record for
/// a week.
#[utoipa::path(post, path = "/api/v1/domains/{domain}/dkim/{selector}/activate", tag = "domains",
    params(("domain" = String, Path, description = "Domain name"),
        ("selector" = String, Path, description = "Of the key that waits"), Tenant),
    responses((status = 204, description = "Mail is signed with it"), Errors))]
pub async fn activate_key(
    State(state): State<AppState>,
    actor: Actor,
    Path((domain, selector)): Path<(String, String)>,
    Query(at): Query<Tenant>,
) -> Result<StatusCode, ApiError> {
    activate(&state, &actor, &at, &domain, &selector).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(items: &[&str]) -> Result<Vec<String>, String> {
        Ok(items.iter().map(|item| item.to_string()).collect())
    }

    const HERE: Here = Here {
        domain: "a.example",
        gateway: "gw.currawong.example",
        active: true,
        routed: true,
    };

    #[test]
    fn mx_that_goes_around_the_gateway_is_noticed() {
        for (found, state, publish) in [
            (all(&["GW.currawong.example."]), "good", false),
            (
                all(&["gw.currawong.example", "old.example"]),
                "attention",
                false,
            ),
            (all(&["old.example"]), "attention", true),
            (all(&[]), "attention", true),
            (all(&["."]), "good", false),
            (Err("timed out".into()), "unknown", false),
        ] {
            let what = format!("{found:?}");
            let said = mx(HERE, found);
            assert_eq!(
                (said.state.as_str(), said.publish.is_some()),
                (state, publish),
                "{what}"
            );
        }
        let new = mx(HERE, all(&[])).publish.unwrap();
        assert_eq!(new.value, "10 gw.currawong.example.");
    }

    #[test]
    fn nobody_is_told_to_send_mail_where_it_would_be_refused_or_loop() {
        let (inactive, unrouted) = (
            Here {
                active: false,
                ..HERE
            },
            Here {
                routed: false,
                ..HERE
            },
        );
        for (here, found, state) in [
            (inactive, all(&["gw.currawong.example"]), "bad"),
            (inactive, all(&["old.example"]), "attention"),
            (inactive, all(&[]), "attention"),
            (unrouted, all(&["gw.currawong.example"]), "bad"),
            (unrouted, all(&["old.example"]), "attention"),
        ] {
            let what = format!("{found:?}");
            let said = mx(here, found);
            assert_eq!((said.state.as_str(), said.publish), (state, None), "{what}");
        }
    }

    #[test]
    fn spf_findings_name_what_to_add() {
        let ips: Vec<IpAddr> = vec![
            "203.0.113.10".parse().unwrap(),
            "2001:db8::25".parse().unwrap(),
        ];
        let say = |states: [&str; 2]| -> Vec<(IpAddr, SpfResult)> {
            let results = states.iter().map(|state| Ok(state.to_string()));
            ips.iter().copied().zip(results).collect()
        };
        let one = || all(&["other=1", "v=spf1 include:_spf.mail.example -all"]);
        let other = |state: &str| -> SpfResult { Ok(state.into()) };
        let state = |results: &[(IpAddr, SpfResult)], stranger| {
            spf("a.example", one(), results, stranger).state
        };
        let both = say(["pass", "pass"]);
        assert_eq!(state(&both, other("fail")), "good");
        assert_eq!(state(&[], other("fail")), "unknown");
        // Ours comes first and passes, and the rest of the record is broken.
        assert_eq!(state(&both, other("permerror")), "bad");
        assert_eq!(state(&both, other("pass")), "bad");
        assert_eq!(state(&both, Err("no answer".into())), "unknown");
        assert_eq!(state(&say(["temperror", "pass"]), other("fail")), "unknown");
        let some = spf("a.example", one(), &say(["pass", "fail"]), other("fail"));
        assert_eq!(some.state, "attention");
        assert_eq!(
            some.publish.unwrap().value,
            "v=spf1 ip6:2001:db8::25 include:_spf.mail.example -all"
        );
        let none = spf(
            "a.example",
            all(&["v=spf10 x"]),
            &say(["none", "none"]),
            other("none"),
        );
        // Not -all: mail from a service that was forgotten must not bounce.
        assert_eq!(
            none.publish.unwrap().value,
            "v=spf1 ip4:203.0.113.10 ip6:2001:db8::25 ~all"
        );
        let two = all(&["v=spf1 -all", "V=SPF1 ~all"]);
        let two = spf("a.example", two, &both, other("fail"));
        assert_eq!((two.state.as_str(), two.publish), ("bad", None));
        let silent = spf(
            "a.example",
            all(&["v=spf1 -ALL"]),
            &say(["fail", "fail"]),
            other("fail"),
        );
        assert_eq!((silent.state.as_str(), silent.publish), ("good", None));
    }

    #[test]
    fn a_new_key_that_is_ready_is_offered_though_the_old_record_is_gone() {
        let key = |selector: &str, state: &str, there| SigningKey {
            selector: selector.into(),
            name: format!("{selector}._domainkey.a.example"),
            value: String::new(),
            state: state.into(),
            published: Ok(there),
            until: Some(1_798_761_600),
        };
        let said = dkim(
            true,
            Ok(vec![
                key("old", "active", false),
                key("new", "pending", true),
            ]),
        );
        assert_eq!(
            (said.state.as_str(), said.selector.as_deref()),
            ("bad", Some("new"))
        );
        let said = dkim(
            true,
            Ok(vec![
                key("old", "active", false),
                key("new", "pending", false),
            ]),
        );
        assert_eq!(
            (said.selector, said.publish.unwrap().name.starts_with("old")),
            (None, true)
        );
        let said = dkim(
            true,
            Ok(vec![
                key("old", "retired", true),
                key("new", "active", true),
            ]),
        );
        assert!(
            said.notes[0].contains("Keep old._domainkey.a.example in DNS until"),
            "{said:?}"
        );
    }

    #[test]
    fn what_went_wrong_inside_is_not_shown() {
        let said = dkim(
            true,
            Err("/etc/currawong/dkim.kek: permission denied".into()),
        );
        assert_eq!(said.state, "unknown");
        assert!(!said.text.contains("kek"), "{}", said.text);
    }

    #[test]
    fn dkim_findings_follow_the_key() {
        let key = |state: &str, published: Result<bool, String>| SigningKey {
            selector: "s1".into(),
            name: "s1._domainkey.a.example".into(),
            value: "v=DKIM1; p=abc".into(),
            state: state.into(),
            published,
            until: Some(1_798_761_600),
        };
        for (keys, state, publish) in [
            (vec![], "attention", false),
            (vec![key("active", Ok(true))], "good", false),
            (vec![key("active", Ok(false))], "bad", true),
            (
                vec![key("active", Err("timed out".into()))],
                "unknown",
                false,
            ),
            (vec![key("pending", Ok(false))], "attention", true),
            (
                vec![key("active", Ok(true)), key("pending", Ok(false))],
                "attention",
                true,
            ),
            (
                vec![key("active", Err("x".into())), key("pending", Ok(true))],
                "attention",
                true,
            ),
            (
                vec![key("retired", Ok(false)), key("active", Ok(true))],
                "good",
                false,
            ),
        ] {
            let what = format!("{keys:?}");
            let found = dkim(true, Ok(keys));
            assert_eq!(
                (found.state.as_str(), found.publish.is_some()),
                (state, publish),
                "{what}"
            );
        }
    }

    #[test]
    fn dmarc_policy_is_read_from_the_right_tag() {
        for (at, text, state) in [
            ("a.example", "v=DMARC1; p=reject", "good"),
            ("a.example", "v=DMARC1;p=none;sp=reject", "attention"),
            ("example", "v=DMARC1; p=none; sp=Reject", "good"),
            ("example", "v=DMARC1; p=quarantine", "good"),
            ("a.example", "v=DMARC1; rua=mailto:x@a.example", "bad"),
            ("a.example", "v=DMARC1; p=reject; pct=0", "attention"),
            ("a.example", "v=DMARC1; p=quarantine; t=y", "attention"),
            ("a.example", "v=DMARC1; p=reject; pct=100; t=n", "good"),
        ] {
            assert_eq!(
                dmarc("a.example", at, all(&[text])).state,
                state,
                "{at} {text}"
            );
        }
        assert_eq!(dmarc("a.example", "a.example", all(&[])).state, "bad");
        let two = all(&["v=DMARC1; p=none", "v=DMARC1; p=reject"]);
        assert_eq!(dmarc("a.example", "a.example", two).state, "bad");
    }
}
