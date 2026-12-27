//! `X-Currawong-Scan`: a stamp on delivered mail saying that this gateway has
//! already scanned it. Exchange hybrid can send a message back through the
//! gateway on its way between the two halves; a valid stamp saves the second
//! scan and keeps the first verdict.
//!
//! `X-Currawong-Scan: <gateway>;<message id>;<unix time>;<hmac>`
//!
//! A stamp is a way past the scanner, so it has to hold for this message, for
//! these recipients, for now, and only when it comes from the tenant's own
//! servers:
//!
//! - The HMAC covers a digest of the message, so a stamp copied onto other
//!   mail does not verify. See [`digest`] for what survives Exchange.
//! - The key is derived per tenant, and the peer must be in that tenant's
//!   `trusted_cidrs`. From anywhere else the stamp is removed and ignored.
//! - Every recipient must be in the tenant's own domains and have a
//!   `deliver` row in the message log under the stamped id. The first scan
//!   only decided for the recipients it had, so mail that Exchange has since
//!   pointed at someone else is scanned again. That includes anyone outside:
//!   outbound DLP, policy and DKIM signing always run. A verdict that has
//!   changed since then (a sandbox result, an administrator) counts too.
//! - It lasts [`LIFETIME`], and relaying does not renew it.
//!
//! Every stamp is taken off the message before anything else looks at it,
//! and only a stamp that was honoured is put back.
use crate::pipeline::{rewrite_body, Pipeline};
use currawong_core::{
    config::TenantConfig, telemetry::SCAN_SKIPPED_TOTAL, TlsRequirement, Verdict,
};
use currawong_policy::{canonical_domain, Decision};
use currawong_smtp::session::JOURNAL_PIPELINE;
use currawong_spool::{Envelope, Spool};
use currawong_store::{recipients::normalise, MessageQuery, Scope, Sealer, State};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::path::Path;
use time::OffsetDateTime;

const HEADER: &str = "X-Currawong-Scan";
/// Seconds a stamp is good for. Long enough for a queue on the Exchange
/// side, short enough that yesterday's signatures do not vouch for today.
const LIFETIME: i64 = 24 * 3600;
/// How far ahead of our clock an issue time may be.
const SKEW: i64 = 300;

/// Header fields that decide how the body is read or what the reader is
/// shown. In alphabetical order, so a server that reorders fields does no harm.
const COVERED: [&str; 12] = [
    "cc",
    "content-disposition",
    "content-transfer-encoding",
    "content-type",
    "date",
    "from",
    "message-id",
    "mime-version",
    "reply-to",
    "sender",
    "subject",
    "to",
];

/// What a stamp binds to: the body exactly, and the covered header fields
/// with white space folded.
///
/// Relaying through Exchange adds trace and `X-MS-*` fields, may refold and
/// reorder the others and may change the empty lines at the end, so none of
/// that is covered. It leaves the body alone unless a transport rule or agent
/// changes it, and then it is a different message and is scanned again. A
/// header line that is not a well-formed field is covered as it stands, since
/// readers disagree about what one means.
fn digest(raw: &[u8]) -> [u8; 32] {
    let (fields, body) = split(raw);
    let mut hash = Sha256::new();
    for name in COVERED {
        for field in fields.iter().filter(|field| field.is(name)) {
            hash.update(name);
            hash.update(b":");
            hash.update(field.value());
            hash.update(b"\r\n");
        }
    }
    for field in fields.iter().filter(|field| field.name().is_none()) {
        hash.update((field.0.len() as u64).to_be_bytes());
        hash.update(field.0);
    }
    hash.update(b"\r\n");
    let mut body = body;
    while let Some(rest) = body.strip_suffix(b"\n") {
        body = rest.strip_suffix(b"\r").unwrap_or(rest);
    }
    hash.update(body);
    hash.finalize().into()
}

/// One header field with its folded lines and line endings.
struct Field<'a>(&'a [u8]);

impl Field<'_> {
    /// `None` when the line is not a field (RFC 5322 section 2.2).
    fn name(&self) -> Option<&[u8]> {
        let colon = self.0.iter().position(|b| *b == b':')?;
        let name = self.0[..colon].trim_ascii_end();
        (!name.is_empty() && name.iter().all(u8::is_ascii_graphic)).then_some(name)
    }

    fn is(&self, name: &str) -> bool {
        self.name()
            .is_some_and(|found| found.eq_ignore_ascii_case(name.as_bytes()))
    }

    /// Unfolded, with every run of white space as one space.
    fn value(&self) -> Vec<u8> {
        let start = self.0.iter().position(|b| *b == b':').map_or(0, |n| n + 1);
        let words: Vec<&[u8]> = self.0[start..]
            .split(u8::is_ascii_whitespace)
            .filter(|word| !word.is_empty())
            .collect();
        words.join(&b' ')
    }
}

/// The header fields and the body, without the empty line between them.
fn split(raw: &[u8]) -> (Vec<Field<'_>>, &[u8]) {
    let line_end = |from: usize| {
        raw[from..]
            .iter()
            .position(|b| *b == b'\n')
            .map_or(raw.len(), |n| from + n + 1)
    };
    let mut fields = Vec::new();
    let mut at = 0;
    while at < raw.len() {
        let mut end = line_end(at);
        if matches!(&raw[at..end], b"\r\n" | b"\n") {
            return (fields, &raw[end..]);
        }
        while end < raw.len() && matches!(raw[end], b' ' | b'\t') {
            end = line_end(end);
        }
        fields.push(Field(&raw[at..end]));
        at = end;
    }
    (fields, b"")
}

/// The message without its stamps, and their values. Copied only when it has
/// any.
fn take(raw: &[u8]) -> (Cow<'_, [u8]>, Vec<String>) {
    let (fields, body) = split(raw);
    if !fields.iter().any(|field| field.is(HEADER)) {
        return (Cow::Borrowed(raw), Vec::new());
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut stamps = Vec::new();
    for field in &fields {
        if field.is(HEADER) {
            stamps.push(String::from_utf8_lossy(&field.value()).into_owned());
        } else {
            out.extend_from_slice(field.0);
        }
    }
    // The empty line, as the message had it.
    let header_len: usize = fields.iter().map(|field| field.0.len()).sum();
    out.extend_from_slice(&raw[header_len..raw.len() - body.len()]);
    out.extend_from_slice(body);
    (Cow::Owned(out), stamps)
}

fn mac(
    sealer: &Sealer,
    tenant: &str,
    gateway: &str,
    id: &str,
    issued: i64,
    digest: &[u8; 32],
) -> Hmac<Sha256> {
    let key = sealer.derive(&format!("scan-stamp/{tenant}"));
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_ref()).expect("any key length");
    for part in [
        b"scan-stamp/1".as_slice(),
        gateway.as_bytes(),
        id.as_bytes(),
        issued.to_string().as_bytes(),
        digest,
    ] {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    mac
}

fn issue(
    sealer: &Sealer,
    tenant: &str,
    gateway: &str,
    id: &str,
    issued: i64,
    message: &[u8],
) -> String {
    let mac = mac(sealer, tenant, gateway, id, issued, &digest(message));
    let mac = hex::encode(mac.finalize().into_bytes());
    format!("{HEADER}: {gateway};{id};{issued};{mac}\r\n")
}

/// The stamped message id, when the stamp is ours, for this message and in date.
fn verify(
    sealer: &Sealer,
    tenant: &str,
    stamp: &str,
    digest: &[u8; 32],
    now: i64,
) -> Option<String> {
    let mut parts = stamp.rsplitn(4, ';');
    let found = hex::decode(parts.next()?).ok()?;
    let issued: i64 = parts.next()?.parse().ok()?;
    let id = parts.next()?;
    let gateway = parts.next()?;
    // `verify_slice` compares in constant time.
    mac(sealer, tenant, gateway, id, issued, digest)
        .verify_slice(&found)
        .ok()?;
    let age = now.checked_sub(issued)?;
    (-SKEW..=LIFETIME).contains(&age).then(|| id.to_string())
}

/// A message that need not be scanned again.
pub(crate) struct Relayed {
    pub tenant_id: String,
    /// The id it was scanned under.
    pub first_id: String,
    /// The stamp as it came, so relaying does not make it last longer.
    pub header: String,
}

impl Pipeline {
    /// Take every scan stamp off the message, in the spool too. When one of
    /// them is good for this message, `Some`: deliver without scanning.
    pub(crate) async fn take_stamps(
        &self,
        env: &Envelope,
        raw: Vec<u8>,
        body_path: Option<&Path>,
    ) -> Result<(Vec<u8>, Option<Relayed>), String> {
        let (clean, stamps) = match take(&raw) {
            (Cow::Owned(clean), stamps) => (clean, stamps),
            (Cow::Borrowed(_), _) => return Ok((raw, None)),
        };
        // Not needed again, and it may be large.
        drop(raw);
        if let Some(path) = body_path {
            rewrite_body(path, &clean)
                .await
                .map_err(|err| format!("could not strip scan stamps: {err}"))?;
        }
        let relayed = self.honour(env, &clean, stamps).await;
        match &relayed {
            Some(relayed) => {
                metrics::counter!(SCAN_SKIPPED_TOTAL).increment(1);
                tracing::info!(id = %env.id, first = %relayed.first_id, "scanned on an earlier pass, not scanned again");
            }
            None => {
                tracing::info!(id = %env.id, ip = %env.remote_ip, "scan stamp not accepted, removed and scanning")
            }
        }
        Ok((clean, relayed))
    }

    async fn honour(&self, env: &Envelope, clean: &[u8], stamps: Vec<String>) -> Option<Relayed> {
        let state = self.state.clone()?;
        let tenant = &self.cfg.live().trusted_tenant(env.remote_ip)?;
        if tenant.monitors() || env.pipeline == JOURNAL_PIPELINE || !all_owned(tenant, &env.rcpt_to)
        {
            return None;
        }
        let digest = digest(clean);
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let (stamp, first_id) = stamps.into_iter().find_map(|stamp| {
            let id = verify(&state.sealer, &tenant.id, &stamp, &digest, now)?;
            Some((stamp, id))
        })?;
        let (tenant_id, id, rcpts) = (tenant.id.clone(), first_id.clone(), env.rcpt_to.clone());
        let delivered =
            tokio::task::spawn_blocking(move || delivered_to_all(&state, &tenant_id, &id, &rcpts))
                .await
                .map_err(|err| err.to_string())
                .and_then(|found| found.map_err(|err| err.to_string()))
                .unwrap_or_else(|err| {
                    tracing::error!(%err, "message log unavailable, scanning again");
                    false
                });
        delivered.then(|| Relayed {
            tenant_id: tenant.id.clone(),
            first_id,
            header: format!("{HEADER}: {stamp}\r\n"),
        })
    }

    /// The stamp for a message about to be delivered into the tenant's own
    /// domains. `None` for anything a second pass must look at: other
    /// verdicts, monitored mail, mail leaving the organisation, and mail whose
    /// policy asked something of delivery that a skipped scan would forget.
    pub(crate) async fn stamp(
        &self,
        spool: &Spool,
        env: &Envelope,
        decision: &Decision,
        decided: &[String],
    ) -> Option<String> {
        let state = self.state.as_ref()?;
        let tenant = self.cfg.live().tenant(decision.tenant_id.as_deref()?)?;
        if decision.monitor
            || decision.verdict != Verdict::Deliver
            || tenant.trusted_cidrs.is_empty()
            || env.tls != TlsRequirement::None
            || env.rcpt_to != decided
            || !all_owned(&tenant, &env.rcpt_to)
        {
            return None;
        }
        // The bytes that leave, with any rewritten links and added headers.
        let body = match spool.read_body(&env.id).await {
            Ok(body) => body,
            Err(err) => {
                tracing::warn!(id = %env.id, %err, "delivered without a scan stamp");
                return None;
            }
        };
        let mut message = env.prepend_headers.concat().into_bytes();
        message.extend_from_slice(&body);
        Some(issue(
            &state.sealer,
            &tenant.id,
            &self.cfg.gateway.hostname,
            env.id.as_str(),
            OffsetDateTime::now_utc().unix_timestamp(),
            &message,
        ))
    }
}

fn all_owned(tenant: &TenantConfig, rcpts: &[String]) -> bool {
    !rcpts.is_empty()
        && rcpts.iter().all(|rcpt| {
            rcpt.rsplit_once('@').is_some_and(|(_, domain)| {
                let domain = canonical_domain(domain);
                tenant.domains.iter().any(|d| canonical_domain(d) == domain)
            })
        })
}

/// The log says message `id` was, and still is, fit to deliver to each of `rcpts`.
fn delivered_to_all(
    state: &State,
    tenant: &str,
    id: &str,
    rcpts: &[String],
) -> currawong_store::Result<bool> {
    for rcpt in rcpts {
        let rows = state.messages.list(
            &Scope::tenant(tenant),
            &MessageQuery {
                id: Some(id.to_string()),
                recipient: Some(normalise(rcpt)),
                ..MessageQuery::default()
            },
        )?;
        let good = |row: &currawong_store::MessageRow| {
            row.verdict == "deliver" && !row.monitor && row.remediated_at.is_none()
        };
        if !rows.first().is_some_and(good) {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAW: &[u8] = b"From: a@outside.test\r\nTo: Sam <sam@agency.example>\r\n\
        Subject: Order\r\nContent-Type: text/plain\r\n\r\nhello  there\r\n";
    const NOW: i64 = 1_792_000_000;

    fn stamped(sealer: &Sealer, raw: &[u8]) -> String {
        let line = issue(sealer, "agency", "gw.example", "01J", NOW, raw);
        line.trim_end()
            .strip_prefix("X-Currawong-Scan: ")
            .unwrap()
            .to_string()
    }

    #[test]
    fn stamp_survives_what_exchange_does_to_a_relayed_message() {
        let sealer = Sealer::random();
        let stamp = stamped(&sealer, RAW);
        let relayed = b"Received: from gw.example by EXCH01; date\r\n\
            X-MS-Exchange-Organization-SCL: -1\r\nSubject:  Order\r\nfrom: a@outside.test\r\n\
            To: Sam\r\n\t<sam@agency.example>\r\nContent-Type: text/plain\r\n\r\nhello  there\r\n\r\n";
        let id = verify(&sealer, "agency", &stamp, &digest(relayed), NOW + 60);
        assert_eq!(id.as_deref(), Some("01J"));
    }

    #[test]
    fn stamp_does_not_verify_on_another_message() {
        let sealer = Sealer::random();
        let stamp = stamped(&sealer, RAW);
        let text = std::str::from_utf8(RAW).unwrap();
        for (from, to) in [
            ("hello  there", "hello there"),
            ("hello  there", "open the attachment"),
            ("Subject: Order", "Subject: Order overdue"),
            ("From: a@", "From: ceo@"),
            ("text/plain", "text/html"),
            (
                "Subject: Order\r\n",
                "Subject: Order\r\nSubject: Another\r\n",
            ),
            (
                "Subject: Order\r\n",
                "Subject: Order\r\nReply-To: x@evil.test\r\n",
            ),
            // Not a field: some readers would end the header here.
            ("Subject: Order\r\n", "Subject: Order\r\nno colon here\r\n"),
            ("\r\n\r\nhello", "\r\n\r\n\r\nhello"),
        ] {
            let other = text.replacen(from, to, 1);
            assert_ne!(other, text);
            assert_eq!(
                verify(&sealer, "agency", &stamp, &digest(other.as_bytes()), NOW),
                None,
                "{to:?}"
            );
        }
    }

    #[test]
    fn stamp_is_bound_to_the_tenant_the_key_its_fields_and_its_time() {
        let sealer = Sealer::random();
        let stamp = stamped(&sealer, RAW);
        let digest = digest(RAW);
        let check = |sealer: &Sealer, tenant: &str, stamp: &str, now: i64| {
            verify(sealer, tenant, stamp, &digest, now).is_some()
        };
        assert!(check(&sealer, "agency", &stamp, NOW));
        assert!(check(&sealer, "agency", &stamp, NOW + LIFETIME));
        assert!(check(&sealer, "agency", &stamp, NOW - SKEW));
        assert!(!check(&sealer, "agency", &stamp, NOW + LIFETIME + 1));
        assert!(!check(&sealer, "agency", &stamp, NOW - SKEW - 1));
        assert!(!check(&sealer, "globex", &stamp, NOW));
        assert!(!check(&Sealer::random(), "agency", &stamp, NOW));
        let edited = |from: &str, to: &str| stamp.replacen(from, to, 1);
        for bad in [
            edited("gw.example", "gw2.example"),
            edited("01J", "01K"),
            edited(&NOW.to_string(), &(NOW + 1).to_string()),
            edited(&NOW.to_string(), &i64::MIN.to_string()),
            stamp[..stamp.len() - 2].to_string(),
            stamp.rsplit_once(';').unwrap().0.to_string() + ";",
            String::new(),
            ";;;".into(),
            "a;b;c;d;e;f".into(),
        ] {
            assert!(!check(&sealer, "agency", &bad, NOW), "{bad}");
        }
    }

    #[test]
    fn every_stamp_is_taken_off_and_nothing_else() {
        let raw = b"X-Currawong-Scan: one\r\nSubject: hi\r\nx-currawong-SCAN : two\r\n\tthree\r\n\
            X-Currawong-Scanner: kept\r\n\r\nX-Currawong-Scan: body\r\n";
        let (clean, stamps) = take(raw);
        assert_eq!(stamps, ["one", "two three"]);
        assert_eq!(
            clean.as_ref(),
            b"Subject: hi\r\nX-Currawong-Scanner: kept\r\n\r\nX-Currawong-Scan: body\r\n"
        );
        for whole in [
            &b"X-Currawong-Scan: only\r\n"[..],
            b"X-Currawong-Scan: only",
        ] {
            assert_eq!(
                take(whole),
                (Cow::Owned(Vec::new()), vec!["only".to_string()])
            );
        }
        for none in [&b""[..], b"Subject: hi\r\n\r\nX-Currawong-Scan: body\r\n"] {
            assert!(matches!(take(none).0, Cow::Borrowed(same) if same == none));
        }
    }
}
