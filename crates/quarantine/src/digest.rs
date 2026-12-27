//! Per-user digests of newly held items in user queues, sent as mail through
//! the spool, with signed release and delete links.
use crate::{derived_id, Item, Link, LinkAction, LinkSigner, QuarantineError, QuarantineStore};
use askama::Template;
use currawong_core::clock::sydney_offset;
use currawong_core::{config::Config, Direction, MessageId};
use currawong_spool::{Envelope, Spool, SpoolError, SpoolState};
use currawong_store::Branding;
use mail_builder::{
    headers::{date::Date, text::Text},
    MessageBuilder,
};
use std::{collections::BTreeMap, io::Cursor};
use time::OffsetDateTime;

const LAST_DIGEST: &str = "last_digest_at";
/// `Content-ID` of the logo. Mail programs do not show images in the HTML
/// itself.
const LOGO: &str = "logo";

/// Entries per digest or notice. The rest stay undigested for the next run.
pub const MAX_ENTRIES: usize = 100;

#[derive(Debug, Clone)]
pub struct DigestSettings {
    pub from: String,
    pub base_url: String,
    pub link_ttl_hours: u64,
    pub interval_hours: u64,
    /// The hour in Sydney for an interval of whole days.
    pub hour: u8,
    pub hostname: String,
}

impl DigestSettings {
    pub fn from_config(cfg: &Config) -> Self {
        let q = &cfg.quarantine;
        Self {
            from: if q.digest_from.is_empty() {
                format!("quarantine@{}", cfg.gateway.hostname)
            } else {
                q.digest_from.clone()
            },
            base_url: q.link_base_url.trim_end_matches('/').to_string(),
            link_ttl_hours: q.link_ttl_hours,
            interval_hours: q.digest_interval_hours,
            hour: q.digest_hour,
            hostname: cfg.gateway.hostname.clone(),
        }
    }
}

struct Entry {
    /// The sender for a recipient's digest, the recipient for a sender notice.
    address: String,
    subject: String,
    queue: String,
    received: String,
    /// Links only in a recipient's digest of inbound mail.
    release: Option<String>,
    delete: Option<String>,
}

#[derive(Template)]
#[template(path = "digest.html")]
struct DigestHtml<'a> {
    look: &'a Branding,
    recipient: &'a str,
    outbound: bool,
    entries: &'a [Entry],
    /// Held items left for the next digest.
    more: usize,
}

#[derive(Template)]
#[template(path = "digest.txt")]
struct DigestText<'a> {
    look: &'a Branding,
    recipient: &'a str,
    outbound: bool,
    entries: &'a [Entry],
    more: usize,
}

/// The latest `hour` o'clock in Sydney before `now`.
fn last_at_hour(now: OffsetDateTime, hour: u8) -> OffsetDateTime {
    let local = now.to_offset(sydney_offset(now));
    let time = time::Time::from_hms(hour, 0, 0).unwrap_or(time::Time::MIDNIGHT);
    let today = local.replace_time(time);
    if today <= local {
        today
    } else {
        today - time::Duration::days(1)
    }
}

/// Whether it is time for the digests, the last of which went at `last`. The
/// first ones go at once.
fn is_time(last: Option<i64>, now: OffsetDateTime, settings: &DigestSettings) -> bool {
    let Some(last) = last else {
        return true;
    };
    let hours = settings.interval_hours;
    if !hours.is_multiple_of(24) {
        let interval = i64::try_from(hours.saturating_mul(3600)).unwrap_or(i64::MAX);
        return now.unix_timestamp().saturating_sub(last) >= interval;
    }
    // Every so many mornings. The last digests may have gone later in the day
    // than this, when the gateway was off.
    let spare = i64::try_from((hours / 24 - 1).saturating_mul(86_400)).unwrap_or(i64::MAX);
    last_at_hour(now, settings.hour)
        .unix_timestamp()
        .saturating_sub(last)
        > spare
}

/// Somebody whose mail is held hears no more often than this, in seconds.
const NOTICE_EVERY: i64 = 3600;

/// Meant to be called every few minutes. When it is time for them: one digest
/// per recipient of held inbound mail in user queues, with release and delete
/// links. At any time: one notice per internal sender of held outbound mail,
/// without links (the external recipient must never be able to release what was
/// held from them; an administrator decides). Ids derive from the items, so a retry
/// after a crash finds the message instead of queueing a second one. Each
/// message lists at most [`MAX_ENTRIES`]; the rest wait for the next run.
/// Outbound holds from the null sender get no notice. A group that fails is
/// logged and left undigested; the others still go. Returns the number
/// queued.
pub async fn send_digests(
    store: &QuarantineStore,
    spool: &Spool,
    signer: &LinkSigner,
    settings: &DigestSettings,
    now: OffsetDateTime,
) -> Result<usize, QuarantineError> {
    let at = now.unix_timestamp();
    let last = store.meta(LAST_DIGEST)?.and_then(|v| v.parse::<i64>().ok());
    let digests = is_time(last, now, settings);
    let mut groups: BTreeMap<(Option<String>, bool, String), Vec<Item>> = BTreeMap::new();
    for item in store.undigested(at)? {
        let key = match item.direction {
            Direction::Outbound if null_sender(&item.sender) => {
                // Nobody to tell; mark it so it is not looked at again.
                store.mark_digested(std::slice::from_ref(&item.id), at)?;
                continue;
            }
            Direction::Outbound => (item.tenant_id.clone(), true, item.sender.clone()),
            Direction::Inbound if digests && store.user_queue(&item.queue) => {
                (item.tenant_id.clone(), false, item.recipient.clone())
            }
            Direction::Inbound => continue,
        };
        groups.entry(key).or_default().push(item);
    }
    let mut sent = 0;
    for ((tenant_id, outbound, recipient), mut items) in groups {
        let told = |last: Option<i64>| last.is_some_and(|last| at - last < NOTICE_EVERY);
        if outbound && told(store.last_notice(&recipient)?) {
            continue;
        }
        let more = items.len().saturating_sub(MAX_ENTRIES);
        items.truncate(MAX_ENTRIES);
        let group = Group {
            tenant_id,
            outbound,
            recipient: &recipient,
            items: &items,
            more,
        };
        match send_one(store, spool, signer, settings, group, now).await {
            Ok(id) => {
                tracing::info!(%id, count = items.len(), more, "quarantine digest queued");
                sent += 1;
            }
            Err(err) => {
                tracing::error!(%recipient, %err, "quarantine digest not queued, will retry")
            }
        }
    }
    if digests {
        store.set_meta(LAST_DIGEST, &at.to_string())?;
    }
    Ok(sent)
}

struct Group<'a> {
    tenant_id: Option<String>,
    outbound: bool,
    recipient: &'a str,
    items: &'a [Item],
    more: usize,
}

async fn send_one(
    store: &QuarantineStore,
    spool: &Spool,
    signer: &LinkSigner,
    settings: &DigestSettings,
    group: Group<'_>,
    now: OffsetDateTime,
) -> Result<MessageId, QuarantineError> {
    let at = now.unix_timestamp();
    let ttl = i64::try_from(settings.link_ttl_hours.saturating_mul(3600)).unwrap_or(i64::MAX);
    let outbound = group.outbound;
    let entries: Vec<Entry> = group
        .items
        .iter()
        .map(|item| {
            let url = |action| {
                let token = signer.sign(&Link {
                    item_id: item.id.clone(),
                    recipient: item.recipient.clone(),
                    action,
                    expires_at: at.saturating_add(ttl).min(item.expires_at),
                });
                format!("{}/quarantine/link/{token}", settings.base_url)
            };
            Entry {
                address: if outbound {
                    item.recipient.clone()
                } else {
                    item.sender.clone()
                },
                subject: item.subject.clone(),
                queue: item.queue.clone(),
                received: received(item.created_at),
                release: (!outbound).then(|| url(LinkAction::Release)),
                delete: (!outbound).then(|| url(LinkAction::Delete)),
            }
        })
        .collect();
    let ids: Vec<String> = group.items.iter().map(|item| item.id.clone()).collect();
    let id = MessageId(derived_id(&ids.join("\n"), "digest"));
    match spool.load(&id).await {
        Ok(_) => {}
        Err(SpoolError::NotFound(_)) => {
            let look = store.brands.look(group.tenant_id.as_deref());
            let body = render(&id, &look, &group, &entries, settings, at)?;
            let env = envelope(id.clone(), group.tenant_id, group.recipient, settings, now);
            spool
                .accept(env, Cursor::new(body))
                .await
                .map_err(|err| QuarantineError::Store(err.to_string()))?;
        }
        Err(err) => return Err(QuarantineError::Store(err.to_string())),
    }
    store.mark_digested(&ids, at)?;
    Ok(id)
}

fn null_sender(sender: &str) -> bool {
    matches!(sender.trim(), "" | "<>")
}

fn render(
    id: &MessageId,
    look: &Branding,
    group: &Group<'_>,
    entries: &[Entry],
    settings: &DigestSettings,
    at: i64,
) -> Result<Vec<u8>, QuarantineError> {
    let (recipient, outbound, more) = (group.recipient, group.outbound, group.more);
    let template = |err: askama::Error| QuarantineError::Store(err.to_string());
    let html = DigestHtml {
        look,
        recipient,
        outbound,
        entries,
        more,
    }
    .render()
    .map_err(template)?;
    let text = DigestText {
        look,
        recipient,
        outbound,
        entries,
        more,
    }
    .render()
    .map_err(template)?;
    let subject = match (outbound, entries.len() + more) {
        (true, 1) => "Quarantine notice: 1 message you sent was held".to_string(),
        (true, n) => format!("Quarantine notice: {n} messages you sent were held"),
        (false, 1) => "Quarantine digest: 1 message held for you".to_string(),
        (false, n) => format!("Quarantine digest: {n} messages held for you"),
    };
    let mut message = MessageBuilder::new();
    if let Some(logo) = &look.logo {
        message = message.inline(logo.media_type.as_str(), LOGO, logo.bytes.as_slice());
    }
    message
        .from((look.display_name.as_str(), settings.from.as_str()))
        .to(recipient)
        .subject(subject)
        .message_id(format!("{id}@{}", settings.hostname))
        .date(Date::new(at))
        .header("Auto-Submitted", Text::new("auto-generated"))
        .text_body(text)
        .html_body(html)
        .write_to_vec()
        .map_err(|err| QuarantineError::Store(err.to_string()))
}

/// Generated here and holding only escaped index fields, so it goes straight
/// to delivery: scanning it could quarantine the digest itself.
fn envelope(
    id: MessageId,
    tenant_id: Option<String>,
    recipient: &str,
    settings: &DigestSettings,
    now: OffsetDateTime,
) -> Envelope {
    Envelope {
        id,
        tenant_id,
        authenticated_as: None,
        mail_from: settings.from.clone(),
        rcpt_to: vec![recipient.to_string()],
        received_at: now,
        remote_ip: std::net::Ipv4Addr::LOCALHOST.into(),
        helo: settings.hostname.clone(),
        attempts: 0,
        next_attempt_at: None,
        state: SpoolState::Incoming,
        direction: Direction::Inbound,
        tls_version: None,
        tls_cipher: None,
        rcpt_status: Vec::new(),
        prepend_headers: Vec::new(),
        dsn_sent: false,
        tls: Default::default(),
        pipeline: "deliver".into(),
    }
}

fn received(at: i64) -> String {
    let format = time::macros::format_description!("[year]-[month]-[day] [hour]:[minute] UTC");
    OffsetDateTime::from_unix_timestamp(at)
        .ok()
        .and_then(|when| when.format(&format).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_go_in_the_morning_whenever_the_gateway_started() {
        use time::macros::datetime;
        let mut settings = DigestSettings::from_config(&Config::default());
        let due = |settings: &DigestSettings, last: OffsetDateTime, now: OffsetDateTime| {
            is_time(Some(last.unix_timestamp()), now, settings)
        };
        // Started in the middle of the night, in summer.
        let first = datetime!(2026-12-28 03:10 +11);
        assert!(is_time(None, first, &settings));
        assert!(!due(&settings, first, datetime!(2026-12-28 06:59 +11)));
        let morning = datetime!(2026-12-28 07:01 +11);
        assert!(due(&settings, first, morning));
        assert!(!due(&settings, morning, datetime!(2026-12-29 06:59 +11)));
        assert!(due(&settings, morning, datetime!(2026-12-29 07:00 +11)));
        // By the clock in winter too, and late when the gateway was off.
        let winter = datetime!(2026-07-01 07:00 +10);
        assert!(!due(&settings, winter, datetime!(2026-07-02 06:59 +10)));
        assert!(due(&settings, winter, datetime!(2026-07-02 11:30 +10)));
        settings.interval_hours = 48;
        assert!(!due(&settings, morning, datetime!(2026-12-29 09:00 +11)));
        assert!(due(&settings, morning, datetime!(2026-12-30 07:00 +11)));
        // Less than a day counts from the last one.
        settings.interval_hours = 4;
        assert!(!due(&settings, morning, datetime!(2026-12-28 11:00 +11)));
        assert!(due(&settings, morning, datetime!(2026-12-28 11:01 +11)));
    }
}
