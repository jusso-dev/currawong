//! `currawongd queue`: the mail that waits in the spool, and trying it again
//! now that whatever held it up is fixed.
use crate::{handover, pending_scan};
use currawong_core::config::Config;
use currawong_spool::{Envelope, Spool, SpoolState};
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};

#[derive(clap::Subcommand)]
pub enum QueueCommand {
    /// Print each message that waits, oldest first, with every recipient that
    /// has not got it and what their server said.
    List,
    /// Try deferred mail again now. Without an option, all of it.
    Retry {
        /// Only this message.
        #[arg(long)]
        id: Option<String>,
        /// Only mail for this recipient domain.
        #[arg(long, conflicts_with = "id")]
        domain: Option<String>,
    },
}

/// The gateway may be about to work on a message that is due this soon.
const HANDS_OFF: Duration = Duration::seconds(5);

/// The daemon may be running. It leaves a message alone until its next try is
/// due, so one whose time is still to come can be changed here.
pub async fn run(cfg: &Config, command: QueueCommand) -> Result<String, String> {
    if !cfg.spool.dir.is_dir() {
        return Err(format!("{} is not there", cfg.spool.dir.display()));
    }
    let spool = Spool::open(&cfg.spool.dir)
        .await
        .map_err(|err| err.to_string())?;
    let now = OffsetDateTime::now_utc();
    match command {
        QueueCommand::List => {
            let waiting = waiting(&spool).await?;
            let mut out = String::new();
            for env in &waiting {
                out.push_str(&describe(env, now));
            }
            out.push_str(&match waiting.len() {
                0 => "the queue is empty\n".into(),
                1 => "1 message\n".into(),
                count => format!("{count} messages\n"),
            });
            Ok(out)
        }
        QueueCommand::Retry { id, domain } => {
            let domain = domain.map(|domain| domain.trim().to_lowercase());
            let chosen = |env: &Envelope| match (&id, &domain) {
                (Some(id), _) => env.id.as_str() == id.trim(),
                (None, Some(domain)) => undelivered(env)
                    .iter()
                    .any(|(rcpt, _)| rcpt.to_lowercase().ends_with(&format!("@{domain}"))),
                (None, None) => true,
            };
            let mut moved = 0;
            for mut env in waiting(&spool).await?.into_iter().filter(chosen) {
                if env.next_attempt_at.is_none_or(|at| at <= now + HANDS_OFF) {
                    continue;
                }
                env.next_attempt_at = None;
                spool.update(&env).await.map_err(|err| err.to_string())?;
                let dir = cfg.spool.dir.join(env.state.dir_name());
                handover::like_its_directory(&dir.join(format!("{}.json", env.id)))?;
                moved += 1;
            }
            Ok(format!(
                "{moved} to be tried within {} seconds\n",
                cfg.delivery.poll_secs.max(1)
            ))
        }
    }
}

async fn waiting(spool: &Spool) -> Result<Vec<Envelope>, String> {
    let mut all = Vec::new();
    for state in [
        SpoolState::Incoming,
        SpoolState::Active,
        SpoolState::Deferred,
    ] {
        let found = spool.list(state).await.map_err(|err| err.to_string())?;
        all.extend(found.into_iter().map(|mut env| {
            env.state = state;
            env
        }));
    }
    all.sort_by_key(|env| env.received_at);
    Ok(all)
}

/// Recipients that still wait, and the last answer for each.
fn undelivered(env: &Envelope) -> Vec<(&str, &str)> {
    if env.rcpt_status.is_empty() {
        return env.rcpt_to.iter().map(|rcpt| (rcpt.as_str(), "")).collect();
    }
    env.rcpt_status
        .iter()
        .filter(|rcpt| matches!(rcpt.status.as_str(), "pending" | "temp"))
        .map(|rcpt| (rcpt.address.as_str(), rcpt.detail.as_str()))
        .collect()
}

fn describe(env: &Envelope, now: OffsetDateTime) -> String {
    let at = |time: OffsetDateTime| {
        let whole = time.replace_nanosecond(0).unwrap_or(time);
        whole.format(&Rfc3339).unwrap_or_default()
    };
    let next = match env.next_attempt_at {
        Some(time) if time > now => format!("next try {}", at(time)),
        _ if pending_scan(env) => "to be scanned now".into(),
        _ => "being sent now".into(),
    };
    let from = match env.mail_from.as_str() {
        "" => "<>",
        from => from,
    };
    let mut out = format!(
        "{} from {from}, received {}, tried {} times, {next}\n",
        env.id,
        at(env.received_at),
        env.attempts
    );
    for (rcpt, answer) in undelivered(env) {
        let why = match answer {
            "" if pending_scan(env) => "not scanned yet",
            "" => "not tried yet",
            // One line each, whatever a server sent.
            answer => answer,
        };
        let why: String = why
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(300)
            .collect();
        out.push_str(&format!("  {rcpt}: {why}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use currawong_core::MessageId;
    use currawong_spool::RcptStatus;

    async fn put(spool: &Spool, id: &str, rcpt: &str, next: Option<Duration>) {
        let now = OffsetDateTime::now_utc();
        let env: Envelope = serde_json::from_value(serde_json::json!({
            "id": id, "tenant_id": null, "mail_from": "", "rcpt_to": [rcpt],
            "received_at": "2026-12-27T10:00:00Z", "remote_ip": "192.0.2.1", "helo": "h",
            "attempts": 2, "next_attempt_at": null, "state": "incoming", "pipeline": "deliver",
        }))
        .unwrap();
        spool.accept(env, &b"Subject: x\r\n\r\n"[..]).await.unwrap();
        let id = MessageId(id.into());
        if let Some(next) = next {
            spool.transition(&id, SpoolState::Deferred).await.unwrap();
            let mut env = spool.load(&id).await.unwrap();
            env.next_attempt_at = Some(now + next);
            env.rcpt_status = vec![RcptStatus {
                address: rcpt.into(),
                status: "temp".into(),
                detail: "451 4.7.1 come\r\nback later".into(),
            }];
            spool.update(&env).await.unwrap();
        }
    }

    const A: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAA";
    const B: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAB";
    const C: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAC";
    const D: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAD";

    #[tokio::test]
    async fn waiting_mail_is_listed_and_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.spool.dir = dir.path().join("spool");
        assert!(run(&cfg, QueueCommand::List).await.is_err());
        let spool = Spool::open(&cfg.spool.dir).await.unwrap();
        let hour = Some(Duration::hours(1));
        put(&spool, A, "a@one.test", hour).await;
        put(&spool, B, "b@Two.test", hour).await;
        put(&spool, C, "c@two.test", Some(Duration::seconds(1))).await;
        put(&spool, D, "d@two.test", None).await;

        let list = run(&cfg, QueueCommand::List).await.unwrap();
        assert!(list.ends_with("4 messages\n"), "{list}");
        let first = format!("{A} from <>, received 2026-12-27T10:00:00Z, tried 2 times, next try ");
        assert!(list.contains(&first), "{list}");
        assert!(list.contains("  a@one.test: 451 4.7.1 come  back later\n"));
        assert!(list.contains("  d@two.test: not tried yet\n"), "{list}");

        let retry = |id: Option<&str>, domain: Option<&str>| QueueCommand::Retry {
            id: id.map(str::to_string),
            domain: domain.map(str::to_string),
        };
        // C is due in a second, so the gateway may have it in hand.
        let out = run(&cfg, retry(None, Some("two.TEST"))).await.unwrap();
        assert!(out.starts_with("1 to be tried within "), "{out}");
        let next = |id: &str| {
            let (spool, id) = (spool.clone(), MessageId(id.into()));
            async move { spool.load(&id).await.unwrap().next_attempt_at }
        };
        assert!(next(B).await.is_none());
        assert!(next(A).await.is_some() && next(C).await.is_some());
        let out = run(&cfg, retry(Some(A), None)).await.unwrap();
        assert!(out.starts_with("1 "), "{out}");
        assert!(run(&cfg, retry(Some("nothing"), None))
            .await
            .unwrap()
            .starts_with("0 "));
    }
}
