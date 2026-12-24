//! A verdict can change while a message waits for its next delivery attempt:
//! a sandbox result arrives, or an administrator removes it. The deliverer
//! asks here before each attempt, and such mail goes to quarantine instead.
use async_trait::async_trait;
use currawong_quarantine::{Hold, QuarantineStore};
use currawong_smtp::delivery::RecallCheck;
use currawong_spool::Envelope;
use currawong_store::{recipients::normalise, MessageLog, MessageQuery, MessageRow, Scope};
use time::OffsetDateTime;

/// Queue for recalled mail. End users cannot release from it unless an
/// operator adds it to `quarantine.user_release_queues`.
const QUEUE: &str = "recalled";

pub struct Recall {
    pub messages: MessageLog,
    pub quarantine: QuarantineStore,
}

/// Mail is only queued once its logged verdict is `deliver`, so any other
/// final verdict on a queued message came later. In monitor mode the log
/// holds what would have happened, and the mail is delivered regardless.
pub(crate) fn condemned(row: &MessageRow) -> bool {
    !row.monitor && matches!(row.verdict.as_str(), "quarantine" | "reject" | "discard")
}

pub(crate) async fn rows(log: &MessageLog, id: &str) -> Result<Vec<MessageRow>, String> {
    let log = log.clone();
    let query = MessageQuery {
        id: Some(id.to_string()),
        limit: Some(500),
        ..MessageQuery::default()
    };
    tokio::task::spawn_blocking(move || log.list(&Scope::All, &query))
        .await
        .map_err(|err| err.to_string())?
        .map_err(|err| err.to_string())
}

#[async_trait]
impl RecallCheck for Recall {
    async fn recall(
        &self,
        env: &Envelope,
        body: &[u8],
        recipients: &[String],
    ) -> Result<Vec<String>, String> {
        let rows = match rows(&self.messages, env.id.as_str()).await {
            Ok(rows) => rows,
            // A broken log must not stop all mail.
            Err(err) => {
                tracing::error!(id = %env.id, %err, "message log unavailable, sent without a recall check");
                return Ok(Vec::new());
            }
        };
        let recalled: Vec<String> = recipients
            .iter()
            .filter(|rcpt| {
                let address = normalise(rcpt);
                match rows.iter().find(|row| row.recipient == address) {
                    Some(row) => condemned(row),
                    // A redirect or bcc target has no row until it is
                    // delivered: it follows the people it was added for.
                    None => !rows.is_empty() && rows.iter().all(condemned),
                }
            })
            .cloned()
            .collect();
        if recalled.is_empty() {
            return Ok(recalled);
        }
        let row = rows
            .iter()
            .find(|row| condemned(row))
            .ok_or("no recalled row")?;
        let hold = Hold {
            message_id: env.id.clone(),
            tenant_id: row.tenant_id.clone(),
            queue: QUEUE.into(),
            reason: format!("recalled before delivery: {}", row.reason),
            reasons: Vec::new(),
            sender: env.mail_from.clone(),
            recipients: recalled.clone(),
            score: row.score,
            direction: env.direction,
            headers: env.prepend_headers.clone(),
            tls: env.tls,
            encrypt: None,
        };
        self.quarantine
            .hold(&hold, body, OffsetDateTime::now_utc())
            .await
            .map_err(|err| err.to_string())?;
        tracing::warn!(id = %env.id, count = recalled.len(), "recalled before delivery");
        Ok(recalled)
    }
}
