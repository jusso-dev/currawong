//! The one place a verdict that changed after delivery ends up, whoever
//! changed it. Removing delivered copies from mailboxes belongs here too,
//! after the change is recorded.
use async_trait::async_trait;
use currawong_core::{VerdictChange, VerdictSink};
use currawong_integrations::export::{emit, Event, EventKind};
use currawong_store::{MessageLog, MessageQuery, Scope};

/// Writes the change to the message log and exports `verdict_changed`.
pub struct VerdictChanges {
    pub messages: MessageLog,
}

#[async_trait]
impl VerdictSink for VerdictChanges {
    async fn verdict_changed(&self, change: VerdictChange) {
        tracing::warn!(
            message_id = %change.message_id,
            from = %change.from,
            to = %change.to,
            changed_by = %change.changed_by,
            reason = %change.reason,
            "verdict changed after delivery"
        );
        let (log, change_for_log) = (self.messages.clone(), change.clone());
        let recorded = tokio::task::spawn_blocking(move || {
            let VerdictChange {
                message_id,
                to,
                reason,
                ..
            } = change_for_log;
            let tenant = log
                .list(
                    &Scope::All,
                    &MessageQuery {
                        id: Some(message_id.clone()),
                        limit: Some(1),
                        ..MessageQuery::default()
                    },
                )?
                .into_iter()
                .next()
                .and_then(|row| row.tenant_id);
            log.set_verdict(&message_id, &to, &reason)?;
            Ok::<_, currawong_store::StoreError>(tenant)
        })
        .await;
        // The SIEM still hears about it when the log could not be written.
        let tenant = match recorded {
            Ok(Ok(tenant)) => tenant,
            Ok(Err(err)) => {
                tracing::error!(%err, "changed verdict not logged");
                None
            }
            Err(err) => {
                tracing::error!(%err, "changed verdict not logged");
                None
            }
        };
        emit(Event::new(
            tenant.as_deref(),
            EventKind::VerdictChanged {
                message_id: change.message_id,
                from: change.from,
                to: change.to,
                changed_by: change.changed_by,
            },
        ));
    }
}
