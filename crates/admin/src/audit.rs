//! The audit log: `currawong_store::AuditLog`, a hash chain whose
//! `verify_chain` finds changed, removed or reordered rows. Admin changes
//! are written here by the route that makes them; quarantine actions arrive
//! through [`QuarantineAudit`].
pub use currawong_store::{AuditEntry, AuditLog, AuditQuery, AuditRow, ChainError};

use crate::{auth::Actor, error::ApiError, state::AppState};
use currawong_integrations::export::{self, Event, EventKind};
use currawong_quarantine::{AuditEvent, AuditSink};

/// Quarantine releases, deletes, purges and refusals in the same log.
pub struct QuarantineAudit(pub AuditLog);

impl AuditSink for QuarantineAudit {
    fn record(&self, event: &AuditEvent) -> Result<(), String> {
        let entry = AuditEntry::new(
            &event.actor,
            event.tenant_id.as_deref(),
            &format!("quarantine.{}", event.action),
            &event.item_id,
        )
        .details(serde_json::json!({
            "role": event.role,
            "reason": event.reason,
            "detail": event.detail,
        }));
        self.0
            .append(&entry)
            .map(|_| ())
            .map_err(|err| err.to_string())
    }
}

impl AppState {
    /// Record a change before it is made, and send it to the SIEM. When it
    /// cannot be recorded the change is refused.
    pub async fn audit(
        &self,
        actor: &Actor,
        tenant: Option<&str>,
        action: &str,
        target: &str,
        details: serde_json::Value,
    ) -> Result<(), ApiError> {
        let entry = AuditEntry::new(&actor.email, tenant, action, target).details(details);
        let log = self.store.audit.clone();
        self.run(move |_| Ok(log.append(&entry)?)).await?;
        export::emit(Event::new(
            tenant,
            EventKind::AdminAction {
                actor: actor.email.clone(),
                action: action.into(),
                target: target.into(),
            },
        ));
        Ok(())
    }
}
