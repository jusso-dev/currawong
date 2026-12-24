//! A verdict that changed after the message was delivered.
use async_trait::async_trait;

/// A sandbox result, a link that turned malicious or an administrator's
/// search changed what we think of a message that may already be in a mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictChange {
    /// Our message id (the spool ULID).
    pub message_id: String,
    pub from: String,
    /// `quarantine` removes delivered copies.
    pub to: String,
    pub reason: String,
    /// A user's address, or a component such as `sandbox`.
    pub changed_by: String,
    /// Only these recipients. Empty means every recipient.
    pub recipients: Vec<String>,
}

/// Records the change, exports the event and removes delivered copies.
#[async_trait]
pub trait VerdictSink: Send + Sync {
    async fn verdict_changed(&self, change: VerdictChange);
}
