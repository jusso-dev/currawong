//! Integrations with systems outside the gateway.
pub mod credentials;
pub mod directory_sync;
#[cfg(feature = "ews")]
pub mod exchange_ews;
pub mod export;
pub mod feeds;
pub mod gworkspace;
mod http;
pub mod m365;
pub mod mailbox;
pub mod remediation;
