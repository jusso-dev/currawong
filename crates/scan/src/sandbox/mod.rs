//! Detonation of attachments in an external sandbox (#28).
//!
//! [`Detonator::check`] runs in the scan pipeline and never waits for the
//! network: it looks each file's hash up in `sandbox_cache` and queues files
//! nobody has seen. [`Detonator::run_pass`] runs in the background, submits
//! the queue, collects results and reports messages that were delivered
//! before a malicious result came in. All of it is in the state database, so
//! a restart picks up where it stopped.
//!
//! We do not build a sandbox: [`Sandbox`] is the interface to one, and
//! [`cape::CapeClient`] speaks CAPE v2.
mod cache;
pub mod cape;
mod detonator;
mod select;

pub use cache::{SandboxCache, SandboxStatus};
pub use detonator::{Detonation, Detonator};

use async_trait::async_trait;

/// 1 while the sandbox answers, 0 while it does not.
pub const SANDBOX_UP: &str = "currawong_sandbox_up";
pub const SANDBOX_ERRORS_TOTAL: &str = "currawong_sandbox_errors_total";
/// Files waiting to be submitted or analysed.
pub const SANDBOX_PENDING_FILES: &str = "currawong_sandbox_pending_files";
/// Finished analyses, by `result`: `clean`, `malicious` or `failed`.
pub const SANDBOX_RESULTS_TOTAL: &str = "currawong_sandbox_results_total";
/// Messages decided without a result, by `action`: `quarantine` or `deliver`.
pub const SANDBOX_NO_RESULT_TOTAL: &str = "currawong_sandbox_no_result_total";

/// A file to detonate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sample {
    /// File name without a path. Sandboxes choose how to open a file by its
    /// extension.
    pub name: String,
    pub sha256: String,
    pub bytes: Vec<u8>,
}

/// The sandbox's own id for an analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskId(pub String);

#[derive(Debug, Clone, PartialEq)]
pub struct SandboxVerdict {
    pub malicious: bool,
    pub score: f64,
    /// Malware family or status, for the finding.
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SandboxError {
    /// Down, unreachable or answering nonsense. Tried again later.
    #[error("sandbox unavailable: {0}")]
    Unavailable(String),
    /// Up, but over its rate limit. Tried again later.
    #[error("sandbox rate limit reached")]
    Busy,
    /// This file or analysis will never have a result.
    #[error("sandbox could not analyse the file: {0}")]
    Failed(String),
}

#[async_trait]
pub trait Sandbox: Send + Sync {
    async fn submit(&self, sample: Sample) -> Result<TaskId, SandboxError>;

    /// `None` while the analysis is still running.
    async fn result(&self, task: &TaskId) -> Result<Option<SandboxVerdict>, SandboxError>;
}
