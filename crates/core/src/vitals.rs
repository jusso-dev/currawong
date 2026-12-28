//! The gateway's own state for the admin UI. Otherwise only somebody who reads
//! the metrics or the log would see it.
use std::sync::Mutex;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Vitals {
    /// The gateway's own certificate. `None` without TLS.
    pub certificate: Option<Certificate>,
    /// `None` when clamd is not configured.
    pub clamd: Option<Clamd>,
    /// `None` until it has been counted.
    pub queue: Option<Queue>,
    /// Bytes free where the spool is.
    pub spool_free: Option<u64>,
    /// The recipients' certificates. `None` when there is no directory for
    /// them, or it has not been read yet.
    pub smime: Option<Smime>,
    /// The gateway's DKIM keys. `None` when it signs nothing, or has not looked
    /// yet.
    pub dkim: Option<Dkim>,
}

/// Whether DNS has the keys that mail is signed with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dkim {
    pub good: u64,
    /// Names of the records that are not there, or have another key.
    pub missing: Vec<String>,
    /// Keys whose record could not be looked up.
    pub unknown: u64,
}

/// S/MIME certificates that mail is encrypted with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Smime {
    pub good: u64,
    /// Addresses whose certificate ends within 30 days, soonest first, with
    /// the moment in Unix seconds.
    pub soon: Vec<(String, i64)>,
    /// Addresses whose certificate has expired or cannot be used.
    pub unusable: Vec<String>,
    /// The directory could not be read.
    pub unreadable: bool,
}

/// Validity, in Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Certificate {
    pub from: i64,
    pub until: i64,
}

impl Certificate {
    /// Close enough to the end that a renewal should have come. ACME renews
    /// with a third of the lifetime left, which can be a few days.
    pub fn ends_soon(&self, now: i64) -> bool {
        self.until - now < (14 * 86_400).min((self.until - self.from) / 6)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Clamd {
    /// `None` until it has been asked.
    pub answers: Option<bool>,
    /// Unix seconds, to within a day.
    pub signatures_built_at: Option<i64>,
    /// Whether it takes a message as large as the gateway does. `None` until
    /// it has been tried.
    pub takes_largest: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Queue {
    /// Unix seconds.
    pub counted_at: i64,
    pub waiting: u64,
    /// How long the oldest of them has waited.
    pub oldest_secs: u64,
    /// The same for mail that has not been tried yet.
    pub oldest_new_secs: u64,
    /// Files that recovery set aside in `<spool.dir>/bad`.
    pub bad_files: u64,
}

static NOW: Mutex<Vitals> = Mutex::new(Vitals {
    certificate: None,
    clamd: None,
    queue: None,
    spool_free: None,
    smime: None,
    dkim: None,
});

pub fn read() -> Vitals {
    NOW.lock().unwrap_or_else(|err| err.into_inner()).clone()
}

pub fn update(change: impl FnOnce(&mut Vitals)) {
    change(&mut NOW.lock().unwrap_or_else(|err| err.into_inner()));
}
