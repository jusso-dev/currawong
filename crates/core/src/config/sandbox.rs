//! `[sandbox]`: detonate suspicious attachments in an external sandbox (#28).
//! See `docs/sandbox.md`.
use super::ConfigError;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SandboxConfig {
    pub enabled: bool,
    /// Root of the CAPE v2 web interface, for example
    /// `https://cape.corp.example`. The client adds `/apiv2/...`.
    pub url: String,
    /// API token. Unset for a CAPE that takes anonymous calls.
    pub token_file: Option<PathBuf>,
    /// PEM file with a private CA, trusted as well as the public web roots.
    pub ca_file: Option<PathBuf>,
    pub mode: SandboxMode,
    /// `hold`: longest a message waits for its results.
    pub max_wait_secs: u64,
    /// `hold`: what happens to mail the sandbox gave no result for, because
    /// it took too long, was down or could not analyse the file.
    pub on_no_result: SandboxNoResult,
    /// Seconds between passes that submit files and collect results.
    pub poll_secs: u64,
    /// CAPE `malscore` (0 to 10) from which a file is malware. A file CAPE
    /// recognises as a malware family always is.
    pub malicious_score: f64,
    pub file_types: Vec<SandboxFileType>,
    /// Larger files are not submitted.
    pub max_file_bytes: u64,
    pub max_files_per_message: usize,
    /// Disk space for files waiting to be submitted.
    pub max_queue_bytes: u64,
    /// How long a clean result is reused for the same file.
    pub cache_hours: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxMode {
    /// Keep the message until the results are in.
    Hold,
    /// Deliver now and take the message back if a result is malicious.
    Async,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxNoResult {
    Quarantine,
    Deliver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxFileType {
    Office,
    Pdf,
    Executable,
    Script,
    Archive,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            token_file: None,
            ca_file: None,
            mode: SandboxMode::Hold,
            max_wait_secs: 900,
            on_no_result: SandboxNoResult::Quarantine,
            poll_secs: 15,
            malicious_score: 7.0,
            file_types: vec![
                SandboxFileType::Office,
                SandboxFileType::Pdf,
                SandboxFileType::Executable,
                SandboxFileType::Script,
                SandboxFileType::Archive,
            ],
            max_file_bytes: 32 * 1024 * 1024,
            max_files_per_message: 10,
            max_queue_bytes: 1024 * 1024 * 1024,
            cache_hours: 168,
        }
    }
}

impl SandboxConfig {
    pub(super) fn validate(&self, scanner_enabled: bool) -> Result<(), ConfigError> {
        if !self.enabled {
            return Ok(());
        }
        let invalid = |text: &str| Err(ConfigError::Invalid(format!("sandbox: {text}")));
        check_endpoint("sandbox.url", &self.url)?;
        if !scanner_enabled {
            return invalid("needs scanner.enabled, which extracts the attachments");
        }
        if !(1..=86_400).contains(&self.max_wait_secs) {
            return invalid("max_wait_secs must be 1 to 86400");
        }
        if !(1..=3600).contains(&self.poll_secs) {
            return invalid("poll_secs must be 1 to 3600");
        }
        if !(self.malicious_score > 0.0 && self.malicious_score <= 10.0) {
            return invalid("malicious_score must be above 0 and at most 10");
        }
        if self.file_types.is_empty() {
            return invalid("file_types must name at least one type");
        }
        if self.max_files_per_message == 0 {
            return invalid("max_files_per_message must be at least 1");
        }
        if self.max_file_bytes == 0 || self.max_queue_bytes < self.max_file_bytes {
            return invalid("max_file_bytes must be at least 1 and no more than max_queue_bytes");
        }
        if !(1..=720).contains(&self.cache_hours) {
            return invalid("cache_hours must be 1 to 720");
        }
        Ok(())
    }
}

/// A base URL for a service that receives mail content: `https`, or plain
/// `http` to a loopback address, which never leaves the machine. Residency is
/// checked separately. The error leaves the URL out: one that is refused may
/// be refused for the password in it.
pub(super) fn check_endpoint(name: &str, url: &str) -> Result<(), ConfigError> {
    let invalid = |text: &str| Err(ConfigError::Invalid(format!("{name} {text}")));
    let Ok(parsed) = url::Url::parse(url) else {
        return invalid("is not a URL");
    };
    let loopback = match parsed.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(_)) => false,
        None => return invalid("has no host"),
    };
    if !(parsed.scheme() == "https" || parsed.scheme() == "http" && loopback) {
        return invalid("must use https (http only to a loopback address)");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return invalid("must not carry credentials; use the token file");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return invalid("must not have a query or fragment");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::Config;

    fn enabled() -> Config {
        let mut cfg = Config::default();
        cfg.sandbox.enabled = true;
        cfg.sandbox.url = "https://10.1.2.3".into();
        cfg
    }

    #[test]
    fn sandbox_is_off_by_default_and_needs_a_url_that_passes_residency() {
        assert!(!Config::default().sandbox.enabled);
        enabled().validate().expect("an on-premises sandbox");
        for (url, needle) in [
            ("", "sandbox.url"),
            ("http://10.1.2.3", "https"),
            ("https://user:pass@10.1.2.3", "credentials"),
            ("https://10.1.2.3/?token=x", "query"),
            ("https://cape.example.com", "Australia"),
        ] {
            let mut cfg = enabled();
            cfg.sandbox.url = url.into();
            let err = cfg.validate().unwrap_err().to_string();
            assert!(err.contains(needle), "{url}: {err}");
            assert!(!err.contains("pass@") && !err.contains("token=x"), "{err}");
        }
        let mut cfg = enabled();
        cfg.sandbox.url = "http://127.0.0.1:8000".into();
        cfg.validate().expect("plain http stays on this machine");
    }

    #[test]
    fn sandbox_settings_are_validated_when_it_is_on() {
        type Edit = fn(&mut Config);
        let cases: [(Edit, &str); 8] = [
            (|c| c.scanner.enabled = false, "scanner.enabled"),
            (|c| c.sandbox.max_wait_secs = 0, "max_wait_secs"),
            (|c| c.sandbox.poll_secs = 0, "poll_secs"),
            (|c| c.sandbox.malicious_score = 0.0, "malicious_score"),
            (|c| c.sandbox.malicious_score = f64::NAN, "malicious_score"),
            (|c| c.sandbox.file_types.clear(), "file_types"),
            (|c| c.sandbox.max_queue_bytes = 1, "max_queue_bytes"),
            (|c| c.sandbox.cache_hours = 0, "cache_hours"),
        ];
        for (edit, needle) in cases {
            let mut cfg = enabled();
            edit(&mut cfg);
            let err = cfg.validate().unwrap_err().to_string();
            assert!(err.contains(needle), "{needle}: {err}");
            cfg.sandbox.enabled = false;
            cfg.validate().expect("not checked when it is off");
        }
    }
}
