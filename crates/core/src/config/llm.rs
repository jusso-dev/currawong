//! `[llm]`: optional language model second opinion on suspected business
//! email compromise (#32). See `docs/llm.md`.
use super::{sandbox::check_endpoint, ConfigError};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LlmConfig {
    pub enabled: bool,
    /// Base URL of an OpenAI-compatible API, for example
    /// `https://llm.corp.example/v1`. The client adds `/chat/completions`.
    pub url: String,
    pub model: String,
    /// Unset for a server that needs no key.
    pub api_key_file: Option<PathBuf>,
    /// PEM file with a private CA, trusted as well as the public web roots.
    pub ca_file: Option<PathBuf>,
    /// Only inbound mail whose BEC score is at least this is sent.
    pub min_score: f64,
    /// Added to the BEC score when the model calls the message BEC.
    pub weight: f64,
    /// Answers the model is less sure of than this are ignored.
    pub min_confidence: f64,
    pub timeout_secs: u64,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            model: String::new(),
            api_key_file: None,
            ca_file: None,
            min_score: 0.3,
            weight: 0.3,
            min_confidence: 0.7,
            timeout_secs: 5,
        }
    }
}

impl LlmConfig {
    pub(super) fn validate(&self, classify_enabled: bool) -> Result<(), ConfigError> {
        if !self.enabled {
            return Ok(());
        }
        let invalid = |text: &str| Err(ConfigError::Invalid(format!("llm: {text}")));
        check_endpoint("llm.url", &self.url)?;
        if !classify_enabled {
            return invalid("needs classify.enabled, which scores mail for BEC");
        }
        if self.model.trim().is_empty() {
            return invalid("model must be set");
        }
        // Zero would send every inbound message off the gateway.
        if !(self.min_score > 0.0 && self.min_score <= 1.0) {
            return invalid("min_score must be above 0 and at most 1");
        }
        if !(self.weight > 0.0 && self.weight <= 1.0) {
            return invalid("weight must be above 0 and at most 1");
        }
        if !(0.0..=1.0).contains(&self.min_confidence) {
            return invalid("min_confidence must be 0 to 1");
        }
        if !(1..=30).contains(&self.timeout_secs) {
            return invalid("timeout_secs must be 1 to 30");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::Config;

    fn enabled() -> Config {
        let mut cfg = Config::default();
        cfg.llm.enabled = true;
        cfg.llm.url = "https://10.1.2.3/v1".into();
        cfg.llm.model = "local-model".into();
        cfg
    }

    #[test]
    fn llm_is_off_by_default_and_needs_an_endpoint_that_passes_residency() {
        assert!(!Config::default().llm.enabled);
        enabled().validate().expect("an on-premises model");
        for (url, needle) in [
            ("", "llm.url"),
            ("http://10.1.2.3/v1", "https"),
            ("https://api.example.com/v1", "Australia"),
        ] {
            let mut cfg = enabled();
            cfg.llm.url = url.into();
            let err = cfg.validate().unwrap_err().to_string();
            assert!(err.contains(needle), "{url}: {err}");
        }
        // An approved override names the configured URL exactly.
        let mut cfg = enabled();
        cfg.llm.url = "https://api.example.com/v1".into();
        cfg.residency.overrides = vec![super::super::ResidencyOverride {
            url: cfg.llm.url.clone(),
            reason: "contracted".into(),
            approved_by: "ciso".into(),
        }];
        cfg.validate().expect("approved override");
    }

    #[test]
    fn llm_settings_are_validated_when_it_is_on() {
        type Edit = fn(&mut Config);
        let cases: [(Edit, &str); 7] = [
            (|c| c.classify.enabled = false, "classify.enabled"),
            (|c| c.llm.model = " ".into(), "model"),
            (|c| c.llm.min_score = 0.0, "min_score"),
            (|c| c.llm.weight = -0.3, "weight"),
            (|c| c.llm.weight = f64::NAN, "weight"),
            (|c| c.llm.min_confidence = 1.1, "min_confidence"),
            (|c| c.llm.timeout_secs = 0, "timeout_secs"),
        ];
        for (edit, needle) in cases {
            let mut cfg = enabled();
            edit(&mut cfg);
            let err = cfg.validate().unwrap_err().to_string();
            assert!(err.contains(needle), "{needle}: {err}");
            cfg.llm.enabled = false;
            cfg.validate().expect("not checked when it is off");
        }
    }
}
