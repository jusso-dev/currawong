//! The engine reads named signals, not report fields. A new stage (spam, BEC,
//! DLP, markings) plugs in by adding its report field to `Signals::from_report`
//! under a stable name; policies can then use it with no engine change.
//!
//! Names produced today:
//! - flags: `malware`, `active_content`, `fail_closed`, `defer`, plus part
//!   flags `ext_mismatch`, `encrypted`, `has_macro`, `has_ole_object`,
//!   `executable`, `limit_exceeded`, `html_smuggling`, `qr_code`,
//!   `qr.skipped` (images not checked once the QR budget ran out); `qr_url`
//!   when a QR code held a link; `yara` when any YARA rule matched and
//!   `yara.<tag>` for each tag on a matching rule (for example `yara.bec`);
//!   `dlp.incomplete` when some text could not be scanned for identifiers;
//!   `pspf.invalid` (a protective marking that breaks the standard),
//!   `pspf.mismatch` (header and subject markings disagree) and
//!   `pspf.missing` (no protective marking at all), `pspf.caveat` and
//!   `pspf.caveat.<caveat>` (for example `pspf.caveat.sh:cabinet`), and
//!   `pspf.access.<marker>` (for example `pspf.access.legal-privilege`).
//!   Classify adds `lookalike` when a sender or link domain imitates a
//!   protected one, and passes on report flags such as `classify_skipped`
//!   and `link_scan_truncated`. Link rewriting adds `url_rewrite.skipped`
//!   when some links were left without a click-time check. The sandbox adds
//!   `sandbox_pending` while a message is held for results, `sandbox.no_result`
//!   when it is handled without one and `sandbox.skipped` when an attachment
//!   was too large to submit.
//!   Threat feeds add `threat_intel` with `threat_intel.url` (a link, by its
//!   URL, domain or address), `threat_intel.attachment` (by SHA-256) or
//!   `threat_intel.connection` (the sending address, listed too weakly to be
//!   refused), and `threat_intel.feed.<name>` for each feed that matched.
//! - marking: the PSPF classification (`PROTECTED`, `OFFICIAL:Sensitive`...),
//!   for the `marking` and `marking_at_least` conditions.
//! - counts: `parts`, `urls`, `yara` (matches), `threat_intel` (matches), and distinct identifiers
//!   found by DLP as `dlp.tfn`, `dlp.medicare`, `dlp.abn`, `dlp.acn`,
//!   `dlp.driver_licence`, `dlp.card` (present only when found).
//! - scores: `spam` (the classify total: Bayes points plus rule scores) and
//!   `lookalike` (the strongest finding, 0 to 1); `threat_intel` (the highest
//!   confidence of a match, 0 to 100); `bec` (0 to 1, inbound only)
//!   with flags `bec.<reason>` such as `bec.display_name_spoof`,
//!   `bec.payment_change` and `bec.language_model` (the optional `[llm]`
//!   classifier agreed and raised the score).
use currawong_core::{AuthResults, PartFlag, ScanReport, UrlSource};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Signals {
    pub flags: BTreeSet<String>,
    pub scores: BTreeMap<String, f64>,
    pub counts: BTreeMap<String, u64>,
    pub auth: Option<AuthResults>,
    pub marking: Option<String>,
}

impl Signals {
    pub fn from_report(report: &ScanReport) -> Self {
        let mut signals = Self {
            auth: report.auth.clone(),
            ..Self::default()
        };
        for (name, set) in [
            ("malware", report.malware),
            ("active_content", report.active_content),
            ("fail_closed", report.fail_closed),
            ("defer", report.defer),
        ] {
            if set {
                signals.flag(name);
            }
        }
        for flag in report.parts.iter().flat_map(|part| &part.flags) {
            signals.flag(part_flag(*flag));
        }
        for flag in &report.flags {
            signals.flag(flag);
        }
        if let Some(spam) = &report.spam {
            signals.score("spam", spam.total);
        }
        if let Some(bec) = &report.bec {
            signals.score("bec", bec.score);
            for reason in &bec.reasons {
                signals.flag(&format!("bec.{}", reason.as_str()));
            }
        }
        if let Some(strongest) = report.lookalikes.iter().map(|f| f.score).reduce(f64::max) {
            signals.flag("lookalike");
            signals.score("lookalike", strongest);
        }
        signals.count("parts", report.parts.len() as u64);
        signals.count("urls", report.urls.len() as u64);
        let qr_urls = report
            .url_sources
            .iter()
            .filter(|found| found.source == UrlSource::Qr)
            .count();
        if qr_urls > 0 {
            signals.flag("qr_url");
            signals.count("qr_urls", qr_urls as u64);
        }
        if let Some(dlp) = &report.dlp {
            for (kind, count) in &dlp.counts {
                signals.count(&format!("dlp.{}", kind.as_str()), u64::from(*count));
            }
            if dlp.incomplete {
                signals.flag("dlp.incomplete");
            }
        }
        if let Some(marking) = &report.marking {
            signals.marking = marking.classification.map(|c| c.as_str().to_string());
            for (name, set) in [
                ("pspf.invalid", marking.invalid),
                ("pspf.mismatch", marking.mismatch),
                ("pspf.missing", marking.classification.is_none()),
            ] {
                if set {
                    signals.flag(name);
                }
            }
            for caveat in &marking.caveats {
                signals.flag("pspf.caveat");
                signals.flag(&format!("pspf.caveat.{}", caveat.to_ascii_lowercase()));
            }
            for access in &marking.access {
                signals.flag(&format!("pspf.access.{}", access.to_ascii_lowercase()));
            }
        }
        if !report.yara.is_empty() {
            signals.flag("yara");
            signals.count("yara", report.yara.len() as u64);
        }
        for tag in report.yara.iter().flat_map(|hit| &hit.tags) {
            signals.flag(&format!("yara.{tag}"));
        }
        if let Some(highest) = report.threat_intel.iter().map(|hit| hit.confidence).max() {
            signals.flag("threat_intel");
            signals.score("threat_intel", f64::from(highest));
            signals.count("threat_intel", report.threat_intel.len() as u64);
        }
        for hit in &report.threat_intel {
            signals.flag(&format!("threat_intel.{}", hit.target.as_str()));
            signals.flag(&format!("threat_intel.feed.{}", hit.source));
        }
        signals
    }

    pub fn flag(&mut self, name: &str) {
        self.flags.insert(name.to_string());
    }

    pub fn score(&mut self, name: &str, value: f64) {
        self.scores.insert(name.to_string(), value);
    }

    pub fn count(&mut self, name: &str, value: u64) {
        self.counts.insert(name.to_string(), value);
    }

    /// Result for one auth method, lower case. DKIM passes if any signature passes.
    pub fn auth_result(&self, method: &str) -> Vec<String> {
        let Some(auth) = &self.auth else {
            return vec!["none".into()];
        };
        let results: Vec<&str> = match method {
            "spf" => vec![&auth.spf.result],
            "dkim" if auth.dkim.is_empty() => vec!["none"],
            "dkim" => auth.dkim.iter().map(|r| r.result.as_str()).collect(),
            "dmarc" => vec![&auth.dmarc.result],
            "arc" => vec![&auth.arc.result],
            "dmarc_policy" if auth.dmarc_policy.is_empty() => vec!["none"],
            "dmarc_policy" => vec![&auth.dmarc_policy],
            _ => Vec::new(),
        };
        results.into_iter().map(str::to_ascii_lowercase).collect()
    }
}

fn part_flag(flag: PartFlag) -> &'static str {
    match flag {
        PartFlag::ExtMismatch => "ext_mismatch",
        PartFlag::Encrypted => "encrypted",
        PartFlag::HasMacro => "has_macro",
        PartFlag::HasOleObject => "has_ole_object",
        PartFlag::Executable => "executable",
        PartFlag::LimitExceeded => "limit_exceeded",
        PartFlag::HtmlSmuggling => "html_smuggling",
        PartFlag::QrCode => "qr_code",
        PartFlag::QrSkipped => "qr.skipped",
        PartFlag::Unscannable => "unscannable",
        PartFlag::Embedded => "embedded",
    }
}
