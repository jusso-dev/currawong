//! Optional language model second opinion on suspected business email
//! compromise (#32).
//!
//! The model is given a redacted extract of a message our own rules already
//! find suspicious, and its answer can only add to the BEC score. The message
//! is untrusted input to the model, so nothing it says can lower a score or
//! release mail: the worst an attacker who controls the answer can do is what
//! happens with the classifier off.
mod openai_compat;
mod redact;

pub use openai_compat::OpenAiCompat;

use crate::endpoint::clean_text;
use async_trait::async_trait;
use currawong_core::{config::LlmConfig, BecReason, ScanReport, SANDBOX_PENDING};
use serde::{Deserialize, Serialize};

/// Requests by `outcome`: `raised`, `unchanged` or `failed`.
pub const LLM_REQUESTS_TOTAL: &str = "currawong_llm_requests_total";

/// Body text sent, counted after redaction.
pub const MAX_BODY_CHARS: usize = 2000;
const MAX_HEADER_CHARS: usize = 300;
const MAX_RATIONALE_CHARS: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Label {
    Bec,
    Phishing,
    Spam,
    Legitimate,
}

impl Label {
    pub const ALL: [Self; 4] = [Self::Bec, Self::Phishing, Self::Spam, Self::Legitimate];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bec => "bec",
            Self::Phishing => "phishing",
            Self::Spam => "spam",
            Self::Legitimate => "legitimate",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ClassifierVerdict {
    pub label: Label,
    /// 0 to 1.
    pub confidence: f64,
    /// Written by the model about untrusted text: show it, never act on it.
    pub rationale: String,
}

/// The parts of a message the model may see, as they arrived.
#[derive(Debug, Clone, Default)]
pub struct Extract<'a> {
    pub from: &'a str,
    pub reply_to: &'a str,
    pub subject: &'a str,
    pub body: &'a str,
    /// The body was cut before it was read, perhaps inside a number.
    pub cut: bool,
}

/// What is sent. The only way to make one is [`ClassifierInput::redacted`],
/// so an unredacted message cannot reach a [`Classifier`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ClassifierInput {
    from: String,
    reply_to: String,
    subject: String,
    authentication: String,
    signals: Vec<&'static str>,
    body: String,
}

impl ClassifierInput {
    /// Redacts whole fields before cutting them, so an identifier across the
    /// cut cannot leave half of itself behind.
    pub fn redacted(extract: &Extract<'_>, report: &ScanReport) -> Self {
        let cut = |text: &str, max: usize| redact::redact(text).chars().take(max).collect();
        // What is left of a number at the cut may be too short to recognise.
        let body = if extract.cut {
            extract.body.trim_end_matches(|c: char| !c.is_alphabetic())
        } else {
            extract.body
        };
        let authentication = report.auth.as_ref().map_or_else(String::new, |auth| {
            let dkim = if auth.dkim.iter().any(|d| d.result == "pass") {
                "pass"
            } else {
                auth.dkim.first().map_or("none", |d| d.result.as_str())
            };
            format!(
                "spf={} dkim={dkim} dmarc={}",
                auth.spf.result, auth.dmarc.result
            )
        });
        Self {
            from: cut(extract.from, MAX_HEADER_CHARS),
            reply_to: cut(extract.reply_to, MAX_HEADER_CHARS),
            subject: cut(extract.subject, MAX_HEADER_CHARS),
            authentication: cut(&authentication, MAX_HEADER_CHARS),
            signals: report
                .bec
                .iter()
                .flat_map(|bec| bec.reasons.iter().map(|reason| reason.as_str()))
                .collect(),
            body: cut(body, MAX_BODY_CHARS),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClassifierError {
    #[error("{0}")]
    Request(String),
    #[error("answered HTTP {0}")]
    Status(u16),
    #[error("declined to answer")]
    Refused,
    #[error("unusable answer: {0}")]
    Answer(String),
}

#[async_trait]
pub trait Classifier: Send + Sync {
    async fn classify(&self, input: &ClassifierInput)
        -> Result<ClassifierVerdict, ClassifierError>;
}

/// When to ask the model and what its answer is worth.
pub struct Reviewer {
    cfg: LlmConfig,
    classifier: Box<dyn Classifier>,
}

impl Reviewer {
    pub fn new(cfg: LlmConfig, classifier: Box<dyn Classifier>) -> Self {
        metrics::describe_counter!(
            LLM_REQUESTS_TOTAL,
            "Suspected BEC messages sent to the language model, by outcome"
        );
        for outcome in ["raised", "unchanged", "failed"] {
            metrics::counter!(LLM_REQUESTS_TOTAL, "outcome" => outcome).increment(0);
        }
        Self { cfg, classifier }
    }

    /// Only suspicious inbound mail whose verdict the answer could still
    /// change. `bec` is only scored for inbound mail. Malware is quarantined
    /// regardless, and a deferred message is scored again on its next scan.
    pub fn wants(&self, report: &ScanReport) -> bool {
        let suspicious = report
            .bec
            .as_ref()
            .is_some_and(|bec| bec.score >= self.cfg.min_score && bec.score < 1.0);
        let settled = report.malware
            || report.defer
            || report.flags.iter().any(|flag| flag == SANDBOX_PENDING);
        suspicious && !settled
    }

    /// Ask the model and add `llm.weight` to the BEC score when it is
    /// confident the message is BEC. Any other answer, and any failure,
    /// leaves the score as it was. A note says which.
    pub async fn review(&self, input: &ClassifierInput, report: &mut ScanReport) {
        let answer = self.classifier.classify(input).await;
        let Some(bec) = report.bec.as_mut() else {
            return;
        };
        let verdict = match answer {
            Ok(verdict) => verdict,
            Err(err) => {
                metrics::counter!(LLM_REQUESTS_TOTAL, "outcome" => "failed").increment(1);
                tracing::warn!(%err, "language model gave no usable answer");
                report.notes.push(format!(
                    "language model ignored, BEC score unchanged: {}",
                    clean_text(&err.to_string(), 200)
                ));
                return;
            }
        };
        let raise = verdict.label == Label::Bec && verdict.confidence >= self.cfg.min_confidence;
        let effect = if raise {
            bec.score = (bec.score + self.cfg.weight.max(0.0)).min(1.0);
            bec.reasons.push(BecReason::LanguageModel);
            bec.explanation.push(format!(
                "language model: business email compromise, confidence {:.2}",
                verdict.confidence
            ));
            metrics::counter!(LLM_REQUESTS_TOTAL, "outcome" => "raised").increment(1);
            format!("BEC score raised by {:.2}", self.cfg.weight)
        } else {
            metrics::counter!(LLM_REQUESTS_TOTAL, "outcome" => "unchanged").increment(1);
            "BEC score unchanged".to_string()
        };
        report.notes.push(format!(
            "language model: {} ({:.2}), {effect}: {}",
            verdict.label.as_str(),
            verdict.confidence,
            clean_text(&redact::redact(&verdict.rationale), MAX_RATIONALE_CHARS)
        ));
    }
}

#[cfg(test)]
mod tests;
