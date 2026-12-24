//! Chat completions client for OpenAI-compatible servers: vLLM, Ollama and
//! gateways in front of Bedrock.
use super::{Classifier, ClassifierError, ClassifierInput, ClassifierVerdict, Label};
use crate::endpoint::{error_chain, read_body, Credential, Endpoint};
use async_trait::async_trait;
use currawong_core::{config::LlmConfig, ResidencyGuard};
use reqwest::{header::CONTENT_TYPE, Method};
use serde::Deserialize;
use serde_json::json;
use std::{sync::Arc, time::Duration};

const PROMPT: &str = include_str!("../../../../rules/llm/bec-prompt.md");
const MAX_REPLY_BYTES: usize = 64 * 1024;
const MAX_ANSWER_TOKENS: u32 = 400;

pub struct OpenAiCompat {
    endpoint: Endpoint,
    model: String,
}

impl OpenAiCompat {
    /// Fails when the URL is outside the residency rules or the key or CA
    /// file cannot be used.
    pub fn new(cfg: &LlmConfig, guard: Arc<ResidencyGuard>) -> Result<Self, String> {
        let credential = Credential {
            scheme: "Bearer",
            file: cfg.api_key_file.as_deref(),
        };
        let timeout = Duration::from_secs(cfg.timeout_secs);
        let endpoint = Endpoint::new(guard, &cfg.url, credential, cfg.ca_file.as_deref(), timeout)
            .map_err(|err| format!("llm: {err}"))?;
        Ok(Self {
            endpoint,
            model: cfg.model.clone(),
        })
    }

    /// The email is JSON, so its text cannot break out of a string, between
    /// markers with a code the sender could not have known.
    fn body(&self, input: &ClassifierInput) -> serde_json::Value {
        let boundary = format!("{:032x}", rand::random::<u128>());
        let email = serde_json::to_string(input).unwrap_or_default();
        json!({
            "model": self.model,
            "messages": [
                { "role": "system", "content": PROMPT.replace("{boundary}", &boundary) },
                {
                    "role": "user",
                    "content": format!("BEGIN EMAIL {boundary}\n{email}\nEND EMAIL {boundary}"),
                },
            ],
            "temperature": 0,
            "max_tokens": MAX_ANSWER_TOKENS,
            "stream": false,
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "bec_verdict",
                    "strict": true,
                    "schema": {
                        "type": "object",
                        "properties": {
                            "label": { "type": "string", "enum": Label::ALL },
                            "confidence": { "type": "number" },
                            "rationale": { "type": "string" },
                        },
                        "required": ["label", "confidence", "rationale"],
                        "additionalProperties": false,
                    },
                },
            },
        })
    }
}

#[derive(Deserialize)]
struct Completion {
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    message: Message,
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
struct Message {
    content: Option<String>,
    refusal: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    label: Label,
    confidence: f64,
    rationale: String,
}

#[async_trait]
impl Classifier for OpenAiCompat {
    async fn classify(
        &self,
        input: &ClassifierInput,
    ) -> Result<ClassifierVerdict, ClassifierError> {
        let response = self
            .endpoint
            .request(Method::POST, "/chat/completions")
            .map_err(ClassifierError::Request)?
            .header(CONTENT_TYPE, "application/json")
            .body(self.body(input).to_string())
            .send()
            .await
            .map_err(|err| {
                ClassifierError::Request(if err.is_timeout() {
                    "timed out".into()
                } else {
                    error_chain(&err)
                })
            })?;
        if !response.status().is_success() {
            return Err(ClassifierError::Status(response.status().as_u16()));
        }
        let body = read_body(response, MAX_REPLY_BYTES)
            .await
            .map_err(ClassifierError::Request)?;
        parse(&body)
    }
}

/// Never quotes the answer in an error: it may echo the message.
fn parse(body: &[u8]) -> Result<ClassifierVerdict, ClassifierError> {
    let bad = |what: &str| ClassifierError::Answer(what.into());
    let completion: Completion =
        serde_json::from_slice(body).map_err(|_| bad("not a chat completion"))?;
    let choice = completion
        .choices
        .into_iter()
        .next()
        .ok_or_else(|| bad("no choices"))?;
    if choice.message.refusal.is_some_and(|text| !text.is_empty())
        || choice.finish_reason.as_deref() == Some("content_filter")
    {
        return Err(ClassifierError::Refused);
    }
    if choice.finish_reason.as_deref() == Some("length") {
        return Err(bad("cut off"));
    }
    let content = choice.message.content.ok_or_else(|| bad("empty"))?;
    let answer: Answer =
        serde_json::from_str(&content).map_err(|_| bad("does not match the schema"))?;
    if !(0.0..=1.0).contains(&answer.confidence) {
        return Err(bad("confidence is not between 0 and 1"));
    }
    Ok(ClassifierVerdict {
        label: answer.label,
        confidence: answer.confidence,
        rationale: answer.rationale,
    })
}

#[cfg(test)]
mod tests;
