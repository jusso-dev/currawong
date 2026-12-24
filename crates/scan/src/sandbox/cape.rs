//! CAPE v2 REST client.
//!
//! Written against `web/apiv2/views.py` in kevoreilly/CAPEv2 (December 2026),
//! because the published API page describes the retired `api.py`. Points that
//! are easy to get wrong:
//!
//! - A refused call is HTTP 200 with `"error": true`. A successful submission
//!   has `"error": []`, so only `true` means failure.
//! - The JSON report is the bare `report.json`, with no envelope. A token
//!   whose user may not download reports gets an HTML page with status 200.
//! - `malstatus` is set for executables and URLs only. `Failed` means the
//!   sample never ran, which is not a clean result.
//! - The default rate limits are low (`conf/api.conf`: two submissions and
//!   six reports a minute).
use super::{Sample, Sandbox, SandboxError, SandboxVerdict, TaskId};
use crate::endpoint::{clean_text, error_chain, read_body, Credential, Endpoint};
use currawong_core::{config::SandboxConfig, ResidencyGuard};
use reqwest::{multipart, Method, Response, StatusCode};
use serde::Deserialize;
use std::{
    io::{Seek, Write},
    sync::Arc,
    time::Duration,
};

const TIMEOUT: Duration = Duration::from_secs(60);
/// Reports run to hundreds of megabytes.
const REPORT_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_REPLY_BYTES: usize = 1024 * 1024;
const MAX_REPORT_BYTES: u64 = 1024 * 1024 * 1024;

pub struct CapeClient {
    endpoint: Endpoint,
    malicious_score: f64,
}

impl CapeClient {
    /// Fails when the URL is outside the residency rules or the token or CA
    /// file cannot be used.
    pub fn new(cfg: &SandboxConfig, guard: Arc<ResidencyGuard>) -> Result<Self, String> {
        let credential = Credential {
            scheme: "Token",
            file: cfg.token_file.as_deref(),
        };
        let endpoint = Endpoint::new(guard, &cfg.url, credential, cfg.ca_file.as_deref(), TIMEOUT)
            .map_err(|err| format!("sandbox: {err}"))?;
        Ok(Self {
            endpoint,
            malicious_score: cfg.malicious_score,
        })
    }

    fn request(&self, method: Method, path: &str) -> Result<reqwest::RequestBuilder, SandboxError> {
        self.endpoint
            .request(method, path)
            .map_err(SandboxError::Unavailable)
    }
}

/// `error` is `true`, `false` or, on a successful submission, a list.
#[derive(Debug, Deserialize)]
struct Reply<T> {
    #[serde(default)]
    error: serde_json::Value,
    #[serde(default)]
    error_value: serde_json::Value,
    data: Option<T>,
}

#[derive(Debug, Deserialize)]
struct Submitted {
    #[serde(default)]
    task_ids: Vec<u64>,
}

/// The few fields read from a report. Serde skips the rest as it streams.
#[derive(Debug, Deserialize)]
struct Report {
    malscore: Option<f64>,
    malstatus: Option<String>,
    /// `[{"family": ...}]`, or just the family in older versions.
    #[serde(default)]
    detections: serde_json::Value,
    error: Option<serde_json::Value>,
    error_value: Option<serde_json::Value>,
}

#[async_trait::async_trait]
impl Sandbox for CapeClient {
    async fn submit(&self, sample: Sample) -> Result<TaskId, SandboxError> {
        let file = multipart::Part::bytes(sample.bytes).file_name(sample.name);
        let response = self
            .request(Method::POST, "/apiv2/tasks/create/file/")?
            .multipart(multipart::Form::new().part("file", file))
            .send()
            .await
            .map_err(unreachable)?;
        if response.status() == StatusCode::PAYLOAD_TOO_LARGE {
            return Err(SandboxError::Failed(
                "file is too large for the sandbox".into(),
            ));
        }
        let submitted: Submitted = reply(response).await?;
        match submitted.task_ids.first() {
            Some(id) => Ok(TaskId(id.to_string())),
            None => Err(SandboxError::Failed("no task was created".into())),
        }
    }

    async fn result(&self, TaskId(id): &TaskId) -> Result<Option<SandboxVerdict>, SandboxError> {
        let status = self
            .request(Method::GET, &format!("/apiv2/tasks/status/{id}/"))?
            .send()
            .await
            .map_err(unreachable)?;
        let status: String = reply(status).await?;
        match status.as_str() {
            "reported" => {}
            "banned" | "recovered" | "failed_analysis" | "failed_processing"
            | "failed_reporting" => {
                return Err(SandboxError::Failed(format!("task {id} is {status}")))
            }
            // pending, running, distributed, completed (not yet processed).
            _ => return Ok(None),
        }
        let response = self
            .request(Method::GET, &format!("/apiv2/tasks/get/report/{id}/"))?
            .timeout(REPORT_TIMEOUT)
            .send()
            .await
            .map_err(unreachable)?;
        let report = read_report(check_status(response)?).await?;
        self.verdict(id, report).map(Some)
    }
}

impl CapeClient {
    fn verdict(&self, id: &str, report: Report) -> Result<SandboxVerdict, SandboxError> {
        if report.error == Some(true.into()) {
            return Err(refused(&report.error_value.unwrap_or_default()));
        }
        let family = family(&report.detections);
        let status = report.malstatus.unwrap_or_default();
        let score = match report.malscore {
            Some(score) if score.is_finite() => score,
            _ if family.is_some() => 10.0,
            _ => {
                return Err(SandboxError::Failed(format!(
                    "report of task {id} has no malscore"
                )))
            }
        };
        if let Some(family) = family {
            return Ok(SandboxVerdict {
                malicious: true,
                score,
                detail: family,
            });
        }
        if status == "Failed" {
            return Err(SandboxError::Failed(format!(
                "the sample of task {id} did not run"
            )));
        }
        Ok(SandboxVerdict {
            malicious: score >= self.malicious_score,
            score,
            detail: format!("malscore {score:.1} (task {id})"),
        })
    }
}

fn unreachable(err: reqwest::Error) -> SandboxError {
    SandboxError::Unavailable(error_chain(&err))
}

fn check_status(response: Response) -> Result<Response, SandboxError> {
    match response.status() {
        status if status.is_success() => Ok(response),
        StatusCode::TOO_MANY_REQUESTS => Err(SandboxError::Busy),
        // Includes a refused token: every file would meet the same answer.
        status => Err(SandboxError::Unavailable(format!("answered {status}"))),
    }
}

/// The `data` of an enveloped reply.
async fn reply<T: serde::de::DeserializeOwned>(response: Response) -> Result<T, SandboxError> {
    let body = read_body(check_status(response)?, MAX_REPLY_BYTES)
        .await
        .map_err(SandboxError::Unavailable)?;
    let reply: Reply<T> = serde_json::from_slice(&body)
        .map_err(|err| SandboxError::Unavailable(format!("unexpected reply: {err}")))?;
    if reply.error == serde_json::Value::Bool(true) {
        return Err(refused(&reply.error_value));
    }
    reply
        .data
        .ok_or_else(|| SandboxError::Unavailable("reply has no data".into()))
}

fn refused(reason: &serde_json::Value) -> SandboxError {
    let reason = match reason {
        serde_json::Value::String(text) => clean_text(text, 200),
        serde_json::Value::Null => "no reason given".into(),
        other => clean_text(&other.to_string(), 200),
    };
    // The administrator switched the API off: not this file's fault.
    if reason.to_ascii_lowercase().contains("disabled") {
        SandboxError::Unavailable(reason)
    } else {
        SandboxError::Failed(reason)
    }
}

/// The first malware family CAPE recognised.
fn family(detections: &serde_json::Value) -> Option<String> {
    let names: Vec<&str> = match detections {
        serde_json::Value::String(name) => vec![name],
        serde_json::Value::Array(found) => found
            .iter()
            .filter_map(|entry| entry.get("family")?.as_str())
            .collect(),
        _ => Vec::new(),
    };
    names
        .into_iter()
        .map(|name| clean_text(name, 80))
        .find(|name| !name.is_empty())
}

/// Through a temporary file, so a huge report never sits in memory.
async fn read_report(mut response: Response) -> Result<Report, SandboxError> {
    let failed = |err: std::io::Error| SandboxError::Unavailable(format!("report: {err}"));
    let mut file = tempfile::tempfile().map_err(failed)?;
    let mut size = 0u64;
    while let Some(chunk) = response.chunk().await.map_err(unreachable)? {
        size += chunk.len() as u64;
        if size > MAX_REPORT_BYTES {
            return Err(SandboxError::Failed("report is over 1 GiB".into()));
        }
        file.write_all(&chunk).map_err(failed)?;
    }
    tokio::task::spawn_blocking(move || {
        file.rewind()?;
        serde_json::from_reader(std::io::BufReader::new(file)).map_err(std::io::Error::from)
    })
    .await
    .map_err(|err| SandboxError::Unavailable(err.to_string()))?
    .map_err(|err| {
        SandboxError::Unavailable(format!(
            "report is not JSON (may the token's user download reports?): {err}"
        ))
    })
}

#[cfg(test)]
mod tests;
