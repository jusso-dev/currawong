//! The optional language model second opinion on suspected BEC: `[llm]` in
//! the configuration.
use crate::Pipeline;
use currawong_classify::message::MessageView;
use currawong_core::{config::Config, ResidencyGuard, ScanReport};
use currawong_scan::llm::{ClassifierInput, Extract, OpenAiCompat, Reviewer};
use std::sync::Arc;

/// Give `pipeline` the configured model. Does nothing when it is off.
pub fn attach_llm(
    pipeline: Pipeline,
    cfg: &Config,
    guard: &Arc<ResidencyGuard>,
) -> Result<Pipeline, String> {
    if !cfg.llm.enabled {
        return Ok(pipeline);
    }
    let client = OpenAiCompat::new(&cfg.llm, Arc::clone(guard))?;
    tracing::info!(url = %cfg.llm.url, model = %cfg.llm.model, "language model enabled for BEC");
    Ok(pipeline.with_llm(Reviewer::new(cfg.llm.clone(), Box::new(client))))
}

/// Ask the model about `raw` when its BEC score calls for it. Runs after
/// classification and before the policy decision, so policy sees the raised
/// score.
pub(crate) async fn review(reviewer: &Reviewer, raw: Vec<u8>, report: &mut ScanReport) {
    if !reviewer.wants(report) {
        return;
    }
    let seen = report.clone();
    // Parsing and redaction are CPU work.
    let input = tokio::task::spawn_blocking(move || {
        let view = MessageView::parse(&raw);
        let first = |name: &str| view.header(name).next().unwrap_or_default().to_string();
        ClassifierInput::redacted(
            &Extract {
                from: &first("From"),
                reply_to: &first("Reply-To"),
                subject: &first("Subject"),
                body: &view.body,
                cut: view.truncated,
            },
            &seen,
        )
    })
    .await;
    match input {
        Ok(input) => reviewer.review(&input, report).await,
        Err(err) => report
            .notes
            .push(format!("language model not asked: {err}")),
    }
}
