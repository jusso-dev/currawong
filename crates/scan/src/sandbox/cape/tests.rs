//! Against an in-process server that answers the way `web/apiv2/views.py`
//! does.
use super::*;
use axum::{
    body::Bytes,
    extract::{Request, State},
    response::{Html, IntoResponse},
    Router,
};
use currawong_core::config::ResidencyConfig;
use serde_json::json;
use std::{collections::HashMap, sync::Mutex};

type Seen = Arc<Mutex<Vec<(String, String, Bytes)>>>;
type Replies = Arc<HashMap<&'static str, (u16, String)>>;

async fn answer(
    State((replies, seen)): State<(Replies, Seen)>,
    request: Request,
) -> impl IntoResponse {
    let path = request.uri().path().to_string();
    let auth = request
        .headers()
        .get("authorization")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    let body = axum::body::to_bytes(request.into_body(), 1 << 20)
        .await
        .unwrap();
    seen.lock().unwrap().push((path.clone(), auth, body));
    let (status, text) = replies
        .get(path.as_str())
        .cloned()
        .unwrap_or((404, "nothing here".into()));
    let status = axum::http::StatusCode::from_u16(status).unwrap();
    (status, Html(text))
}

const CREATE: &str = "/apiv2/tasks/create/file/";
const STATUS: &str = "/apiv2/tasks/status/7/";
const REPORT: &str = "/apiv2/tasks/get/report/7/";

async fn cape(replies: &[(&'static str, u16, serde_json::Value)]) -> (CapeClient, Seen) {
    let replies: HashMap<_, _> = replies
        .iter()
        .map(|(path, status, body)| (*path, (*status, body.to_string())))
        .collect();
    serve(replies).await
}

async fn serve(replies: HashMap<&'static str, (u16, String)>) -> (CapeClient, Seen) {
    let seen = Seen::default();
    let app = Router::new()
        .fallback(answer)
        .with_state((Arc::new(replies), seen.clone()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let token = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(token.path(), "s3cret-token\n").unwrap();
    let cfg = SandboxConfig {
        url: format!("http://{addr}/"),
        token_file: Some(token.path().to_path_buf()),
        ..SandboxConfig::default()
    };
    (CapeClient::new(&cfg, guard()).unwrap(), seen)
}

fn guard() -> Arc<ResidencyGuard> {
    Arc::new(ResidencyGuard::from_config(&ResidencyConfig::default()).unwrap())
}

fn sample() -> Sample {
    Sample {
        name: "invoice.docm".into(),
        sha256: "aa".into(),
        bytes: b"PK\x03\x04 sample bytes".to_vec(),
    }
}

async fn result_of(report: serde_json::Value) -> Result<Option<SandboxVerdict>, SandboxError> {
    let status = json!({"error": false, "data": "reported", "has_errors": false});
    let (client, _) = cape(&[(STATUS, 200, status), (REPORT, 200, report)]).await;
    client.result(&TaskId("7".into())).await
}

#[tokio::test]
async fn sandbox_cape_submits_a_multipart_file_with_the_token() {
    // `error` is an empty list on success.
    let created = json!({
        "error": [], "errors": [],
        "data": {"task_ids": [7], "message": "Task ID 7 has been submitted"},
        "url": ["https://cape.example/submit/status/7/"],
    });
    let (client, seen) = cape(&[(CREATE, 200, created)]).await;
    assert_eq!(client.submit(sample()).await, Ok(TaskId("7".into())));
    let seen = seen.lock().unwrap();
    let (path, auth, body) = &seen[0];
    assert_eq!(path, CREATE);
    assert_eq!(auth, "Token s3cret-token");
    let body = String::from_utf8_lossy(body);
    assert!(
        body.contains("name=\"file\"; filename=\"invoice.docm\""),
        "{body}"
    );
    assert!(body.contains("PK\u{3}\u{4} sample bytes"), "{body}");
}

#[tokio::test]
async fn sandbox_cape_refusals_are_told_apart() {
    let refused = |text: &str| json!({"error": true, "error_value": text});
    let failed = |text: &str| Err(SandboxError::Failed(text.into()));
    let down = |text: &str| Err(SandboxError::Unavailable(text.into()));
    for (status, body, expected) in [
        (
            200,
            refused("Error adding task to database"),
            failed("Error adding task to database"),
        ),
        (
            200,
            refused("File Create API is Disabled"),
            down("File Create API is Disabled"),
        ),
        (429, json!({"detail": "throttled"}), Err(SandboxError::Busy)),
        (
            401,
            json!({"detail": "Invalid token."}),
            down("answered 401 Unauthorized"),
        ),
        (502, json!({}), down("answered 502 Bad Gateway")),
        (413, json!({}), failed("file is too large for the sandbox")),
        (
            200,
            json!({"error": [], "data": {"task_ids": []}}),
            failed("no task was created"),
        ),
    ] {
        let (client, _) = cape(&[(CREATE, status, body.clone())]).await;
        assert_eq!(client.submit(sample()).await, expected, "{status} {body}");
    }
}

#[tokio::test]
async fn sandbox_cape_waits_for_the_report() {
    for status in ["pending", "running", "distributed", "completed"] {
        let (client, seen) = cape(&[(STATUS, 200, json!({"error": false, "data": status}))]).await;
        assert_eq!(client.result(&TaskId("7".into())).await, Ok(None));
        assert_eq!(seen.lock().unwrap().len(), 1, "no report fetched yet");
    }
    for (status, body) in [
        (
            "failed_analysis",
            json!({"error": false, "data": "failed_analysis"}),
        ),
        (
            "missing",
            json!({"error": true, "error_value": "Task does not exist"}),
        ),
    ] {
        let (client, _) = cape(&[(STATUS, 200, body)]).await;
        let result = client.result(&TaskId("7".into())).await;
        assert!(matches!(result, Err(SandboxError::Failed(_))), "{status}");
    }
}

#[tokio::test]
async fn sandbox_cape_report_becomes_a_verdict() {
    // An executable: scored and named.
    let verdict = result_of(json!({
        "info": {"id": 7}, "malscore": 10.0, "malstatus": "Malicious",
        "detections": [{"family": "Emotet", "details": [{"Yara": "aa"}]}],
        "behavior": {"processes": [{"calls": [1, 2, 3]}]},
    }))
    .await
    .unwrap()
    .unwrap();
    assert!(verdict.malicious);
    assert_eq!(verdict.detail, "Emotet");

    // Documents have no malstatus, so the score decides.
    for (score, malicious) in [(0.0, false), (6.9, false), (7.0, true)] {
        let report = json!({"malscore": score, "malstatus": null});
        let verdict = result_of(report).await.unwrap().unwrap();
        assert_eq!(verdict.malicious, malicious, "{score}");
    }
    // Older versions name the family directly.
    let verdict = result_of(json!({"malscore": 2.0, "detections": "Formbook"}))
        .await
        .unwrap()
        .unwrap();
    assert!(verdict.malicious);
}

/// Neither a sample that never ran nor a report we cannot read is clean.
#[tokio::test]
async fn sandbox_cape_never_reads_a_broken_report_as_clean() {
    for report in [
        json!({"malscore": 0.0, "malstatus": "Failed"}),
        json!({"info": {"id": 7}}),
        json!({"error": true, "error_value": "Reports directory does not exist"}),
    ] {
        let result = result_of(report.clone()).await;
        assert!(matches!(result, Err(SandboxError::Failed(_))), "{report}");
    }
    let replies = HashMap::from([
        (
            STATUS,
            (200, json!({"error": false, "data": "reported"}).to_string()),
        ),
        (
            REPORT,
            (200, "<html>You don't have permissions</html>".into()),
        ),
    ]);
    let (client, _) = serve(replies).await;
    let err = client.result(&TaskId("7".into())).await.unwrap_err();
    assert!(
        matches!(&err, SandboxError::Unavailable(text) if text.contains("download reports")),
        "{err}"
    );
}

#[tokio::test]
async fn sandbox_cape_refuses_a_foreign_url_and_an_empty_token() {
    let foreign = SandboxConfig {
        url: "https://cape.example.com".into(),
        ..SandboxConfig::default()
    };
    let err = CapeClient::new(&foreign, guard()).err().unwrap();
    assert!(err.contains("Australia"), "{err}");
    let token = tempfile::NamedTempFile::new().unwrap();
    let blank = SandboxConfig {
        url: "https://10.0.0.5".into(),
        token_file: Some(token.path().to_path_buf()),
        ..SandboxConfig::default()
    };
    assert!(CapeClient::new(&blank, guard())
        .err()
        .unwrap()
        .contains("empty"));
}
