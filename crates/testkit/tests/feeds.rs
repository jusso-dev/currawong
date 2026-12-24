//! Threat feeds through a real gateway: downloaded over HTTP from loopback,
//! matched against mail sent over SMTP, decided by the default policy pack.
use axum::{routing::get, Router};
use currawong_core::config::{Config, FeedConfig, FeedKind};
use currawong_scan::urls::{Reputation, UrlReputation};
use currawong_smtp::checks::{CheckResult, CheckStack, ConnCtx};
use currawong_store::{MessageQuery, Scope};
use currawong_testkit::{send_eml, spawn_gateway, TestGateway};
use std::path::Path;

/// `testdata/fixtures/small.zip` and the `readme.txt` in it.
const ZIP: &[u8] = include_bytes!("../../../testdata/fixtures/small.zip");
const MEMBER_SHA256: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

async fn publish(list: &'static str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route("/list", get(move || async move { list }));
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("http://{addr}/list")
}

fn feed(name: &str, url: &str) -> FeedConfig {
    FeedConfig {
        name: name.into(),
        kind: FeedKind::Plain,
        url: url.into(),
        ..FeedConfig::default()
    }
}

/// A gateway that has imported `list`.
async fn gateway(list: &'static str, change: impl FnOnce(&mut Config)) -> TestGateway {
    let url = publish(list).await;
    let gateway = spawn_gateway(|cfg| {
        cfg.feeds = vec![feed("blocklist", &url)];
        change(cfg);
    })
    .await;
    let intel = gateway.threat_intel.as_ref().unwrap();
    intel.import("blocklist").await.unwrap().unwrap();
    assert!(intel.import("other").await.is_none());
    gateway
}

fn link(url: &str) -> Vec<u8> {
    format!(
        "From: a@outside.test\r\nTo: sam@example.test\r\nSubject: hi\r\n\
         Message-ID: <1@outside.test>\r\n\r\nSee {url}.\r\n"
    )
    .into_bytes()
}

/// The verdict and reason the message log has for `eml`.
async fn verdict(gateway: &TestGateway, eml: &[u8]) -> (String, String) {
    let reply = send_eml(gateway.addr, "a@outside.test", &["sam@example.test"], eml).await;
    assert!(reply.accepted(), "{reply:?}");
    gateway.run_pipeline().await.unwrap();
    let mut rows = gateway
        .state
        .messages
        .list(&Scope::All, &MessageQuery::default())
        .unwrap();
    rows.sort_by(|a, b| a.id.cmp(&b.id));
    let row = rows.pop().unwrap();
    (row.verdict, row.reason)
}

#[tokio::test]
async fn feeds_quarantine_mail_with_a_listed_link() {
    let gateway = gateway("evil.example\nhttps://files.example/drop\n", |_| {}).await;
    for url in ["https://login.evil.example/x", "http://files.example/drop"] {
        let (verdict, reason) = verdict(&gateway, &link(url)).await;
        assert_eq!(verdict, "quarantine", "{url}");
        assert!(reason.contains("threat-intel-url"), "{reason}");
    }
    let (verdict, _) = verdict(&gateway, &link("https://files.example/other")).await;
    assert_eq!(verdict, "deliver");
}

#[tokio::test]
async fn feeds_quarantine_mail_with_a_listed_file_in_an_archive() {
    let gateway = gateway(MEMBER_SHA256, |_| {}).await;
    let zip = ZIP.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>();
    // Quoted-printable spells out every byte, so no encoder is needed.
    let body: Vec<String> = zip
        .chunks(20)
        .map(|line| line.iter().map(|hex| format!("={hex}")).collect())
        .collect();
    let eml = format!(
        "From: a@outside.test\r\nTo: sam@example.test\r\nSubject: files\r\n\
         Message-ID: <2@outside.test>\r\nMIME-Version: 1.0\r\n\
         Content-Type: application/zip; name=small.zip\r\n\
         Content-Disposition: attachment; filename=small.zip\r\n\
         Content-Transfer-Encoding: quoted-printable\r\n\r\n{}\r\n",
        body.join("=\r\n")
    );
    let (verdict, reason) = verdict(&gateway, eml.as_bytes()).await;
    assert_eq!(verdict, "quarantine");
    assert!(reason.contains("threat-intel-attachment"), "{reason}");
}

fn blocklist(dir: &Path, text: &str) -> std::path::PathBuf {
    let path = dir.join("blocklist.txt");
    std::fs::write(&path, text).unwrap();
    path
}

#[tokio::test]
async fn feeds_give_way_to_the_operators_allow_line() {
    let dir = tempfile::tempdir().unwrap();
    let path = blocklist(dir.path(), "allow partner.example\nlocal.example\n");
    let gateway = gateway("partner.example\nevil.example\n", |cfg| {
        cfg.url_rewrite.blocklist = Some(path);
    })
    .await;
    let (sent, _) = verdict(&gateway, &link("https://www.partner.example/a")).await;
    assert_eq!(sent, "deliver");

    // The same at click time, where the local block list works as before.
    let intel = gateway.threat_intel.as_ref().unwrap();
    for (url, blocked) in [
        ("https://www.partner.example/a", false),
        ("https://evil.example/a", true),
        ("https://local.example/a", true),
        ("https://good.example/a", false),
    ] {
        let reputation = intel.check(url).await;
        assert_eq!(
            matches!(reputation, Reputation::Blocked { .. }),
            blocked,
            "{url}"
        );
        // The page is shown to whoever clicks: it does not name the feed.
        assert!(!format!("{reputation:?}").contains("blocklist"));
    }
}

#[tokio::test]
async fn feeds_refuse_listed_addresses_only_when_confident() {
    let url = publish("203.0.113.9\n").await;
    let gateway = spawn_gateway(|cfg| {
        cfg.feeds = vec![
            FeedConfig {
                confidence: 79,
                ..feed("unsure", &url)
            },
            FeedConfig {
                confidence: 80,
                ..feed("sure", &url)
            },
        ];
    })
    .await;
    let intel = gateway.threat_intel.clone().unwrap();
    let checks = CheckStack::disabled().with_check(intel.clone());
    let connect = |ip: &str| {
        let ctx = ConnCtx {
            ip: ip.parse().unwrap(),
            helo: String::new(),
        };
        let checks = &checks;
        async move { checks.on_connect(&ctx).await }
    };
    intel.import("unsure").await.unwrap().unwrap();
    assert_eq!(connect("203.0.113.9").await, CheckResult::Pass);
    intel.import("sure").await.unwrap().unwrap();
    let CheckResult::Reject(reply) = connect("203.0.113.9").await else {
        panic!("not refused");
    };
    assert!(reply.starts_with("554 5.7.1 203.0.113.9 "), "{reply}");
    // The sender is not told which feed knows about it.
    assert!(!reply.contains("sure"), "{reply}");
    assert_eq!(connect("203.0.113.10").await, CheckResult::Pass);
}
