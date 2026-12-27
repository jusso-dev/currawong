//! The only test in this file, because it changes the process's environment.
use currawong_smtp::delivery::outbound_tls::OutboundTls;
use std::time::Duration;

/// A policy or report host may only be a public address. With a proxy the
/// gateway would not see the address at all.
#[tokio::test]
async fn policy_and_report_requests_ignore_a_proxy_from_the_environment() {
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", proxy.local_addr().unwrap());
    for name in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        std::env::set_var(name, &address);
    }
    for name in ["NO_PROXY", "no_proxy"] {
        std::env::remove_var(name);
    }
    let client = OutboundTls::webpki().http_client(false).unwrap();
    let sent = client
        .get("https://localhost/.well-known/mta-sts.txt")
        .send();
    tokio::select! {
        result = sent => assert!(result.is_err(), "localhost is not a public address"),
        _ = proxy.accept() => panic!("the request went to the proxy"),
        _ = tokio::time::sleep(Duration::from_secs(20)) => panic!("no answer"),
    }
}
