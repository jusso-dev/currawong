//! The only test in this file, because it changes the process's environment.
use currawong_core::{
    config::{BlobStoreConfig, ResidencyConfig},
    ResidencyGuard,
};
use currawong_quarantine::{BlobStore, S3BlobStore};
use std::{sync::Arc, time::Duration};
use tokio::net::TcpListener;

/// A held message goes to the address that the residency guard has checked.
#[tokio::test]
async fn held_messages_ignore_a_proxy_from_the_environment() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    // By name, as the store resolves it: that may be ::1 or 127.0.0.1.
    let storage = TcpListener::bind("localhost:0").await.unwrap();
    let address = format!("http://{}", proxy.local_addr().unwrap());
    for name in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        std::env::set_var(name, &address);
    }
    for name in ["NO_PROXY", "no_proxy"] {
        std::env::remove_var(name);
    }
    std::env::set_var("AWS_ACCESS_KEY_ID", "test");
    std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
    let guard = Arc::new(ResidencyGuard::from_config(&ResidencyConfig::default()).unwrap());
    let cfg = BlobStoreConfig {
        kind: "s3".into(),
        endpoint: format!("https://localhost:{}", storage.local_addr().unwrap().port()),
        bucket: "held".into(),
        region: "ap-southeast-2".into(),
    };
    let store = S3BlobStore::new(guard, &cfg).unwrap();
    // Nothing speaks TLS here: who gets the connection is all that matters.
    tokio::select! {
        _ = storage.accept() => {}
        _ = proxy.accept() => panic!("the message went to the proxy"),
        done = store.put("01ARZ3NDEKTSV4RRFFQ69G5FAV", b"held") => panic!("{done:?}"),
        _ = tokio::time::sleep(Duration::from_secs(20)) => panic!("no connection"),
    }
}
