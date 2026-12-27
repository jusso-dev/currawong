//! End to end: the real `currawongd` passes mail on as soon as it has it. The
//! timer for retries is set to an hour here, so only the arrival can do it.
#![cfg(unix)]
mod gateway;

use gateway::{gateway, send};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

async fn post(smtp: SocketAddr, subject: &str) {
    let message = format!("Subject: {subject}\r\n\r\nhello\r\n");
    let reply = send(smtp, message.as_bytes()).await.expect("a reply");
    assert!(reply.starts_with("250"), "{reply}");
}

fn has_subject(message: &[u8], subject: &str) -> bool {
    String::from_utf8_lossy(message).contains(&format!("Subject: {subject}"))
}

#[tokio::test]
async fn new_mail_does_not_wait_for_the_retry_timer() {
    let mut gateway = gateway("enabled = false", 3600).await;
    // The second comes after the pass that every start begins with.
    for subject in ["first", "second", "third"] {
        post(gateway.smtp, subject).await;
        let message = gateway.next().await;
        assert!(has_subject(&message, subject), "{subject}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// A clamd that finds nothing, and takes its time over a message with "slow"
/// in it.
async fn clamd(at: &str) -> SocketAddr {
    let listener = TcpListener::bind(at).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut command = [0u8; 9];
                stream.read_exact(&mut command).await.unwrap();
                if &command == b"zVERSION\0" {
                    let _ = stream.write_all(b"ClamAV 1.4.1\0").await;
                    return;
                }
                // zINSTREAM\0, then chunks with their length, then a zero.
                let mut text = Vec::new();
                stream.read_u8().await.unwrap();
                while let Ok(length @ 1..) = stream.read_u32().await {
                    let mut chunk = vec![0u8; length as usize];
                    stream.read_exact(&mut chunk).await.unwrap();
                    text.extend(chunk);
                }
                if text.windows(4).any(|word| word == b"slow") {
                    tokio::time::sleep(Duration::from_secs(12)).await;
                }
                let _ = stream.write_all(b"stream: OK\0").await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn mail_that_takes_long_to_scan_holds_up_nobody_elses() {
    let worker = currawong_scan::pool::worker_binary_from_exe()
        .expect("parser worker binary: run cargo build -p currawong-parser-worker");
    let scanner = format!(
        "worker_binary = \"{}\"\nclamd = {{ address = \"tcp:{}\", required = true }}",
        worker.display(),
        clamd("127.0.0.1:0").await
    );
    let mut gateway = gateway(&scanner, 3600).await;
    // Six at once, with two parser workers.
    for n in 0..6 {
        post(gateway.smtp, &format!("slow-{n}")).await;
    }
    // They have to be in clamd's hands by now, or this would show nothing.
    tokio::time::sleep(Duration::from_secs(2)).await;
    post(gateway.smtp, "quick").await;
    let first = gateway.next().await;
    assert!(has_subject(&first, "quick"));
    for _ in 0..6 {
        assert!(has_subject(&gateway.next().await, "slow-"));
    }
}

/// Nobody has to do anything after clamd was restarted, and nobody waits long.
#[tokio::test]
async fn mail_goes_on_soon_after_clamd_comes_back() {
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = free.local_addr().unwrap().to_string();
    drop(free);
    let worker = currawong_scan::pool::worker_binary_from_exe().unwrap();
    let scanner = format!(
        "worker_binary = \"{}\"\nclamd = {{ address = \"tcp:{address}\", required = true }}",
        worker.display(),
    );
    let mut gateway = gateway(&scanner, 1).await;
    post(gateway.smtp, "patient").await;
    while !gateway.log().contains("scan deferred") {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    clamd(&address).await;
    assert!(has_subject(&gateway.next().await, "patient"));
}
