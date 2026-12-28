//! Mail that the real gateway turns away can be looked up afterwards.
#![cfg(unix)]
mod gateway;

use currawong_core::config::StateConfig;
use currawong_store::{Scope, State};
use gateway::{gateway, send, WAIT};
use std::time::{Duration, Instant};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_reaches_the_record_and_mail_goes_on() {
    let mut gateway = gateway("enabled = false", 1).await;
    let mut stream = BufReader::new(TcpStream::connect(gateway.smtp).await.unwrap());
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    stream
        .get_mut()
        .write_all(
            b"HELO outside.test\r\nMAIL FROM:<a@outside.test>\r\n\
              RCPT TO:<x@elsewhere.test>\r\nRCPT TO:<x@elsewhere.test>\r\nQUIT\r\n",
        )
        .await
        .unwrap();
    let mut answers = String::new();
    stream.read_to_string(&mut answers).await.unwrap();
    assert_eq!(answers.matches("550 5.7.1").count(), 2, "{answers}");
    let reply = send(gateway.smtp, b"Subject: hello\r\n\r\nhi\r\n").await;
    assert!(reply.unwrap().starts_with("250"));
    gateway.next().await;

    let cfg = StateConfig {
        database: gateway.root().join("state/state.sqlite"),
        key_path: gateway.root().join("state/state.key"),
        ..StateConfig::default()
    };
    let state = State::open(&cfg).unwrap();
    let started = Instant::now();
    let rows = loop {
        let rows = state
            .refusals
            .list(&Scope::All, &Default::default())
            .unwrap();
        // The two can be written one after the other.
        if rows.iter().any(|row| row.times == 2) {
            break rows;
        }
        assert!(
            started.elapsed() < WAIT,
            "nothing was written: {}",
            gateway.log()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = &rows[0];
    assert_eq!(
        (row.mail_from.as_str(), row.recipient.as_str(), row.times),
        ("a@outside.test", "x@elsewhere.test", 2)
    );
    assert_eq!(
        (row.ip.as_str(), row.helo.as_str()),
        ("127.0.0.1", "outside.test")
    );
    assert!(row.reply.starts_with("550 5.7.1"), "{row:?}");
}
