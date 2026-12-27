//! What a sender may rely on: mail that was answered with 250 is delivered,
//! whatever happens to the gateway, and arrives as it was sent, however odd.
#![cfg(unix)]
mod gateway;

use gateway::{gateway, parser_only, send, WAIT};
use std::{
    collections::BTreeSet,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::time::timeout;

fn subject(message: &[u8]) -> String {
    String::from_utf8_lossy(message)
        .lines()
        .find_map(|line| line.strip_prefix("Subject: "))
        .expect("a subject")
        .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_accepted_mail_is_lost_when_the_gateway_is_killed() {
    let mut gateway = gateway("enabled = false", 1).await;
    let smtp = gateway.smtp;
    let accepted = Arc::new(Mutex::new(BTreeSet::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let senders: Vec<_> = (0..4)
        .map(|sender| {
            let (accepted, stop) = (Arc::clone(&accepted), Arc::clone(&stop));
            tokio::spawn(async move {
                for n in 0.. {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let name = format!("m{sender}-{n}");
                    let text = "text ".repeat(n % 700);
                    let message = format!("Subject: {name}\r\n\r\n{text}\r\n");
                    match send(smtp, message.as_bytes()).await {
                        Some(reply) if reply.starts_with("250") => {
                            accepted.lock().unwrap().insert(name);
                        }
                        // Killed before it could answer: the sender keeps it.
                        _ => tokio::time::sleep(Duration::from_millis(50)).await,
                    }
                }
            })
        })
        .collect();
    for round in 0..6 {
        tokio::time::sleep(Duration::from_millis(400 + 170 * round)).await;
        gateway.crash().await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    stop.store(true, Ordering::Relaxed);
    for sender in senders {
        sender.await.unwrap();
    }
    let mut missing = accepted.lock().unwrap().clone();
    assert!(missing.len() > 20, "only {} were accepted", missing.len());
    while !missing.is_empty() {
        match timeout(WAIT, gateway.delivered.recv()).await {
            // Twice is allowed: it was delivered, and killed before noting so.
            Ok(message) => missing.remove(&subject(&message.unwrap())),
            Err(_) => panic!("lost {missing:?}: {}", gateway.log()),
        };
    }
}

/// Breaks a rule or uses a corner of one, as real senders do.
fn odd_mail() -> Vec<(&'static str, Vec<u8>)> {
    let mixed = "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b1\r\n";
    let text = "--b1\r\nContent-Type: text/plain\r\n\r\nSee the attachment.\r\n";
    let part = |head: &str, body: &str| format!("{text}--b1\r\n{head}\r\n\r\n{body}\r\n--b1--\r\n");
    let mut all: Vec<(&str, String, Vec<u8>)> = Vec::new();
    let mut add = |name, head: &str, body: &[u8]| all.push((name, head.into(), body.into()));
    add("nothing-else", "", b"");
    add("latin-1", "", b"caf\xe9\r\n");
    add(
        "utf-8-header",
        "From: Zo\u{eb} <z@outside.test>\r\n",
        b"x\r\n",
    );
    add("two-from", "From: a@x.test, b@x.test\r\n", b"x\r\n");
    add("space-before-colon", "X-Odd : value\r\n", b"x\r\n");
    add("dots", "", b".\r\n..\r\n.a\r\nend\r\n");
    add("spaces", "", b"text  \r\n\t\r\n-- \r\nA\r\n\r\n\r\n");
    let refs = format!(
        "References: {}\r\n",
        "<a@b.test>\r\n ".repeat(300) + "<c@d.test>"
    );
    add("long-header", &refs, b"x\r\n");
    let html = "Content-Type: text/html\r\n";
    let row = "<tr><td>news</td></tr>".repeat(3000) + "\r\n";
    add("one-long-line", html, row.as_bytes());
    add("no-last-boundary", mixed, text.as_bytes());
    add(
        "unknown-charset",
        "Content-Type: text/plain; charset=x-new\r\n",
        b"\xff\xfe\r\n",
    );
    add(
        "unknown-encoding",
        "Content-Type: text/plain\r\nContent-Transfer-Encoding: x-new\r\n",
        b"abc\r\n",
    );
    for (name, head, body) in [
        (
            "invitation",
            "Content-Type: text/calendar; method=REQUEST",
            "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nEND:VCALENDAR",
        ),
        (
            "forwarded",
            "Content-Type: message/rfc822",
            "From: c@d.test\r\nSubject: inner\r\n\r\ninner",
        ),
        (
            "delivery-report",
            "Content-Type: message/delivery-status",
            "Reporting-MTA: dns; mx.test\r\n\r\nFinal-Recipient: rfc822; a@b.test\r\nAction: failed\r\nStatus: 5.1.1",
        ),
        (
            "signature",
            "Content-Type: application/pkcs7-signature; name=smime.p7s\r\nContent-Transfer-Encoding: base64",
            "MIAGCSqGSIb3DQEHAqCAMIACAQExDzANBglghkgBZQMEAgEFADCABgkq",
        ),
        (
            "outlook-tnef",
            "Content-Type: application/ms-tnef; name=winmail.dat\r\nContent-Transfer-Encoding: base64",
            "eJ8+IgEGkAgABAAAAAAAAQABAAEHkAYACAAA",
        ),
        (
            "attachment-without-name",
            "Content-Type: application/octet-stream\r\nContent-Disposition: attachment\r\nContent-Transfer-Encoding: base64",
            "YWJj",
        ),
        (
            "empty-attachment",
            "Content-Disposition: attachment; filename=empty.txt",
            "",
        ),
    ] {
        add(name, mixed, part(head, body).as_bytes());
    }
    all.into_iter()
        .map(|(name, head, body)| {
            let mut message = format!("Subject: {name}\r\n{head}\r\n").into_bytes();
            message.extend(body);
            (name, message)
        })
        .collect()
}

fn body(message: &[u8]) -> &[u8] {
    let blank = message.windows(4).position(|four| four == b"\r\n\r\n");
    &message[blank.expect("a blank line") + 4..]
}

#[tokio::test]
async fn odd_mail_arrives_as_it_was_sent() {
    let mut gateway = gateway(&parser_only(), 3600).await;
    let mut waiting = std::collections::BTreeMap::new();
    for (name, message) in odd_mail() {
        let reply = send(gateway.smtp, &message).await.expect("a reply");
        assert!(reply.starts_with("250"), "{name}: {reply}");
        waiting.insert(name.to_string(), message);
    }
    while !waiting.is_empty() {
        let Ok(got) = timeout(WAIT, gateway.delivered.recv()).await else {
            let names: Vec<_> = waiting.keys().collect();
            panic!("not delivered: {names:?}: {}", gateway.log());
        };
        let got = got.unwrap();
        let name = subject(&got);
        let sent = waiting.remove(&name).expect("sent, and not seen before");
        assert!(body(&got) == body(&sent), "{name} was changed on its way");
    }
}

/// Delivered mail does not pile up, on the disk or for somebody to read later.
#[tokio::test]
async fn finished_mail_is_deleted_after_a_day() {
    let mut gateway = gateway("enabled = false", 3600).await;
    for name in ["old", "new"] {
        let message = format!("Subject: {name}\r\n\r\nprivate\r\n");
        send(gateway.smtp, message.as_bytes()).await.unwrap();
        gateway.next().await;
        // Finished a moment after the mailbox has it.
        let count = if name == "old" { 2 } else { 4 };
        for _ in 0..600 {
            if gateway.finished().len() == count {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(gateway.finished().len(), count, "{}", gateway.log());
        if name == "old" {
            for file in gateway.finished() {
                let day = std::time::SystemTime::now() - Duration::from_secs(25 * 3600);
                let file = std::fs::File::options().write(true).open(file).unwrap();
                file.set_modified(day).unwrap();
            }
        }
    }
    gateway.crash().await;
    for _ in 0..600 {
        if gateway.finished().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let left = gateway.finished();
    assert_eq!(left.len(), 2, "{}", gateway.log());
    let text = |file: &std::path::PathBuf| std::fs::read_to_string(file).unwrap();
    assert!(left.iter().any(|file| text(file).contains("Subject: new")));
}
