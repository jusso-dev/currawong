//! End to end: the real `currawongd` passes mail on as soon as it has it. The
//! timer for retries is set to an hour here, so only the arrival can do it.
#![cfg(unix)]
use std::{
    net::{SocketAddr, TcpListener as StdListener},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::timeout,
};

const WAIT: Duration = Duration::from_secs(60);

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A mail server that takes everything, and sends on each message it gets.
async fn mailbox_server() -> (SocketAddr, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                stream.get_mut().write_all(b"220 mbx\r\n").await.unwrap();
                let mut message: Option<String> = None;
                let mut line = String::new();
                while stream.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let reply: &[u8] = match &mut message {
                        Some(text) if line == ".\r\n" => {
                            tx.send(std::mem::take(text)).unwrap();
                            message = None;
                            b"250 ok\r\n"
                        }
                        Some(text) => {
                            text.push_str(&line);
                            b""
                        }
                        None if line.starts_with("DATA") => {
                            message = Some(String::new());
                            b"354 go\r\n"
                        }
                        None => b"250 ok\r\n",
                    };
                    stream.get_mut().write_all(reply).await.unwrap();
                    line.clear();
                }
            });
        }
    });
    (addr, rx)
}

fn write_config(root: &Path, smtp: SocketAddr, mailbox: SocketAddr) -> std::path::PathBuf {
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(root.join("cert.pem"), pair.cert.pem()).unwrap();
    std::fs::write(root.join("key.pem"), pair.key_pair.serialize_pem()).unwrap();
    std::fs::create_dir(root.join("state")).unwrap();
    let root = root.display();
    let config = format!(
        r#"
[metrics]
listen = "127.0.0.1:0"
[spool]
dir = "{root}/spool"
[limits]
spool_min_free_bytes = 0
[[listeners]]
name = "in"
bind = "{smtp}"
mode = "plain"
role = "inbound"
[tls]
cert = "{root}/cert.pem"
key = "{root}/key.pem"
[domains]
accept = ["example.test"]
[[domains.routes]]
domain = "example.test"
next_hop = "{mailbox}"
[scanner]
enabled = false
[residency]
report_dir = "{root}/state/residency"
[delivery]
poll_secs = 3600
tls_database = "{root}/state/tls.sqlite"
[checks]
greylist_enabled = false
reputation_enabled = false
greylist_database = "{root}/state/greylist.sqlite"
[relay]
database = "{root}/state/relay.sqlite"
[dkim]
database = "{root}/state/dkim.sqlite"
kek_path = "{root}/state/dkim.kek"
[classify]
enabled = false
bayes_database = "{root}/state/bayes.sqlite"
history_database = "{root}/state/history.sqlite"
[state]
database = "{root}/state/state.sqlite"
key_path = "{root}/state/state.key"
"#
    );
    let path = std::path::PathBuf::from(format!("{root}/currawong.toml"));
    std::fs::write(&path, config).unwrap();
    path
}

async fn send(smtp: SocketAddr, subject: &str) {
    let mut stream = BufReader::new(TcpStream::connect(smtp).await.unwrap());
    let body = format!("Subject: {subject}\r\n\r\nhello\r\n.");
    for (command, want) in [
        ("", "220"),
        ("HELO outside.test", "250"),
        ("MAIL FROM:<a@outside.test>", "250"),
        ("RCPT TO:<b@example.test>", "250"),
        ("DATA", "354"),
        (&body, "250"),
    ] {
        if !command.is_empty() {
            let line = format!("{command}\r\n");
            stream.get_mut().write_all(line.as_bytes()).await.unwrap();
        }
        let mut reply = String::new();
        let read = stream.read_line(&mut reply);
        timeout(WAIT, read).await.expect("a reply").unwrap();
        assert!(reply.starts_with(want), "{command}: {reply}");
    }
}

#[tokio::test]
async fn new_mail_does_not_wait_for_the_retry_timer() {
    let dir = tempfile::tempdir().unwrap();
    let (mailbox, mut delivered) = mailbox_server().await;
    let free = StdListener::bind("127.0.0.1:0").unwrap();
    let smtp = free.local_addr().unwrap();
    drop(free);
    let config = write_config(dir.path(), smtp, mailbox);
    let log = std::fs::File::create(dir.path().join("log")).unwrap();
    let daemon = Command::new(env!("CARGO_BIN_EXE_currawongd"))
        .arg("--config")
        .arg(config)
        .env_remove("RUST_LOG")
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    let _daemon = Daemon(daemon);
    let logs = || std::fs::read_to_string(dir.path().join("log")).unwrap();
    let started = Instant::now();
    while TcpStream::connect(smtp).await.is_err() {
        assert!(started.elapsed() < WAIT, "not listening: {}", logs());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // The second comes after the pass that every start begins with.
    for subject in ["first", "second", "third"] {
        send(smtp, subject).await;
        let message = timeout(WAIT, delivered.recv())
            .await
            .unwrap_or_else(|_| panic!("{subject} was not delivered: {}", logs()))
            .unwrap();
        let line = format!("Subject: {subject}\r\n");
        assert!(message.contains(&line), "{message}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}
