//! The real `currawongd` with a mailbox server behind it, for tests that send
//! mail in at one end and look at what comes out.
#![allow(dead_code)]
use std::{
    net::{SocketAddr, TcpListener as StdListener},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::timeout,
};

pub const WAIT: Duration = Duration::from_secs(60);

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A mail server that takes everything, and sends on each message it gets.
async fn mailbox_server() -> (SocketAddr, mpsc::UnboundedReceiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                stream.get_mut().write_all(b"220 mbx\r\n").await.unwrap();
                let mut message: Option<Vec<u8>> = None;
                let mut line = Vec::new();
                while stream.read_until(b'\n', &mut line).await.unwrap_or(0) > 0 {
                    let reply: &[u8] = match &mut message {
                        Some(text) if line == b".\r\n" => {
                            tx.send(std::mem::take(text)).unwrap();
                            message = None;
                            b"250 ok\r\n"
                        }
                        Some(text) => {
                            text.extend(line.strip_prefix(b".").unwrap_or(&line));
                            b""
                        }
                        None if line.starts_with(b"DATA") => {
                            message = Some(Vec::new());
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

fn write_config(
    root: &Path,
    smtp: SocketAddr,
    mailbox: SocketAddr,
    scanner: &str,
    poll_secs: u32,
) -> PathBuf {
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
{scanner}
[residency]
report_dir = "{root}/state/residency"
[delivery]
poll_secs = {poll_secs}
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
    let path = PathBuf::from(format!("{root}/currawong.toml"));
    std::fs::write(&path, config).unwrap();
    path
}

/// Hand over one message for `b@example.test`. `None` when the connection broke
/// before there was an answer for it, else that answer.
pub async fn send(smtp: SocketAddr, message: &[u8]) -> Option<String> {
    let mut stream = BufReader::new(TcpStream::connect(smtp).await.ok()?);
    let mut body = Vec::with_capacity(message.len() + 8);
    for line in message.split_inclusive(|byte| *byte == b'\n') {
        if line.starts_with(b".") {
            body.push(b'.');
        }
        body.extend(line);
    }
    body.extend(b".\r\n");
    let commands: [&[u8]; 6] = [
        b"",
        b"HELO outside.test\r\n",
        b"MAIL FROM:<a@outside.test>\r\n",
        b"RCPT TO:<b@example.test>\r\n",
        b"DATA\r\n",
        &body,
    ];
    let mut reply = String::new();
    for command in commands {
        stream.get_mut().write_all(command).await.ok()?;
        reply.clear();
        let read = timeout(WAIT, stream.read_line(&mut reply)).await;
        if read.expect("a reply").ok()? == 0 {
            return None;
        }
        if !reply.starts_with(['2', '3']) {
            break;
        }
    }
    Some(reply)
}

pub struct Gateway {
    pub smtp: SocketAddr,
    pub delivered: mpsc::UnboundedReceiver<Vec<u8>>,
    config: PathBuf,
    dir: tempfile::TempDir,
    daemon: Daemon,
}

fn start(config: &Path, log: &Path) -> Daemon {
    let log = std::fs::File::options()
        .append(true)
        .create(true)
        .open(log)
        .unwrap();
    let daemon = Command::new(env!("CARGO_BIN_EXE_currawongd"))
        .arg("--config")
        .arg(config)
        .env_remove("RUST_LOG")
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    Daemon(daemon)
}

/// `scanner` is the body of the `[scanner]` table, and `poll_secs` how often
/// mail is retried.
pub async fn gateway(scanner: &str, poll_secs: u32) -> Gateway {
    let dir = tempfile::tempdir().unwrap();
    let (mailbox, delivered) = mailbox_server().await;
    let free = StdListener::bind("127.0.0.1:0").unwrap();
    let smtp = free.local_addr().unwrap();
    drop(free);
    let config = write_config(dir.path(), smtp, mailbox, scanner, poll_secs);
    let gateway = Gateway {
        daemon: start(&config, &dir.path().join("log")),
        smtp,
        delivered,
        config,
        dir,
    };
    gateway.listening().await;
    gateway
}

/// The `[scanner]` table for the real parser worker and no clamd.
pub fn parser_only() -> String {
    let worker = currawong_scan::pool::worker_binary_from_exe()
        .expect("parser worker binary: run cargo build -p currawong-parser-worker");
    format!(
        "worker_binary = \"{}\"\nclamd = {{ address = \"\", required = false }}",
        worker.display()
    )
}

impl Gateway {
    async fn listening(&self) {
        let started = Instant::now();
        while TcpStream::connect(self.smtp).await.is_err() {
            let log = self.log();
            assert!(started.elapsed() < WAIT, "not listening: {log}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// As a power cut would end it, and then started again.
    pub async fn crash(&mut self) {
        self.stop();
        self.start_again().await;
    }

    pub fn stop(&mut self) {
        self.daemon.0.kill().unwrap();
        self.daemon.0.wait().unwrap();
    }

    pub async fn start_again(&mut self) {
        self.daemon = start(&self.config, &self.dir.path().join("log"));
        self.listening().await;
    }

    /// Where its configuration, state and spool are.
    pub fn root(&self) -> &Path {
        self.dir.path()
    }

    /// What `currawongd` prints for a command. `Err` when it fails.
    pub fn command(&self, args: &[&str]) -> Result<String, String> {
        let done = Command::new(env!("CARGO_BIN_EXE_currawongd"))
            .arg("--config")
            .arg(&self.config)
            .args(args)
            .env_remove("RUST_LOG")
            .output()
            .unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        match done.status.success() {
            true => Ok(text(done.stdout)),
            false => Err(text(done.stderr)),
        }
    }

    /// The files of finished messages.
    pub fn finished(&self) -> Vec<PathBuf> {
        let done = std::fs::read_dir(self.dir.path().join("spool/done")).unwrap();
        done.map(|entry| entry.unwrap().path()).collect()
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("log")).unwrap()
    }

    /// The next message that reaches the mailbox.
    pub async fn next(&mut self) -> Vec<u8> {
        match timeout(WAIT, self.delivered.recv()).await {
            Ok(message) => message.unwrap(),
            Err(_) => panic!("nothing was delivered: {}", self.log()),
        }
    }
}
