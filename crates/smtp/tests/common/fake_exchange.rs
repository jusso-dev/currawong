//! An in-process server posing as Exchange Mailbox or Edge Transport: it
//! offers STARTTLS with a certificate the test chooses and answers `RCPT TO`
//! as told. Shared with currawongd's tests through `#[path]`.
#![allow(dead_code)]
use currawong_smtp::tls::build_server_config;
use rcgen::{BasicConstraints, CertificateParams, CertifiedKey, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;

pub const CERT_NAME: &str = "mail.agency.example";

/// A certificate and its key.
#[derive(Clone)]
pub struct Identity {
    pub chain: Vec<CertificateDer<'static>>,
    key_der: Vec<u8>,
    pub spki_pin: String,
}

impl Identity {
    fn from_key(cert: &CertificateDer<'static>, key: &KeyPair) -> Self {
        Self {
            chain: vec![cert.clone()],
            key_der: key.serialize_der(),
            spki_pin: format!(
                "spki-sha256:{}",
                hex::encode(Sha256::digest(key.public_key_der()))
            ),
        }
    }

    /// Self-signed, as Exchange setup makes, valid from yesterday.
    pub fn self_signed(name: &str) -> Self {
        Self::with_days(name, 365)
    }

    /// Self-signed, expiring `days` from now (negative: already expired).
    pub fn with_days(name: &str, days: i64) -> Self {
        Self::expiring_in(name, time::Duration::days(days))
    }

    pub fn expiring_in(name: &str, time: time::Duration) -> Self {
        let now = OffsetDateTime::now_utc();
        Self::with_key(name, &KeyPair::generate().unwrap(), now + time)
    }

    pub fn with_key(name: &str, key: &KeyPair, not_after: OffsetDateTime) -> Self {
        let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
        params.not_before = not_after - time::Duration::days(400);
        params.not_after = not_after;
        Self::from_key(params.self_signed(key).unwrap().der(), key)
    }

    pub fn cert_pin(&self) -> String {
        format!(
            "cert-sha256:{}",
            hex::encode(Sha256::digest(&self.chain[0]))
        )
    }

    fn acceptor(&self) -> TlsAcceptor {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()));
        TlsAcceptor::from(Arc::new(
            build_server_config(self.chain.clone(), key).unwrap(),
        ))
    }
}

/// A private CA, as an enterprise PKI has.
pub fn ca() -> CertifiedKey {
    let key_pair = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let cert = params.self_signed(&key_pair).unwrap();
    CertifiedKey { cert, key_pair }
}

pub fn issued_by(ca: &CertifiedKey, name: &str) -> Identity {
    let key = KeyPair::generate().unwrap();
    let params = CertificateParams::new(vec![name.to_string()]).unwrap();
    let cert = params.signed_by(&key, &ca.cert, &ca.key_pair).unwrap();
    Identity::from_key(cert.der(), &key)
}

type Answer = Arc<dyn Fn(&str) -> String + Send + Sync>;

#[derive(Clone)]
pub struct Script {
    pub identity: Option<Identity>,
    pub greeting: String,
    pub mail: String,
    /// The reply to `RCPT TO:<address>`. Empty closes the connection.
    pub rcpt: Answer,
    /// Wait this long before each `RCPT` reply, as a tarpit does.
    pub rcpt_delay: Duration,
    /// The reply to a whole message.
    pub data: String,
    /// Never answer `QUIT`, nor close the connection.
    pub ignores_quit: bool,
}

impl Script {
    pub fn new(identity: Identity) -> Self {
        Self {
            identity: Some(identity),
            greeting: "220 EXCH01.agency.example Microsoft ESMTP MAIL Service ready".into(),
            mail: "250 2.1.0 Sender OK".into(),
            rcpt: Arc::new(|_| "250 2.1.5 Recipient OK".into()),
            rcpt_delay: Duration::ZERO,
            data: "250 2.6.0 Queued mail for delivery".into(),
            ignores_quit: false,
        }
    }

    /// Only these addresses exist, as with recipient filtering on an Edge.
    pub fn knows(mut self, addresses: &'static [&'static str]) -> Self {
        self.rcpt = Arc::new(move |address| {
            if addresses.contains(&address) {
                "250 2.1.5 Recipient OK".into()
            } else {
                "550 5.1.10 RESOLVER.ADR.RecipientNotFound; Recipient not found".into()
            }
        });
        self
    }

    pub fn rcpt(mut self, reply: &'static str) -> Self {
        self.rcpt = Arc::new(move |_| reply.into());
        self
    }
}

pub struct FakeExchange {
    pub addr: SocketAddr,
    commands: Arc<Mutex<Vec<String>>>,
    sessions: Arc<Mutex<(usize, usize, usize)>>,
}

impl FakeExchange {
    pub async fn start(script: Script) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let sessions = Arc::new(Mutex::new((0, 0, 0)));
        let (log, count) = (Arc::clone(&commands), Arc::clone(&sessions));
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let (script, log, count) = (script.clone(), Arc::clone(&log), Arc::clone(&count));
                tokio::spawn(async move {
                    {
                        let mut count = count.lock().unwrap();
                        count.0 += 1;
                        count.1 += 1;
                        count.2 = count.2.max(count.1);
                    }
                    serve(sock, &script, &log).await;
                    count.lock().unwrap().1 -= 1;
                });
            }
        });
        Self {
            addr,
            commands,
            sessions,
        }
    }

    /// Every command received, in order, across sessions.
    pub fn commands(&self) -> Vec<String> {
        self.commands.lock().unwrap().clone()
    }

    pub fn count(&self, prefix: &str) -> usize {
        let commands = self.commands();
        commands.iter().filter(|c| c.starts_with(prefix)).count()
    }

    /// Connections accepted so far.
    pub fn sessions(&self) -> usize {
        self.sessions.lock().unwrap().0
    }

    /// The most connections open at once.
    pub fn peak(&self) -> usize {
        self.sessions.lock().unwrap().2
    }
}

async fn serve(sock: tokio::net::TcpStream, script: &Script, log: &Mutex<Vec<String>>) {
    let mut plain = BufReader::new(sock);
    if !send(&mut plain, &script.greeting).await || !script.greeting.starts_with('2') {
        return;
    }
    if !converse(&mut plain, script, log, script.identity.is_some()).await {
        return;
    }
    let Some(identity) = &script.identity else {
        return;
    };
    if let Ok(stream) = identity.acceptor().accept(plain.into_inner()).await {
        converse(&mut BufReader::new(stream), script, log, false).await;
    }
}

async fn send<S>(io: &mut BufReader<S>, line: &str) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let line = format!("{line}\r\n");
    io.get_mut().write_all(line.as_bytes()).await.is_ok() && io.get_mut().flush().await.is_ok()
}

/// Speak SMTP until QUIT or EOF. True when STARTTLS was asked for and agreed.
async fn converse<S>(
    io: &mut BufReader<S>,
    script: &Script,
    log: &Mutex<Vec<String>>,
    offer_tls: bool,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let mut line = String::new();
        if io.read_line(&mut line).await.unwrap_or(0) == 0 {
            return false;
        }
        let line = line.trim_end().to_string();
        log.lock().unwrap().push(line.clone());
        let upper = line.to_ascii_uppercase();
        let reply = if upper.starts_with("EHLO") {
            if offer_tls {
                "250-EXCH01 Hello\r\n250 STARTTLS".to_string()
            } else {
                "250-EXCH01 Hello\r\n250 SIZE 52428800".to_string()
            }
        } else if upper == "STARTTLS" && offer_tls {
            return send(io, "220 2.0.0 SMTP server ready").await;
        } else if upper.starts_with("MAIL FROM") {
            script.mail.clone()
        } else if upper.starts_with("RCPT TO") {
            tokio::time::sleep(script.rcpt_delay).await;
            let address = line
                .split_once('<')
                .and_then(|(_, rest)| rest.split_once('>'))
                .map_or("", |(address, _)| address);
            (script.rcpt)(address)
        } else if upper == "DATA" {
            if !send(io, "354 Start mail input").await {
                return false;
            }
            loop {
                let mut line = String::new();
                if io.read_line(&mut line).await.unwrap_or(0) == 0 || line == ".\r\n" {
                    break;
                }
            }
            script.data.clone()
        } else if upper == "QUIT" && script.ignores_quit {
            std::future::pending::<()>().await;
            return false;
        } else if upper == "QUIT" {
            send(io, "221 2.0.0 closing").await;
            return false;
        } else {
            "500 5.3.3 Unrecognized command".to_string()
        };
        if reply.is_empty() || !send(io, &reply).await {
            return false;
        }
    }
}
