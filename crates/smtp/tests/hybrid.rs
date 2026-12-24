//! #48: a hybrid domain's recipients go to the half that holds the mailbox.
//! Both halves are in-process STARTTLS sinks.
use async_trait::async_trait;
use currawong_core::config::{Config, DomainRoute, ExchangeVersion, MailboxPlatform, TenantConfig};
use currawong_smtp::{
    delivery::{Deliverer, DeliveryOutcome, MailboxLocator, OutboundTls},
    dns::MapDns,
    tls::build_server_config,
};
use currawong_spool::{Envelope, Spool, SpoolState};
use rcgen::{CertificateParams, KeyPair};
use rustls::{
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    RootCertStore,
};
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;

const GATEWAY: &str = "gw.currawong.test";
const ONLINE: &str = "agency-test.mail.protection.outlook.com";
const ONPREM: &str = "exch01.agency.test";

/// Recipients accepted, and whether over TLS.
type Got = Arc<Mutex<Vec<(String, bool)>>>;

/// A sink whose self-signed certificate for `name` joins `roots`.
/// Without `tls` it does not offer STARTTLS.
async fn sink(name: &str, roots: &mut RootCertStore, tls: bool) -> (u16, Got) {
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec![name.to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    roots.add(cert.der().clone()).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let config = build_server_config(vec![cert.der().clone()], key).unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let got = Got::default();
    let seen = Arc::clone(&got);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let (acceptor, seen) = (acceptor.clone(), Arc::clone(&seen));
            tokio::spawn(async move {
                let mut plain = BufReader::new(sock);
                let _ = plain.get_mut().write_all(b"220 sink\r\n").await;
                if serve(&mut plain, tls, false, &seen).await {
                    if let Ok(stream) = acceptor.accept(plain.into_inner()).await {
                        serve(&mut BufReader::new(stream), false, true, &seen).await;
                    }
                }
            });
        }
    });
    (port, got)
}

/// True when the client asked for STARTTLS and was told to go ahead.
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut BufReader<S>,
    offer: bool,
    secure: bool,
    seen: &Got,
) -> bool {
    let mut data = false;
    loop {
        let mut line = String::new();
        if io.read_line(&mut line).await.unwrap_or(0) == 0 {
            return false;
        }
        if data {
            if line == ".\r\n" {
                data = false;
                let _ = io.get_mut().write_all(b"250 queued\r\n").await;
            }
            continue;
        }
        let verb = line.get(..4).unwrap_or("").to_ascii_uppercase();
        let answer: &[u8] = match verb.as_str() {
            "EHLO" if offer => b"250-sink\r\n250 STARTTLS\r\n",
            "STAR" if offer => {
                let _ = io.get_mut().write_all(b"220 go\r\n").await;
                return true;
            }
            "RCPT" => {
                let address = line.split(['<', '>']).nth(1).unwrap_or("").to_string();
                seen.lock().unwrap().push((address, secure));
                b"250 ok\r\n"
            }
            "DATA" => {
                data = true;
                b"354 go\r\n"
            }
            "QUIT" => b"221 bye\r\n",
            _ => b"250 ok\r\n",
        };
        let _ = io.get_mut().write_all(answer).await;
    }
}

/// `cloud*` mailboxes are in Exchange Online.
struct ByName;

#[async_trait]
impl MailboxLocator for ByName {
    async fn in_exchange_online(&self, address: &str) -> bool {
        address.starts_with("cloud")
    }
}

struct Setup {
    cfg: Config,
    dns: MapDns,
    tls: OutboundTls,
    onprem: Got,
    online: Got,
    dir: tempfile::TempDir,
}

async fn setup(online_tls: bool) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let mut roots = RootCertStore::empty();
    let (onprem_port, onprem) = sink("mail.agency.test", &mut roots, true).await;
    let (online_port, online) = sink(ONLINE, &mut roots, online_tls).await;
    let mut cfg = Config::default();
    cfg.spool.dir = dir.path().join("spool");
    cfg.gateway.hostname = GATEWAY.into();
    cfg.delivery.tls_database = dir.path().join("tls.sqlite");
    cfg.domains.routes = vec![DomainRoute {
        domain: "agency.test".into(),
        next_hop: format!("{ONLINE}:{online_port}"),
        platform: Some(MailboxPlatform::ExchangeOnPrem {
            version: ExchangeVersion::Ex2019,
            mailbox_hosts: vec![format!("{ONPREM}:{onprem_port}")],
            tls_cert_name: "mail.agency.test".into(),
            ca_file: None,
            client_cert: None,
            client_key: None,
            exchange_edge: None,
            tls_pins: Vec::new(),
        }),
    }];
    cfg.relay.tenants = vec![TenantConfig {
        id: "agency".into(),
        domains: vec!["agency.test".into()],
        trusted_cidrs: vec!["192.0.2.25/32".into()],
        ..TenantConfig::default()
    }];
    let mut dns = MapDns::new();
    for name in [ONLINE, ONPREM] {
        dns.ips
            .insert(name.into(), vec!["127.0.0.1".parse().unwrap()]);
    }
    Setup {
        cfg,
        dns,
        tls: OutboundTls::with_roots(roots),
        onprem,
        online,
        dir,
    }
}

impl Setup {
    async fn deliver(
        self,
        locator: Option<Arc<dyn MailboxLocator>>,
        ip: &str,
        rcpts: &[&str],
        headers: &str,
    ) -> Done {
        let spool = Arc::new(Spool::open(&self.cfg.spool.dir).await.unwrap());
        let env = Envelope {
            id: Envelope::new_id(),
            tenant_id: None,
            authenticated_as: None,
            mail_from: "a@outside.test".into(),
            rcpt_to: rcpts.iter().map(|r| r.to_string()).collect(),
            received_at: time::OffsetDateTime::now_utc(),
            remote_ip: ip.parse().unwrap(),
            helo: "client.test".into(),
            attempts: 0,
            next_attempt_at: None,
            state: SpoolState::Incoming,
            direction: currawong_core::Direction::Inbound,
            tls_version: None,
            tls_cipher: None,
            rcpt_status: Vec::new(),
            prepend_headers: Vec::new(),
            dsn_sent: false,
            tls: Default::default(),
            pipeline: "deliver".into(),
        };
        let raw = format!("{headers}Subject: hi\r\n\r\nhello\r\n").into_bytes();
        spool
            .accept(env.clone(), std::io::Cursor::new(raw))
            .await
            .unwrap();
        let mut deliverer =
            Deliverer::new(Arc::clone(&spool), Arc::new(self.cfg), Arc::new(self.dns));
        deliverer.tls = self.tls;
        if let Some(locator) = locator {
            deliverer = deliverer.with_locator(locator);
        }
        let outcome = deliverer.deliver(&env.id).await.unwrap();
        let sorted = |got: &Got| {
            let mut got = got.lock().unwrap().clone();
            got.sort();
            got
        };
        Done {
            outcome,
            onprem: sorted(&self.onprem),
            online: sorted(&self.online),
            _dir: self.dir,
        }
    }
}

struct Done {
    outcome: DeliveryOutcome,
    onprem: Vec<(String, bool)>,
    online: Vec<(String, bool)>,
    _dir: tempfile::TempDir,
}

fn tls(addresses: &[&str]) -> Vec<(String, bool)> {
    addresses.iter().map(|a| (a.to_string(), true)).collect()
}

const INTERNET: &str = "198.51.100.7";
const EXCHANGE: &str = "192.0.2.25";
const FROM_365: &str = "Received: from SY4P282MB1.AUSP282.PROD.OUTLOOK.COM (2603:10c6::1) by \
    SY4P282MB2.AUSP282.PROD.OUTLOOK.COM (2603:10c6::2) with Microsoft SMTP Server; now\r\n";

#[tokio::test]
async fn hybrid_recipients_go_to_the_half_with_their_mailbox() {
    let done = setup(true)
        .await
        .deliver(
            Some(Arc::new(ByName)),
            INTERNET,
            &[
                "sam@agency.test",
                "cloud.kim@agency.test",
                "lee@agency.test",
            ],
            "",
        )
        .await;
    assert_eq!(done.outcome, DeliveryOutcome::Delivered);
    assert_eq!(done.onprem, tls(&["lee@agency.test", "sam@agency.test"]));
    assert_eq!(done.online, tls(&["cloud.kim@agency.test"]));
}

#[tokio::test]
async fn hybrid_mail_goes_on_premises_when_nobody_knows_better() {
    let done = setup(true)
        .await
        .deliver(None, INTERNET, &["cloud@agency.test"], "")
        .await;
    assert_eq!(done.outcome, DeliveryOutcome::Delivered);
    assert_eq!(done.onprem, tls(&["cloud@agency.test"]));
    assert!(done.online.is_empty());
}

/// Topology C: Exchange Online sent it through the on-premises servers.
#[tokio::test]
async fn hybrid_mail_from_exchange_online_is_not_sent_back_there() {
    let ours = format!("Received: from x.test by {GATEWAY} with ESMTP id 1; then\r\n");
    let originator = "X-OriginatorOrg: agency.test\r\n";
    for (ip, headers, back) in [
        // Centralised transport: through the tenant's own servers.
        (EXCHANGE, FROM_365.to_string(), true),
        // It went out through us, into Exchange Online, and round again.
        (EXCHANGE, format!("{FROM_365}{ours}"), true),
        (INTERNET, format!("{FROM_365}{ours}"), true),
        // Straight from the organisation's Exchange Online.
        (INTERNET, format!("{FROM_365}{originator}"), true),
        // Another Microsoft 365 customer's mail is ordinary inbound mail,
        (INTERNET, FROM_365.to_string(), false),
        // also when Exchange hands it on later.
        (EXCHANGE, format!("{ours}{FROM_365}"), false),
        // Never been near Exchange Online.
        (EXCHANGE, String::new(), false),
    ] {
        let done = setup(true)
            .await
            .deliver(Some(Arc::new(ByName)), ip, &["cloud@agency.test"], &headers)
            .await;
        assert_eq!(done.outcome, DeliveryOutcome::Delivered);
        let (want, other) = if back {
            (&done.onprem, &done.online)
        } else {
            (&done.online, &done.onprem)
        };
        assert_eq!(want, &tls(&["cloud@agency.test"]), "{ip} {headers}");
        assert!(other.is_empty(), "{ip} {headers}");
    }
}

#[tokio::test]
async fn hybrid_mail_never_goes_to_exchange_online_in_the_clear() {
    let done = setup(false)
        .await
        .deliver(Some(Arc::new(ByName)), INTERNET, &["cloud@agency.test"], "")
        .await;
    assert!(
        matches!(&done.outcome, DeliveryOutcome::TempFail(detail) if detail.contains("TLS")),
        "{:?}",
        done.outcome
    );
    assert!(done.online.is_empty() && done.onprem.is_empty());
}
