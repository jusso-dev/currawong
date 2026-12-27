//! An SMTP session to one Exchange server that never sends a message: the
//! same name lookup, TLS rules and client certificate as delivery, then
//! `RCPT TO` and `QUIT`. Used by the health checks and recipient callout.
use crate::{
    delivery::{
        client::{self, HostFailure, Reply, Starttls, COMMAND_TIMEOUT},
        pin::{Recorder, ServerCertificate},
        record,
        route::{is_public, resolve_hop, RouteError},
        ExchangeTlsCache, ExchangeTlsFiles, OutboundTls,
    },
    dns::DnsLookup,
};
use currawong_core::config::{DomainRoute, MailboxPlatform};
use rustls::{pki_types::ServerName, ClientConfig};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{io::BufReader, net::TcpStream};
use tokio_rustls::client::TlsStream;

pub(crate) type Session = BufReader<TlsStream<TcpStream>>;

/// Opens probe sessions as this gateway. Shared by everything that probes,
/// so a route's CA file and client certificate are read once.
pub struct Prober {
    helo: String,
    dns: Arc<dyn DnsLookup>,
    /// Trust roots, before a route's `ca_file` or `tls_pins`.
    pub tls: OutboundTls,
    files: ExchangeTlsCache,
    public_only: bool,
}

/// How far a session got, kept outside it so a timeout can say where it was.
#[derive(Default)]
pub(crate) struct Trace {
    pub stage: Stage,
    pub banner: Option<String>,
    pub starttls: bool,
    pub certificate: Option<Arc<Recorder>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Stage {
    #[default]
    Resolve,
    Connect,
    Greeting,
    Starttls,
    /// Reading the route's own CA file or client certificate.
    Settings,
    Handshake,
    Mail,
    Rcpt,
}

impl Prober {
    /// `helo` is `gateway.hostname`, as delivery sends.
    pub fn new(helo: &str, dns: Arc<dyn DnsLookup>) -> Self {
        Self {
            helo: helo.to_string(),
            dns,
            tls: OutboundTls::webpki(),
            files: ExchangeTlsCache::default(),
            public_only: false,
        }
    }

    /// Refuse private addresses, for a route the gateway's operator has not
    /// approved. The answers would otherwise tell a tenant what listens
    /// inside the network.
    pub fn public_only(mut self) -> Self {
        self.public_only = true;
        self
    }

    /// The certificate `host` (`host` or `host:port`) presents now, for an
    /// administrator to check and pin. It is read and never trusted: the
    /// handshake is refused once it has been seen.
    pub async fn server_certificate(
        &self,
        host: &str,
        limit: Duration,
    ) -> Result<ServerCertificate, String> {
        let mut trace = Trace::default();
        let read = async {
            let config = self.tls.webpki_config().map_err(HostFailure::temp)?;
            let name = bare_host(host);
            let (config, recorder) = record(&config, None);
            trace.certificate = Some(recorder);
            self.open(host, &name, "a certificate check", config, &mut trace)
                .await
                .map(drop)
        };
        let failure = match tokio::time::timeout(limit, read).await {
            Ok(Ok(())) => "the handshake was not refused".to_string(),
            Ok(Err(failure)) => failure.detail,
            Err(_) => format!("no answer within {} seconds", limit.as_secs()),
        };
        match trace.certificate.and_then(|recorder| recorder.seen()) {
            Some(seen) => seen.certificate,
            None => Err(format!("{host}: {failure}")),
        }
    }

    /// A session under `route`'s TLS rules, ready for `MAIL FROM`.
    pub(crate) async fn session(
        &self,
        route: &DomainRoute,
        host: &str,
        trace: &mut Trace,
    ) -> Result<Session, HostFailure> {
        let Some((platform, name)) = exchange(route) else {
            return Err(HostFailure::temp("not an exchange_onprem route"));
        };
        let files = ExchangeTlsFiles::from_platform(platform)
            .ok_or_else(|| HostFailure::temp("not an exchange_onprem route"))?;
        let settings = match self.files.config(&self.tls, &files).await {
            Ok(settings) => settings,
            Err(err) => {
                trace.stage = Stage::Settings;
                return Err(HostFailure::temp(err));
            }
        };
        let (config, recorder) = settings.recording();
        trace.certificate = Some(recorder);
        let policy = format!("Exchange route for {}", route.domain);
        self.open(host, name, &policy, config, trace).await
    }

    async fn open(
        &self,
        host: &str,
        name: &str,
        policy: &str,
        config: Arc<ClientConfig>,
        trace: &mut Trace,
    ) -> Result<Session, HostFailure> {
        let server_name = ServerName::try_from(name.to_string())
            .map_err(|_| HostFailure::temp(format!("bad host name {name}")))?;
        trace.stage = Stage::Resolve;
        let mut hop = resolve_hop(host, self.dns.as_ref())
            .await
            .map_err(|err| match err {
                RouteError::Temp(detail) | RouteError::Perm(detail) => HostFailure::temp(detail),
            })?;
        if self.public_only {
            hop.addrs.retain(|addr| is_public(&addr.ip()));
            if hop.addrs.is_empty() {
                return Err(HostFailure::temp(format!(
                    "{host} has a private address, which only the gateway's operator can approve"
                )));
            }
        }
        trace.stage = Stage::Connect;
        let mut connected = Err(HostFailure::temp(format!("no address for {host}")));
        for addr in &hop.addrs {
            connected = client::connect(*addr).await;
            if connected.is_ok() {
                break;
            }
        }
        let mut conn = BufReader::new(connected?);
        trace.stage = Stage::Greeting;
        let greeting = client::read_reply_timed(&mut conn, COMMAND_TIMEOUT).await?;
        trace.banner = Some(greeting.detail());
        client::expect_2xx(&greeting, "greeting")?;
        let ehlo = client::ehlo(&mut conn, &self.helo, "EHLO").await?;
        trace.stage = Stage::Starttls;
        if !client::offers(&ehlo, "STARTTLS") {
            client::quit(&mut conn).await;
            return Err(HostFailure::temp("STARTTLS not offered"));
        }
        let reply = client::command(&mut conn, "STARTTLS\r\n").await?;
        if reply.code != 220 {
            return Err(HostFailure::temp(reply.detail()));
        }
        trace.starttls = true;
        trace.stage = Stage::Handshake;
        let starttls = Starttls {
            config,
            server_name,
            required: true,
            policy: policy.to_string(),
        };
        client::handshake(conn, &self.helo, &starttls)
            .await
            .map(|(conn, _)| conn)
    }
}

/// `host`, `host:port`, an address or `address:port`, without the port.
fn bare_host(host: &str) -> String {
    if let Ok(addr) = host.parse::<SocketAddr>() {
        return addr.ip().to_string();
    }
    if host.parse::<IpAddr>().is_ok() {
        return host.to_string();
    }
    host.split(':').next().unwrap_or_default().to_string()
}

/// The platform and certificate name of an Exchange route.
pub(crate) fn exchange(route: &DomainRoute) -> Option<(&MailboxPlatform, &str)> {
    match &route.platform {
        Some(platform @ MailboxPlatform::ExchangeOnPrem { tls_cert_name, .. }) => {
            Some((platform, tls_cert_name))
        }
        _ => None,
    }
}

/// `MAIL FROM:<>`, as a bounce would send, so the server has nobody to answer.
pub(crate) async fn mail_from_null(conn: &mut Session) -> Result<Reply, HostFailure> {
    client::command(conn, "MAIL FROM:<>\r\n").await
}

/// The caller checks `address` with [`client::valid_path`].
pub(crate) async fn rcpt_to(conn: &mut Session, address: &str) -> Result<Reply, HostFailure> {
    client::command(conn, &format!("RCPT TO:<{address}>\r\n")).await
}
