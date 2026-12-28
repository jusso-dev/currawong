//! SMTP session state machine.
use crate::{
    auth_sasl::{self, SaslOutcome, SaslState},
    checks::{CheckResult, CheckStack, ConnCtx, MailCtx, RcptCtx, Refusal},
    command::{self, Command},
    data::{unstuff, LineDecision},
    hops::HopCounter,
    line::{read_line, Line},
    relay::{AuthContext, Login, Relay, Senders},
    tls::{tls_labels, TlsManager},
};
use currawong_core::{
    config::{LimitsConfig, ListenerRole},
    telemetry::{
        MESSAGES_ACCEPTED_TOTAL, MESSAGES_REJECTED_TOTAL, ROUTING_LOOPS_TOTAL,
        SMTP_CONNECTIONS_TOTAL, SMTP_LOGINS_TOTAL,
    },
    Direction,
};
use currawong_integrations::export::{self, Event, EventKind};
use currawong_spool::{Envelope, Spool, SpoolState};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncWriteExt, BufReader, ReadHalf, WriteHalf},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

pub use crate::stream::BoxIo;

/// Pipeline label of an accepted journal report. It is unwrapped, scanned and
/// recorded, and never delivered or answered.
pub const JOURNAL_PIPELINE: &str = "journal";

/// Failed AUTH attempts allowed on one connection before it is closed.
const MAX_AUTH_FAILURES: u32 = 3;
/// Refused MAIL, RCPT and DATA commands logged for one connection. Somebody
/// trying out addresses must not be able to fill the disk.
const MAX_LOGGED_REFUSALS: u32 = 20;
/// Longest command line, with its CRLF. RFC 4954 section 4 sets it for AUTH,
/// which needs the most.
const MAX_COMMAND_LINE: usize = 12_288;
/// Consecutive syntax or bare-LF errors before a session is closed.
const MAX_COMMAND_ERRORS: u32 = 20;
/// Maximum bytes kept in memory for a single `Authentication-Results` header
/// field before it is treated as oversized/untrusted and dropped.
const MAX_AUTH_RESULTS_BYTES: usize = 64 * 1024;
/// Maximum bytes kept in memory for a single `Received` header field for hop
/// counting (larger than `HopCounter`'s own 4096-byte value cap).
const MAX_RECEIVED_BUFFER: usize = 4096 + 64;

pub struct SessionContext {
    pub cfg: Arc<currawong_core::Config>,
    pub spool: Arc<Spool>,
    pub tls: Option<Arc<TlsManager>>,
    pub checks: Arc<CheckStack>,
    pub relay: Arc<Relay>,
    pub role: ListenerRole,
}

const JOURNAL_ALONE: &str = "452 4.5.3 journal reports need a transaction of their own";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Connected,
    Greeted,
    Mail,
    Rcpt,
}

#[derive(PartialEq, Eq)]
enum Flow {
    Continue,
    Close,
    StartTls,
}

#[derive(Default)]
struct Transaction {
    mail_from: String,
    rcpts: Vec<String>,
    /// The tenant's own servers are passing on mail from someone else, so it
    /// is not the tenant's outbound mail and may only go to its own domains.
    foreign: bool,
    /// The one recipient is this tenant's journal address.
    journal: Option<String>,
}

/// The transport: a byte line reader and a writer whose replies time out, so
/// a client that stops reading cannot pin the session.
struct Conn {
    reader: BufReader<ReadHalf<BoxIo>>,
    writer: WriteHalf<BoxIo>,
    io_timeout: Duration,
    /// The last reply, when it was a refusal (4xx or 5xx).
    refusal: Option<String>,
}

impl Conn {
    fn new(io: BoxIo, limits: &LimitsConfig) -> Self {
        let (read, writer) = tokio::io::split(io);
        Self {
            reader: BufReader::new(read),
            writer,
            io_timeout: Duration::from_secs(limits.smtp_command_timeout_secs),
            refusal: None,
        }
    }

    /// Unread buffered input is discarded, as RFC 3207 requires after STARTTLS.
    fn into_io(self) -> BoxIo {
        self.reader.into_inner().unsplit(self.writer)
    }

    async fn reply(&mut self, line: &str) -> io::Result<()> {
        let mut bytes = line.as_bytes().to_vec();
        if !line.ends_with("\r\n") {
            bytes.extend_from_slice(b"\r\n");
        }
        self.refusal = line.starts_with(['4', '5']).then(|| line.trim_end().into());
        let writer = &mut self.writer;
        timeout(self.io_timeout, async {
            writer.write_all(&bytes).await?;
            writer.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "reply write timed out"))?
    }

    async fn line(&mut self, max: usize) -> io::Result<Line> {
        timeout(self.io_timeout, read_line(&mut self.reader, max))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "command timeout"))?
    }
}

struct Session<'a> {
    ctx: &'a SessionContext,
    ip: IpAddr,
    shutdown: CancellationToken,
    limits: LimitsConfig,
    phase: Phase,
    /// Set when the peer is inside a tenant's trusted CIDRs.
    trusted: Option<AuthContext>,
    auth: Option<AuthContext>,
    sasl: SaslState,
    sasl_done: bool,
    auth_failures: u32,
    command_errors: u32,
    logged_refusals: u32,
    tls_info: Option<(String, String)>,
    helo: String,
    tx: Transaction,
}

pub async fn run_session(
    io: BoxIo,
    peer: SocketAddr,
    ctx: Arc<SessionContext>,
    shutdown: CancellationToken,
    tls_info: Option<(String, String)>,
) {
    metrics::counter!(SMTP_CONNECTIONS_TOTAL).increment(1);
    let ip = peer.ip().to_canonical();
    let trusted = ctx.relay.tenant_for_ip(ip).map(|tenant| AuthContext {
        tenant_id: tenant.id.clone(),
        principal: "trusted-ip".into(),
        senders: Senders::Network,
    });
    let mut session = Session {
        ctx: &ctx,
        ip,
        shutdown,
        limits: ctx.cfg.limits.clone(),
        phase: Phase::Connected,
        auth: trusted.clone(),
        trusted,
        sasl: SaslState::Idle,
        sasl_done: false,
        auth_failures: 0,
        command_errors: 0,
        logged_refusals: 0,
        tls_info,
        helo: String::new(),
        tx: empty_tx(),
    };
    let mut conn = Conn::new(io, &session.limits);
    let result = async {
        if session.open(&mut conn).await? == Flow::Close {
            return Ok(());
        }
        loop {
            match session.serve(&mut conn).await? {
                Flow::StartTls => conn = session.upgrade(conn.into_io()).await?,
                Flow::Close | Flow::Continue => return Ok::<(), io::Error>(()),
            }
        }
    }
    .await;
    if let Err(err) = result {
        tracing::debug!(%err, %peer, "smtp session ended");
    }
}

impl Session<'_> {
    /// Connection checks, then the banner. Submission clients are users on
    /// dynamic and often listed addresses who must still reach AUTH, so the
    /// connect checks (DNSBL, reputation, per-IP rate) only run on inbound
    /// listeners. Submission is guarded by AUTH and its failure limits.
    async fn open(&mut self, conn: &mut Conn) -> io::Result<Flow> {
        if self.trusted.is_none() && self.ctx.role != ListenerRole::Submission {
            let early = self
                .ctx
                .checks
                .on_connect(&ConnCtx {
                    ip: self.ip,
                    helo: String::new(),
                })
                .await;
            if let Some(line) = check_reply(&early) {
                tracing::info!(ip = %self.ip, reply = %line.trim_end(), "connection refused");
                self.ctx.checks.refused(|| Refusal {
                    ip: self.ip,
                    helo: String::new(),
                    mail_from: String::new(),
                    recipients: Vec::new(),
                    reply: line.trim_end().into(),
                    tenant_id: None,
                });
                let _ = conn.reply(&line).await;
                metrics::counter!(MESSAGES_REJECTED_TOTAL).increment(1);
                return Ok(Flow::Close);
            }
        }
        conn.reply(&format!(
            "220 {} ESMTP Currawong",
            self.ctx.cfg.gateway.hostname
        ))
        .await?;
        Ok(Flow::Continue)
    }

    async fn serve(&mut self, conn: &mut Conn) -> io::Result<Flow> {
        loop {
            // On shutdown an idle session closes at once. A transaction in
            // progress may finish; the listener's 30 s drain bounds it.
            let idle = matches!(self.phase, Phase::Connected | Phase::Greeted)
                && self.sasl == SaslState::Idle;
            let next = if idle {
                tokio::select! {
                    _ = self.shutdown.cancelled() => None,
                    line = conn.line(MAX_COMMAND_LINE) => Some(line),
                }
            } else {
                Some(conn.line(MAX_COMMAND_LINE).await)
            };
            let Some(next) = next else {
                let _ = conn.reply("421 4.3.2 service shutting down").await;
                return Ok(Flow::Close);
            };
            let line = match next {
                Ok(Line::Crlf(line)) => line,
                Ok(Line::BareLf(_)) => {
                    conn.reply("500 5.5.2 lines must end with CRLF").await?;
                    if self.record_command_error(conn).await? == Flow::Close {
                        return Ok(Flow::Close);
                    }
                    continue;
                }
                Ok(Line::TooLong) => {
                    metrics::counter!(MESSAGES_REJECTED_TOTAL).increment(1);
                    let _ = conn.reply("500 5.5.2 line too long").await;
                    return Ok(Flow::Close);
                }
                Ok(Line::Eof) => return Ok(Flow::Close),
                Err(err) => return timed_out(conn, err).await,
            };
            if self.sasl != SaslState::Idle {
                if line.iter().any(|&b| b < 0x20 || b == 0x7f) {
                    self.sasl = SaslState::Idle;
                    conn.reply("501 5.5.2 control characters are not permitted")
                        .await?;
                    if self.record_command_error(conn).await? == Flow::Close {
                        return Ok(Flow::Close);
                    }
                    continue;
                }
                let text = String::from_utf8_lossy(&line);
                let (next_state, outcome) =
                    auth_sasl::next(std::mem::take(&mut self.sasl), text.trim());
                self.sasl = next_state;
                if self.apply_sasl(conn, outcome).await? == Flow::Close {
                    return Ok(Flow::Close);
                }
                continue;
            }
            let sender = match self.phase {
                Phase::Mail | Phase::Rcpt if self.tx.mail_from.is_empty() => "<>".into(),
                _ => self.tx.mail_from.clone(),
            };
            // The transaction is over once DATA was answered.
            let rcpts = match line.get(..4) {
                Some(verb) if verb.eq_ignore_ascii_case(b"DATA") => self.tx.rcpts.clone(),
                _ => self.tx.rcpts.first().cloned().into_iter().collect(),
            };
            conn.refusal = None;
            let flow = self.command(conn, &line).await;
            if let Some(reply) = conn.refusal.take() {
                self.log_refusal(&line, &sender, rcpts, &reply);
            }
            match flow? {
                Flow::Continue => {}
                other => return Ok(other),
            }
        }
    }

    /// Why somebody's mail did not arrive is asked for days later, and mail
    /// that is refused here is in no other record.
    fn log_refusal(&mut self, line: &[u8], sender: &str, rcpts: Vec<String>, reply: &str) {
        let verb = line.get(..4).unwrap_or_default();
        let mail = [&b"MAIL"[..], b"RCPT", b"DATA"];
        // Any other line can hold a password.
        if !mail.iter().any(|known| verb.eq_ignore_ascii_case(known)) {
            return;
        }
        self.logged_refusals += 1;
        if self.logged_refusals > MAX_LOGGED_REFUSALS {
            return;
        }
        // Two paths' worth: the rest of a longer line is of no use to anybody.
        let command = String::from_utf8_lossy(&line[..line.len().min(512)]);
        tracing::info!(
            ip = %self.ip, helo = %self.helo, mail_from = sender,
            first_rcpt = rcpts.first().map_or("", String::as_str),
            command = %command.trim_end(), reply, "mail refused"
        );
        if self.logged_refusals == MAX_LOGGED_REFUSALS {
            tracing::info!(ip = %self.ip, "more refusals on this connection are not logged");
        }
        self.ctx.checks.refused(|| {
            let (mail_from, recipients) = match self.parse(line) {
                Some(Command::Mail { address, .. }) if address.is_empty() => {
                    ("<>".into(), Vec::new())
                }
                Some(Command::Mail { address, .. }) => (address, Vec::new()),
                Some(Command::Rcpt { address, .. }) => (sender.to_string(), vec![address]),
                Some(Command::Data) => (sender.to_string(), rcpts),
                _ => (sender.to_string(), Vec::new()),
            };
            Refusal {
                ip: self.ip,
                helo: self.helo.clone(),
                mail_from,
                recipients,
                reply: reply.to_string(),
                tenant_id: self.auth.as_ref().map(|auth| auth.tenant_id.clone()),
            }
        });
    }

    async fn record_command_error(&mut self, conn: &mut Conn) -> io::Result<Flow> {
        self.command_errors += 1;
        if self.command_errors >= MAX_COMMAND_ERRORS {
            let _ = conn
                .reply("421 4.7.0 too many errors, closing connection")
                .await;
            return Ok(Flow::Close);
        }
        Ok(Flow::Continue)
    }

    /// A tenant's own printers and scripts are worth some patience, and
    /// strangers are not.
    fn parse(&self, line: &[u8]) -> Option<Command> {
        let fixed = || {
            let line = self
                .trusted
                .as_ref()
                .and_then(|_| command::with_brackets(line))?;
            command::parse_command(line.as_bytes()).ok()
        };
        command::parse_command(line).ok().or_else(fixed)
    }

    async fn command(&mut self, conn: &mut Conn, line: &[u8]) -> io::Result<Flow> {
        let Some(command) = self.parse(line) else {
            conn.reply("500 5.5.2 syntax error or command not recognised")
                .await?;
            return self.record_command_error(conn).await;
        };
        self.command_errors = 0;
        match command {
            Command::Quit => {
                conn.reply("221 2.0.0 goodbye").await?;
                return Ok(Flow::Close);
            }
            Command::Noop => conn.reply("250 2.0.0 OK").await?,
            Command::Rset => {
                if self.phase != Phase::Connected {
                    self.phase = Phase::Greeted;
                }
                self.tx = empty_tx();
                conn.reply("250 2.0.0 reset").await?;
            }
            Command::Ehlo(arg) => self.greeting(conn, arg, true).await?,
            Command::Helo(arg) => self.greeting(conn, arg, false).await?,
            Command::StartTls => {
                if self.tls_info.is_some() {
                    conn.reply("503 5.5.1 TLS already active").await?;
                } else if self.ctx.tls.is_none() {
                    conn.reply("502 5.5.1 STARTTLS not available").await?;
                } else {
                    conn.reply("220 2.0.0 Ready to start TLS").await?;
                    return Ok(Flow::StartTls);
                }
            }
            Command::Auth { mechanism, initial } => {
                return self.auth_start(conn, &mechanism, initial.as_deref()).await;
            }
            Command::AuthLine(_) => conn.reply("500 5.5.2 unexpected auth line").await?,
            Command::Mail { address, params } => return self.mail(conn, address, params).await,
            Command::Rcpt { address, params } => return self.rcpt(conn, address, params).await,
            Command::Data => return self.data(conn).await,
        }
        Ok(Flow::Continue)
    }

    async fn greeting(
        &mut self,
        conn: &mut Conn,
        mut arg: String,
        extended: bool,
    ) -> io::Result<()> {
        // `EHLO MY PRINTER`. The address says who it is.
        if self.trusted.is_some() && !command::valid_helo(&arg) {
            arg = match self.ip {
                IpAddr::V4(ip) => format!("[{ip}]"),
                IpAddr::V6(ip) => format!("[IPv6:{ip}]"),
            };
        }
        if arg.is_empty() {
            return conn
                .reply("501 5.5.4 a domain or address literal is required")
                .await;
        }
        if !command::valid_helo(&arg) {
            return conn
                .reply("501 5.5.4 invalid domain or address literal")
                .await;
        }
        self.helo = arg;
        self.phase = Phase::Greeted;
        self.tx = empty_tx();
        if extended {
            conn.reply(&ehlo_text(self.ctx, self.tls_info.is_some()))
                .await
        } else {
            conn.reply(&format!("250 {}", self.ctx.cfg.gateway.hostname))
                .await
        }
    }

    async fn upgrade(&mut self, io: BoxIo) -> io::Result<Conn> {
        let manager = self
            .ctx
            .tls
            .as_ref()
            .ok_or_else(|| io::Error::other("STARTTLS without a certificate"))?;
        let handshake = Duration::from_secs(self.limits.tls_handshake_timeout_secs);
        let stream = timeout(handshake, manager.acceptor().accept(io))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "STARTTLS handshake timed out")
            })??;
        self.tls_info = Some(tls_labels(stream.get_ref().1));
        // RFC 3207: forget everything learnt before the handshake.
        self.phase = Phase::Connected;
        self.tx = empty_tx();
        self.auth = self.trusted.clone();
        self.sasl = SaslState::Idle;
        self.sasl_done = false;
        self.helo.clear();
        Ok(Conn::new(BoxIo::new(stream), &self.limits))
    }

    async fn auth_start(
        &mut self,
        conn: &mut Conn,
        mechanism: &str,
        initial: Option<&str>,
    ) -> io::Result<Flow> {
        let refusal = match self.phase {
            Phase::Connected => Some("503 5.5.1 send EHLO first"),
            Phase::Mail | Phase::Rcpt => {
                Some("503 5.5.1 AUTH is not permitted during a mail transaction")
            }
            Phase::Greeted if self.sasl_done => Some("503 5.5.1 already authenticated"),
            Phase::Greeted if self.ctx.relay.auth_locked(self.ip) => {
                count_login("locked");
                Some("454 4.7.0 too many failed authentication attempts, try again later")
            }
            Phase::Greeted => None,
        };
        if let Some(line) = refusal {
            conn.reply(line).await?;
            return Ok(Flow::Continue);
        }
        let (next_state, outcome) = auth_sasl::start(mechanism, initial, self.tls_info.is_some());
        self.sasl = next_state;
        self.apply_sasl(conn, outcome).await
    }

    async fn apply_sasl(&mut self, conn: &mut Conn, outcome: SaslOutcome) -> io::Result<Flow> {
        match outcome {
            SaslOutcome::Continue(line) => {
                conn.reply(&line).await?;
                Ok(Flow::Continue)
            }
            SaslOutcome::Failure(line) => {
                conn.reply(line).await?;
                if line.starts_with("535") {
                    return self.auth_failed(conn).await;
                }
                Ok(Flow::Continue)
            }
            SaslOutcome::Done { username, password } => {
                match self.ctx.relay.login(self.ip, username, password).await {
                    Login::Accepted(context) => {
                        count_login("accepted");
                        self.auth = Some(context);
                        self.sasl_done = true;
                        conn.reply("235 2.7.0 authentication succeeded").await?;
                        Ok(Flow::Continue)
                    }
                    Login::Rejected => {
                        self.note_rejected();
                        conn.reply("535 5.7.8 authentication failed").await?;
                        // `login` has already counted the source and username.
                        self.connection_failure(conn).await
                    }
                    Login::Locked => {
                        count_login("locked");
                        conn.reply(
                            "454 4.7.0 too many failed authentication attempts, try again later",
                        )
                        .await?;
                        self.connection_failure(conn).await
                    }
                    Login::Unavailable(err) => {
                        tracing::warn!(%err, "credential store unavailable");
                        count_login("error");
                        conn.reply("454 4.7.0 authentication temporarily unavailable")
                            .await?;
                        Ok(Flow::Continue)
                    }
                }
            }
        }
    }

    /// The lock-out stops one address after ten of these, so a client cannot
    /// fill the log. The username is left out: it may be a mistyped password.
    fn note_rejected(&self) {
        count_login("rejected");
        tracing::info!(ip = %self.ip, "SMTP login failed");
    }

    async fn auth_failed(&mut self, conn: &mut Conn) -> io::Result<Flow> {
        self.note_rejected();
        self.ctx.relay.record_auth_failure(self.ip);
        self.connection_failure(conn).await
    }

    async fn connection_failure(&mut self, conn: &mut Conn) -> io::Result<Flow> {
        self.auth_failures += 1;
        if self.auth_failures >= MAX_AUTH_FAILURES {
            let _ = conn
                .reply("421 4.7.0 too many failed authentication attempts")
                .await;
            return Ok(Flow::Close);
        }
        Ok(Flow::Continue)
    }

    async fn mail(
        &mut self,
        conn: &mut Conn,
        address: String,
        params: Vec<(String, String)>,
    ) -> io::Result<Flow> {
        match self.phase {
            Phase::Connected => {
                conn.reply("503 5.5.1 send EHLO first").await?;
                return Ok(Flow::Continue);
            }
            Phase::Mail | Phase::Rcpt => {
                conn.reply("503 5.5.1 nested MAIL command").await?;
                return Ok(Flow::Continue);
            }
            Phase::Greeted => {}
        }
        if self.ctx.role == ListenerRole::Submission && self.auth.is_none() {
            conn.reply("530 5.7.0 authentication required").await?;
            return Ok(Flow::Continue);
        }
        if let Some(line) = mail_param_error(&params, self.limits.max_message_bytes) {
            if line.starts_with("552") {
                metrics::counter!(MESSAGES_REJECTED_TOTAL).increment(1);
            }
            conn.reply(line).await?;
            return Ok(Flow::Continue);
        }
        let mut foreign = false;
        if let Some(context) = &self.auth {
            let owned = command::domain_of(&address)
                .is_some_and(|domain| self.ctx.relay.owns_domain(&context.tenant_id, domain));
            foreign = !owned
                && !address.is_empty()
                && context.senders == Senders::Network
                && self.ctx.cfg.relays_foreign_senders(&context.tenant_id);
            if !owned && !address.is_empty() && !foreign {
                conn.reply("550 5.7.1 sender domain is not owned by this tenant")
                    .await?;
                metrics::counter!(MESSAGES_REJECTED_TOTAL).increment(1);
                return Ok(Flow::Continue);
            }
            // A person's or device's login sends only as its own address or a
            // listed alias, so it cannot borrow another's identity and policies.
            if let Senders::Listed(senders) = &context.senders {
                if !senders.contains(&address.to_ascii_lowercase()) {
                    conn.reply("553 5.7.1 sender address is not authorised for this login")
                        .await?;
                    metrics::counter!(MESSAGES_REJECTED_TOTAL).increment(1);
                    return Ok(Flow::Continue);
                }
            }
        } else {
            let result = self
                .ctx
                .checks
                .on_mail(&MailCtx {
                    ip: self.ip,
                    mail_from: address.clone(),
                })
                .await;
            if let Some(line) = check_reply(&result) {
                conn.reply(&line).await?;
                return Ok(close_on_421(&line));
            }
        }
        self.tx = Transaction {
            mail_from: address,
            foreign,
            ..Transaction::default()
        };
        self.phase = Phase::Mail;
        conn.reply("250 2.1.0 OK").await?;
        Ok(Flow::Continue)
    }

    async fn rcpt(
        &mut self,
        conn: &mut Conn,
        address: String,
        params: Vec<(String, String)>,
    ) -> io::Result<Flow> {
        if self.phase != Phase::Mail && self.phase != Phase::Rcpt {
            conn.reply("503 5.5.1 need MAIL first").await?;
            return Ok(Flow::Continue);
        }
        if !params.is_empty() {
            conn.reply("555 5.5.4 RCPT parameters are not supported")
                .await?;
            return Ok(Flow::Continue);
        }
        if self.tx.rcpts.len() >= self.limits.max_recipients {
            conn.reply("452 4.5.3 too many recipients").await?;
            return Ok(Flow::Continue);
        }
        // RFC 5321 section 4.5.1: <postmaster> with no domain must be accepted.
        let address = if address.eq_ignore_ascii_case("postmaster") {
            match self.ctx.cfg.live().accepted().first() {
                Some(domain) => format!("postmaster@{domain}"),
                None => {
                    conn.reply("550 5.1.1 no postmaster here").await?;
                    return Ok(Flow::Continue);
                }
            }
        } else {
            address
        };
        if let Some(tenant) = self.ctx.cfg.journal_tenant(&address) {
            let tenant_id = tenant.id.clone();
            return self.journal_rcpt(conn, address, tenant_id).await;
        }
        if self.tx.journal.is_some() {
            conn.reply(JOURNAL_ALONE).await?;
            return Ok(Flow::Continue);
        }
        // Named twice, delivered once. It was checked the first time.
        if self
            .tx
            .rcpts
            .iter()
            .any(|rcpt| same_mailbox(rcpt, &address))
        {
            conn.reply("250 2.1.5 OK").await?;
            return Ok(Flow::Continue);
        }
        let domain = command::domain_of(&address).unwrap_or("");
        let local = self.ctx.cfg.live().accepts(domain);
        if !local {
            let allowed = self.auth.as_ref().is_some_and(|context| {
                match command::domain_of(&self.tx.mail_from) {
                    Some(from) => self.ctx.relay.owns_domain(&context.tenant_id, from),
                    // Bounces and automatic replies have no sender. MAIL FROM
                    // refuses that to a login that is not a mail server's.
                    None => {
                        self.tx.mail_from.is_empty()
                            && !self.ctx.cfg.live().suspended(&context.tenant_id)
                    }
                }
            });
            if !allowed {
                conn.reply("550 5.7.1 Relaying denied").await?;
                metrics::counter!(MESSAGES_REJECTED_TOTAL).increment(1);
                return Ok(Flow::Continue);
            }
        }
        if self.tx.foreign {
            let own = self.auth.as_ref().is_some_and(|context| {
                self.ctx.relay.owns_domain(&context.tenant_id, domain)
                    && self.ctx.cfg.hybrid_tenant(&context.tenant_id)
            });
            if !own {
                conn.reply("550 5.7.1 sender domain is not owned by this tenant")
                    .await?;
                metrics::counter!(MESSAGES_REJECTED_TOTAL).increment(1);
                return Ok(Flow::Continue);
            }
        }
        if local {
            let result = self.ctx.checks.on_recipient(&address).await;
            if let Some(line) = check_reply(&result) {
                metrics::counter!(MESSAGES_REJECTED_TOTAL).increment(1);
                conn.reply(&line).await?;
                return Ok(Flow::Continue);
            }
        }
        if self.auth.is_none() {
            let result = self
                .ctx
                .checks
                .on_rcpt(&RcptCtx {
                    ip: self.ip,
                    mail_from: self.tx.mail_from.clone(),
                    recipient: address.clone(),
                })
                .await;
            if let Some(line) = check_reply(&result) {
                conn.reply(&line).await?;
                return Ok(close_on_421(&line));
            }
        }
        self.tx.rcpts.push(address);
        self.phase = Phase::Rcpt;
        conn.reply("250 2.1.5 OK").await?;
        Ok(Flow::Continue)
    }

    /// A tenant's journal address takes reports from that tenant's own
    /// servers, over TLS, and nothing else: a report holds a whole message
    /// and its Bcc recipients, and one from a stranger would be a forged trial.
    async fn journal_rcpt(
        &mut self,
        conn: &mut Conn,
        address: String,
        tenant_id: String,
    ) -> io::Result<Flow> {
        let refusal = if !self.ctx.relay.trusts(&tenant_id, self.ip) {
            Some("550 5.7.1 journal reports are not accepted from this address")
        } else if self.tls_info.is_none() {
            Some("530 5.7.0 journal reports are only accepted over TLS")
        } else if !self.tx.rcpts.is_empty() {
            Some(JOURNAL_ALONE)
        } else {
            None
        };
        if let Some(line) = refusal {
            if line != JOURNAL_ALONE {
                tracing::warn!(ip = %self.ip, tenant = %tenant_id, reply = line, "journal report refused");
                metrics::counter!(MESSAGES_REJECTED_TOTAL).increment(1);
            }
            conn.reply(line).await?;
            return Ok(Flow::Continue);
        }
        self.tx.rcpts.push(address);
        self.tx.journal = Some(tenant_id);
        self.phase = Phase::Rcpt;
        conn.reply("250 2.1.5 OK").await?;
        Ok(Flow::Continue)
    }

    /// Mail that has been through this gateway too often is refused, so the
    /// server that keeps sending it back has to report the failure.
    fn report_loop(&self, tx: &Transaction, hops: &HopCounter) {
        let tenant = self.auth.as_ref().map(|context| context.tenant_id.as_str());
        tracing::warn!(
            ip = %self.ip, own_hops = hops.own(), total_hops = hops.total(),
            "routing loop detected, message refused"
        );
        metrics::counter!(ROUTING_LOOPS_TOTAL).increment(1);
        metrics::counter!(MESSAGES_REJECTED_TOTAL).increment(1);
        export::emit(Event::new(
            tenant,
            EventKind::RoutingLoop {
                mail_from: tx.mail_from.clone(),
                rcpt_to: tx.rcpts.clone(),
                remote_ip: self.ip.to_string(),
                own_hops: hops.own(),
                total_hops: hops.total(),
            },
        ));
    }

    /// Stream the body to the spool. Nothing is buffered beyond one line.
    async fn data(&mut self, conn: &mut Conn) -> io::Result<Flow> {
        if self.phase != Phase::Rcpt || self.tx.rcpts.is_empty() {
            conn.reply("503 5.5.1 need RCPT first").await?;
            return Ok(Flow::Continue);
        }
        let needed = self.limits.free_space_needed();
        if currawong_core::disk::free_bytes(self.ctx.spool.root()).is_some_and(|free| free < needed)
        {
            tracing::warn!("spool is low on space; deferring DATA");
            conn.reply("452 4.3.1 insufficient system storage").await?;
            return Ok(Flow::Continue);
        }
        let id = Envelope::new_id();
        let mut body = match self.ctx.spool.begin(&id).await {
            Ok(body) => body,
            Err(err) => {
                tracing::error!(%err, "spool unavailable");
                conn.reply("451 4.3.0 spool unavailable").await?;
                return Ok(Flow::Continue);
            }
        };
        conn.reply("354 start mail input; end with <CRLF>.<CRLF>")
            .await?;
        let max_bytes = self.limits.max_message_bytes as usize;
        let max_line = self.limits.max_line_bytes;
        // After the limit is hit the rest is read and thrown away, but only
        // up to another message's worth; then the connection is dropped.
        let drain_limit = max_bytes.max(1024 * 1024);
        let deadline =
            tokio::time::Instant::now() + Duration::from_secs(self.limits.data_timeout_secs);
        let mut size = 0usize;
        let mut drained = 0usize;
        let mut too_large = false;
        let mut spool_failed = false;
        // Stream header fields with bounded memory: ordinary headers go
        // straight to the spool, `Received` keeps at most a 4 KiB prefix for
        // hop counting, and `Authentication-Results` is buffered up to 64 KiB
        // so forged headers are removed before spooling.
        let authserv_id = &self.ctx.cfg.auth.authserv_id;
        let mut in_header = true;
        let mut header_field = HeaderField::None;
        let mut hops = HopCounter::new(&self.ctx.cfg.gateway.hostname);
        loop {
            let Ok(next) = tokio::time::timeout_at(deadline, conn.line(max_line)).await else {
                metrics::counter!(MESSAGES_REJECTED_TOTAL).increment(1);
                let _ = conn
                    .reply("421 4.4.2 DATA took too long, closing connection")
                    .await;
                return Ok(Flow::Close);
            };
            let line = match next {
                Ok(Line::Crlf(line)) => line,
                Ok(Line::BareLf(_)) => return refuse_bare_newline(conn).await,
                Ok(Line::TooLong) => {
                    metrics::counter!(MESSAGES_REJECTED_TOTAL).increment(1);
                    let _ = conn.reply("500 5.5.2 line too long").await;
                    return Ok(Flow::Close);
                }
                Ok(Line::Eof) => return Ok(Flow::Close),
                Err(err) => return timed_out(conn, err).await,
            };
            match unstuff(&line, size, max_line, max_bytes) {
                Ok(None) => break,
                Ok(Some(_)) | Err(LineDecision::TooLarge) if too_large => {
                    drained += line.len() + 2;
                    if drained > drain_limit {
                        metrics::counter!(MESSAGES_REJECTED_TOTAL).increment(1);
                        let _ = conn.reply("552 5.3.4 message size exceeds limit").await;
                        return Ok(Flow::Close);
                    }
                }
                Ok(Some(_)) if spool_failed => {}
                Ok(Some(chunk)) => {
                    size += chunk.len() + 2;
                    let folded = chunk.first().is_some_and(|b| *b == b' ' || *b == b'\t');
                    let written = if in_header && folded {
                        header_field.push_folded(chunk, &mut body).await
                    } else if in_header {
                        let flushed = header_field.flush(&mut hops, &mut body, authserv_id).await;
                        if chunk.is_empty() {
                            in_header = false;
                            match flushed {
                                Ok(()) => body.write(b"\r\n").await,
                                Err(err) => Err(err),
                            }
                        } else {
                            let started = header_field.start(chunk, &mut body).await;
                            flushed.and(started)
                        }
                    } else {
                        match body.write(chunk).await {
                            Ok(()) => body.write(b"\r\n").await,
                            Err(err) => Err(err),
                        }
                    };
                    if let Err(err) = written {
                        tracing::error!(%err, "spool write failed");
                        spool_failed = true;
                    }
                }
                Err(LineDecision::TooLarge) => too_large = true,
                Err(LineDecision::BareNewline) => return refuse_bare_newline(conn).await,
                Err(_) => {
                    metrics::counter!(MESSAGES_REJECTED_TOTAL).increment(1);
                    let _ = conn.reply("500 5.5.2 line too long").await;
                    return Ok(Flow::Close);
                }
            }
        }
        self.phase = Phase::Greeted;
        let tx = std::mem::replace(&mut self.tx, empty_tx());
        if too_large {
            metrics::counter!(MESSAGES_REJECTED_TOTAL).increment(1);
            conn.reply("552 5.3.4 message size exceeds limit").await?;
            return Ok(Flow::Continue);
        }
        // Flush any trailing header field (a header-only message with no blank
        // line) before checking hops.
        if !spool_failed {
            if let Err(err) = header_field.flush(&mut hops, &mut body, authserv_id).await {
                tracing::error!(%err, "spool write failed");
                spool_failed = true;
            }
        } else {
            header_field.count_hops_only(&mut hops);
        }
        if hops.looping() {
            self.report_loop(&tx, &hops);
            conn.reply("554 5.4.6 Routing loop detected").await?;
            return Ok(Flow::Continue);
        }
        if spool_failed {
            conn.reply("451 4.3.0 spool unavailable").await?;
            return Ok(Flow::Continue);
        }
        let ours = self.auth.is_some() && !tx.foreign && tx.journal.is_none();
        let env = Envelope {
            id,
            tenant_id: match (&tx.journal, ours) {
                (Some(tenant), _) => Some(tenant.clone()),
                (None, true) => self.auth.as_ref().map(|item| item.tenant_id.clone()),
                (None, false) => None,
            },
            authenticated_as: self
                .auth
                .as_ref()
                .filter(|item| item.senders != Senders::Network)
                .map(|item| item.principal.clone()),
            mail_from: tx.mail_from,
            rcpt_to: tx.rcpts,
            received_at: OffsetDateTime::now_utc(),
            remote_ip: self.ip,
            helo: self.helo.clone(),
            attempts: 0,
            next_attempt_at: None,
            state: SpoolState::Incoming,
            // Trusted and authenticated senders are ours, whoever they write to.
            // Mail their servers pass on for someone else is not.
            direction: if ours {
                Direction::Outbound
            } else {
                Direction::Inbound
            },
            tls_version: self.tls_info.as_ref().map(|(v, _)| v.clone()),
            tls_cipher: self.tls_info.as_ref().map(|(_, c)| c.clone()),
            rcpt_status: Vec::new(),
            prepend_headers: Vec::new(),
            dsn_sent: false,
            tls: Default::default(),
            pipeline: if tx.journal.is_some() {
                JOURNAL_PIPELINE.into()
            } else {
                "pending".into()
            },
        };
        match self.ctx.spool.commit(body, env).await {
            Ok(stored) => {
                tracing::info!(message_id = %stored, "message spooled");
                metrics::counter!(MESSAGES_ACCEPTED_TOTAL).increment(1);
                conn.reply(&format!("250 2.0.0 OK {stored}")).await?;
            }
            Err(err) => {
                tracing::error!(%err, "spool accept failed");
                conn.reply("451 4.3.0 spool unavailable").await?;
            }
        }
        Ok(Flow::Continue)
    }
}

fn count_login(result: &'static str) {
    metrics::counter!(SMTP_LOGINS_TOTAL, "result" => result).increment(1);
}

/// A bare CR or LF in DATA ends the session: reading on would let the rest
/// of the stream be taken as commands (SMTP smuggling).
async fn refuse_bare_newline(conn: &mut Conn) -> io::Result<Flow> {
    metrics::counter!(MESSAGES_REJECTED_TOTAL).increment(1);
    let _ = conn
        .reply("554 5.5.2 message refused: bare CR or LF is not permitted")
        .await;
    Ok(Flow::Close)
}

async fn timed_out(conn: &mut Conn, err: io::Error) -> io::Result<Flow> {
    if err.kind() == io::ErrorKind::TimedOut {
        let _ = conn.reply("421 4.4.2 timeout, closing connection").await;
        return Ok(Flow::Close);
    }
    Err(err)
}

/// RFC 1870 SIZE, RFC 6152 BODY, RFC 6531 SMTPUTF8 and RFC 4954 AUTH.
fn mail_param_error(params: &[(String, String)], max_bytes: u64) -> Option<&'static str> {
    let mut seen: Vec<&str> = Vec::with_capacity(params.len());
    for (key, value) in params {
        if seen.contains(&key.as_str()) {
            return Some("501 5.5.4 duplicate MAIL parameter");
        }
        seen.push(key.as_str());
        match key.as_str() {
            "SIZE" => {
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Some("501 5.5.4 invalid SIZE value");
                }
                match value.parse::<u64>() {
                    Ok(size) if size > max_bytes => {
                        return Some("552 5.3.4 message size exceeds limit")
                    }
                    Ok(_) => {}
                    Err(_) => return Some("501 5.5.4 invalid SIZE value"),
                }
            }
            "BODY" => {
                if !value.eq_ignore_ascii_case("7BIT") && !value.eq_ignore_ascii_case("8BITMIME") {
                    return Some("501 5.5.4 invalid BODY value");
                }
            }
            "SMTPUTF8" if value.is_empty() => {}
            "SMTPUTF8" => return Some("501 5.5.4 SMTPUTF8 takes no value"),
            "AUTH" if !value.is_empty() => {}
            "AUTH" => return Some("501 5.5.4 invalid AUTH value"),
            _ => return Some("555 5.5.4 unsupported MAIL parameter"),
        }
    }
    None
}

/// Bounded streaming state for one RFC 5322 header field during `DATA`.
enum HeaderField {
    None,
    PassThrough,
    Received(Vec<u8>),
    AuthResults(Vec<u8>),
    DropAuthResults,
}

impl HeaderField {
    async fn start(
        &mut self,
        chunk: &[u8],
        body: &mut currawong_spool::PendingBody,
    ) -> currawong_spool::Result<()> {
        let name = chunk
            .iter()
            .position(|&b| b == b':')
            .map(|colon| chunk[..colon].trim_ascii_end());
        if name.is_some_and(|n| n.eq_ignore_ascii_case(b"authentication-results")) {
            let mut buf = Vec::with_capacity(chunk.len() + 2);
            buf.extend_from_slice(chunk);
            buf.extend_from_slice(b"\r\n");
            *self = if buf.len() <= MAX_AUTH_RESULTS_BYTES {
                Self::AuthResults(buf)
            } else {
                Self::DropAuthResults
            };
            return Ok(());
        }
        if name.is_some_and(|n| n.eq_ignore_ascii_case(b"received")) {
            let mut buf = Vec::with_capacity((chunk.len() + 2).min(MAX_RECEIVED_BUFFER));
            append_capped(&mut buf, chunk, MAX_RECEIVED_BUFFER);
            append_capped(&mut buf, b"\r\n", MAX_RECEIVED_BUFFER);
            *self = Self::Received(buf);
            write_line(body, chunk).await
        } else {
            *self = Self::PassThrough;
            write_line(body, chunk).await
        }
    }

    async fn push_folded(
        &mut self,
        chunk: &[u8],
        body: &mut currawong_spool::PendingBody,
    ) -> currawong_spool::Result<()> {
        match self {
            Self::None | Self::PassThrough => {
                *self = Self::PassThrough;
                write_line(body, chunk).await
            }
            Self::Received(buf) => {
                append_capped(buf, chunk, MAX_RECEIVED_BUFFER);
                append_capped(buf, b"\r\n", MAX_RECEIVED_BUFFER);
                write_line(body, chunk).await
            }
            Self::AuthResults(buf) => {
                if buf.len().saturating_add(chunk.len() + 2) <= MAX_AUTH_RESULTS_BYTES {
                    buf.extend_from_slice(chunk);
                    buf.extend_from_slice(b"\r\n");
                } else {
                    tracing::warn!("dropping oversized Authentication-Results header");
                    *self = Self::DropAuthResults;
                }
                Ok(())
            }
            Self::DropAuthResults => Ok(()),
        }
    }

    async fn flush(
        &mut self,
        hops: &mut HopCounter,
        body: &mut currawong_spool::PendingBody,
        authserv_id: &str,
    ) -> currawong_spool::Result<()> {
        match std::mem::replace(self, Self::None) {
            Self::None | Self::PassThrough | Self::DropAuthResults => Ok(()),
            Self::Received(buf) => {
                hops.field(&buf);
                Ok(())
            }
            Self::AuthResults(buf) => {
                let cleaned = currawong_auth::strip_forged(&buf, authserv_id);
                if cleaned.is_empty() {
                    Ok(())
                } else {
                    body.write(&cleaned).await
                }
            }
        }
    }

    fn count_hops_only(&mut self, hops: &mut HopCounter) {
        if let Self::Received(buf) = std::mem::replace(self, Self::None) {
            hops.field(&buf);
        }
    }
}

fn append_capped(buf: &mut Vec<u8>, bytes: &[u8], cap: usize) {
    let room = cap.saturating_sub(buf.len());
    if room > 0 {
        buf.extend_from_slice(&bytes[..bytes.len().min(room)]);
    }
}

async fn write_line(
    body: &mut currawong_spool::PendingBody,
    chunk: &[u8],
) -> currawong_spool::Result<()> {
    body.write(chunk).await?;
    body.write(b"\r\n").await
}

fn check_reply(result: &CheckResult) -> Option<String> {
    match result {
        CheckResult::Pass | CheckResult::Score(_) => None,
        CheckResult::TempFail(line) | CheckResult::Reject(line) => Some(line.clone()),
    }
}

/// The same address. Only the domain ignores case: what the local part means is
/// for the server that has the mailbox (RFC 5321 section 2.4).
fn same_mailbox(a: &str, b: &str) -> bool {
    match (a.rsplit_once('@'), b.rsplit_once('@')) {
        (Some((a, a_domain)), Some((b, b_domain))) => {
            a == b && a_domain.eq_ignore_ascii_case(b_domain)
        }
        _ => a == b,
    }
}

fn close_on_421(line: &str) -> Flow {
    if line.starts_with("421") {
        Flow::Close
    } else {
        Flow::Continue
    }
}

fn ehlo_text(ctx: &SessionContext, tls_on: bool) -> String {
    let mut lines = vec![
        ctx.cfg.gateway.hostname.clone(),
        format!("SIZE {}", ctx.cfg.limits.max_message_bytes),
        "8BITMIME".into(),
        "PIPELINING".into(),
        "ENHANCEDSTATUSCODES".into(),
        "SMTPUTF8".into(),
    ];
    if !tls_on && ctx.tls.is_some() {
        lines.push("STARTTLS".into());
    }
    if tls_on {
        lines.push("AUTH PLAIN LOGIN".into());
    }
    let last = lines.len() - 1;
    lines
        .iter()
        .enumerate()
        .map(|(n, line)| format!("250{}{line}\r\n", if n == last { ' ' } else { '-' }))
        .collect()
}

fn empty_tx() -> Transaction {
    Transaction::default()
}
