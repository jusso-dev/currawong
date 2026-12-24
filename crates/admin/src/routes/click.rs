//! Click service: `GET /u/<token>` checks the link again at click time,
//! then redirects to it, shows the warning page or shows the block page.
//! Every verified click is recorded and sent to the event bus as
//! `url_click`. `HEAD` (link previews and prefetchers) is answered without
//! checking or recording; a prefetcher that sends `GET` is counted as a
//! click. Plain HTTP: run it behind the TLS proxy that serves `base_url`.
use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use currawong_integrations::export::{self, Event, EventKind};
use currawong_quarantine::brand::{self, escape, Brands};
use currawong_scan::urls::{Reputation, TokenError, UrlReputation, UrlSigner};
use currawong_store::Branding;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    hash::Hash,
    io::Write,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::{Path as FsPath, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// A token with no recipient list was sent to more than fit in it.
const UNLISTED_RECIPIENTS: u32 = 50;
/// Each limiter forgets idle keys once it holds this many.
const MAX_KEYS: usize = 50_000;

/// Click rate limits. Only clicks on verified tokens count, so junk tokens
/// cannot use up anyone's allowance.
#[derive(Debug, Clone)]
pub struct ClickLimits {
    /// Clicks per minute from one client address (an IPv6 /64 counts as one).
    pub per_client: u32,
    /// Clicks per minute on one link per recipient of its message.
    pub per_link: u32,
    /// Peers whose `X-Forwarded-For` is believed: the TLS proxy in front.
    pub trusted_proxies: Vec<ipnet::IpNet>,
}

impl Default for ClickLimits {
    fn default() -> Self {
        Self {
            per_client: 600,
            per_link: 30,
            trusted_proxies: Vec::new(),
        }
    }
}

/// Fixed one-minute windows per key.
struct Windows<K> {
    hits: Mutex<HashMap<K, (Instant, u32)>>,
}

impl<K: Eq + Hash> Windows<K> {
    fn new() -> Self {
        Self {
            hits: Mutex::new(HashMap::new()),
        }
    }

    fn hit(&self, key: K, limit: u32) -> bool {
        let mut hits = self.hits.lock().unwrap_or_else(|p| p.into_inner());
        if hits.len() > MAX_KEYS {
            hits.retain(|_, (start, _)| start.elapsed() < WINDOW);
            // Still full of live keys: start again rather than scan the
            // whole map on every click from here on.
            if hits.len() > MAX_KEYS {
                tracing::warn!(keys = hits.len(), "click rate limiter full, reset");
                hits.clear();
            }
        }
        let entry = hits.entry(key).or_insert((Instant::now(), 0));
        if entry.0.elapsed() >= WINDOW {
            *entry = (Instant::now(), 0);
        }
        entry.1 = entry.1.saturating_add(1);
        entry.1 <= limit
    }
}

const WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct ClickState {
    pub signer: UrlSigner,
    pub reputation: Arc<dyn UrlReputation>,
    pub log: Arc<ClickLog>,
    limits: Arc<ClickLimits>,
    windows: Arc<(Windows<IpAddr>, Windows<[u8; 32]>)>,
    brands: Brands,
    owner: Option<OwnerOf>,
}

/// The tenant a message was for, from its id and the recipients in the link.
pub type OwnerOf = Arc<dyn Fn(&str, &str) -> Option<String> + Send + Sync>;

impl ClickState {
    pub fn new(
        signer: UrlSigner,
        reputation: Arc<dyn UrlReputation>,
        log: ClickLog,
        limits: ClickLimits,
    ) -> Self {
        Self {
            signer,
            reputation,
            log: Arc::new(log),
            limits: Arc::new(limits),
            windows: Arc::new((Windows::new(), Windows::new())),
            brands: Brands::default(),
            owner: None,
        }
    }

    /// Show each tenant's own look, and name the tenant in events.
    pub fn with_tenants(mut self, brands: Brands, owner: OwnerOf) -> Self {
        self.brands = brands;
        self.owner = Some(owner);
        self
    }

    async fn tenant(&self, message: &str, recipients: &str) -> (Option<String>, Branding) {
        let Some(owner) = self.owner.clone() else {
            return Default::default();
        };
        let (brands, message, recipients) = (
            self.brands.clone(),
            message.to_string(),
            recipients.to_string(),
        );
        tokio::task::spawn_blocking(move || {
            let tenant = owner(&message, &recipients);
            let look = brands.look(tenant.as_deref());
            (tenant, look)
        })
        .await
        .unwrap_or_default()
    }

    /// One verified click from `client` on `token`, whose message went to
    /// `recipients` (comma separated, empty when there were too many).
    fn allowed(&self, client: IpAddr, token: &str, recipients: &str) -> bool {
        let (per_client, per_link) = &*self.windows;
        let share = match recipients {
            "" => UNLISTED_RECIPIENTS,
            list => list.split(',').count().min(u32::MAX as usize) as u32,
        };
        let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        // One IPv6 client can hold a whole /64, so it is counted as one.
        let client = match client {
            IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none() => {
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX)))
            }
            other => other,
        };
        let client_ok = per_client.hit(client, self.limits.per_client);
        let link_ok = per_link.hit(key, self.limits.per_link.saturating_mul(share));
        client_ok && link_ok
    }

    /// The clicking client: the peer, or when the peer is a trusted proxy,
    /// the nearest untrusted address in `X-Forwarded-For`.
    fn client(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let trusted = |ip: &IpAddr| {
            self.limits
                .trusted_proxies
                .iter()
                .any(|net| net.contains(ip))
        };
        if !trusted(&peer) {
            return peer;
        }
        let chain: Vec<IpAddr> = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .filter_map(|hop| hop.trim().parse().ok())
            .collect();
        chain
            .iter()
            .rev()
            .find(|ip| !trusted(ip))
            .or(chain.first())
            .copied()
            .unwrap_or(peer)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClickAction {
    Redirected,
    Warned,
    Blocked,
}

/// One click. No client address or user agent is kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClickEvent {
    /// Unix seconds.
    pub at: u64,
    pub message_id: String,
    #[serde(default)]
    pub recipient: String,
    pub url: String,
    pub action: ClickAction,
    pub reason: String,
}

/// Append-only JSON lines file of click events, mode 0600. When it passes
/// `max_bytes` it is renamed to `<name>.1` (replacing the previous one) and
/// a new file is started.
pub struct ClickLog {
    path: PathBuf,
    max_bytes: u64,
    file: Mutex<std::fs::File>,
}

impl ClickLog {
    pub fn open(path: &FsPath, max_bytes: u64) -> std::io::Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        Ok(Self {
            path: path.to_path_buf(),
            max_bytes,
            file: Mutex::new(open_log(path)?),
        })
    }

    pub fn record(&self, event: &ClickEvent) {
        tracing::info!(
            id = %event.message_id,
            action = ?event.action,
            reason = %event.reason,
            "link clicked"
        );
        let mut line = serde_json::to_vec(event).expect("event serialises");
        line.push(b'\n');
        let mut file = self.file.lock().unwrap_or_else(|p| p.into_inner());
        let full = file
            .metadata()
            .is_ok_and(|meta| meta.len() + line.len() as u64 > self.max_bytes);
        if full {
            let mut rotated = self.path.clone().into_os_string();
            rotated.push(".1");
            match std::fs::rename(&self.path, &rotated).and_then(|_| open_log(&self.path)) {
                Ok(fresh) => *file = fresh,
                Err(err) => tracing::error!(%err, "click log not rotated"),
            }
        }
        if let Err(err) = file.write_all(&line) {
            tracing::error!(%err, "click event not recorded");
        }
    }
}

fn open_log(path: &FsPath) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

pub fn router(state: ClickState) -> Router {
    Router::new()
        .route("/u/{token}", get(click).head(preview))
        .with_state(state)
}

pub async fn serve(listener: tokio::net::TcpListener, state: ClickState) {
    let app = router(state).into_make_service_with_connect_info::<SocketAddr>();
    if let Err(err) = axum::serve(listener, app).await {
        tracing::error!(%err, "click service stopped");
    }
}

async fn preview() -> Response {
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
    )
        .into_response()
}

#[derive(Deserialize)]
struct ClickQuery {
    /// Set by the warning page's continue link.
    #[serde(default)]
    proceed: Option<String>,
}

async fn click(
    State(state): State<ClickState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(token): Path<String>,
    Query(query): Query<ClickQuery>,
) -> Response {
    let now = now();
    let claims = match state.signer.verify(&token, now) {
        Ok(claims) => claims,
        Err(TokenError::Expired) => {
            return page(
                StatusCode::GONE,
                &Branding::default(),
                "This link has expired",
                "Links in email stop working after a while. Ask the sender to send it again.",
            )
        }
        Err(err) => {
            tracing::warn!(%err, "click with a bad token");
            return page(
                StatusCode::BAD_REQUEST,
                &Branding::default(),
                "This link is not valid",
                "The link was changed or damaged after it was delivered.",
            );
        }
    };
    let client = state.client(peer.ip(), &headers);
    if !state.allowed(client, &token, &claims.r) {
        return page(
            StatusCode::TOO_MANY_REQUESTS,
            &Branding::default(),
            "Too many clicks",
            "Wait a minute and try the link again.",
        );
    }
    let (tenant, look) = state.tenant(&claims.m, &claims.r).await;
    let proceed = query.proceed.is_some();
    let (action, reason) = match state.reputation.check(&claims.u).await {
        Reputation::Clean => (ClickAction::Redirected, String::new()),
        Reputation::Warn { reason } if proceed => (
            ClickAction::Redirected,
            format!("continued past a warning: {reason}"),
        ),
        Reputation::Warn { reason } => (ClickAction::Warned, reason),
        Reputation::Blocked { reason } => (ClickAction::Blocked, reason),
    };
    let event = ClickEvent {
        at: now,
        message_id: claims.m,
        recipient: claims.r,
        url: claims.u,
        action,
        reason,
    };
    state.log.record(&event);
    export::emit(Event::new(
        tenant.as_deref(),
        EventKind::UrlClick {
            message_id: event.message_id.clone(),
            recipient: event.recipient.clone(),
            url: event.url.clone(),
            action: match action {
                ClickAction::Redirected => "allowed",
                ClickAction::Warned => "warned",
                ClickAction::Blocked => "blocked",
            }
            .into(),
        },
    ));
    let link = escape(&event.url);
    let reason = escape(&event.reason);
    match action {
        ClickAction::Blocked => page(
            StatusCode::FORBIDDEN,
            &look,
            "This link has been blocked",
            &format!("This link was stopped because it is now known to be unsafe ({reason}). The link was <code>{link}</code>. If you think this is a mistake, contact your IT team."),
        ),
        ClickAction::Warned => page(
            StatusCode::OK,
            &look,
            "Check this link before you continue",
            &format!("We could not confirm that this link is safe ({reason}). It goes to <code>{link}</code>. Continue only if you expected it.</p><p><a class=\"button\" href=\"/u/{token}?proceed=1\" rel=\"noreferrer\">Continue to the site</a>"),
        ),
        ClickAction::Redirected => match HeaderValue::from_str(&event.url) {
            Ok(location) => (
                StatusCode::FOUND,
                [
                    (header::LOCATION, location),
                    (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                    (
                        header::REFERRER_POLICY,
                        HeaderValue::from_static("no-referrer"),
                    ),
                ],
            )
                .into_response(),
            Err(_) => page(
                StatusCode::BAD_REQUEST,
                &look,
                "This link is not valid",
                "The link cannot be followed.",
            ),
        },
    }
}

/// `detail` is HTML: callers escape anything that came from a message.
fn page(status: StatusCode, look: &Branding, title: &str, detail: &str) -> Response {
    brand::page(status, look, title, &format!("<p>{detail}</p>"))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}
