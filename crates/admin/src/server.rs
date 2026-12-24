//! Serving the admin router: over HTTPS with the gateway's certificate, or
//! plain HTTP on loopback behind a TLS proxy. The mail listeners share this
//! process and its file descriptors, so connections are counted, and one
//! that does nothing is closed.
use axum::{extract::ConnectInfo, http::StatusCode, response::IntoResponse, Router};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::Semaphore,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// To send a request's headers, which includes waiting between requests.
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// For one whole request: reading its body, the work, and the answer.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// Connections at once, and from one address. A TLS proxy is one address, so
/// loopback has only the total.
const MAX_CONNECTIONS: usize = 512;
const MAX_PER_ADDRESS: usize = 64;

/// Asked for each connection, so a renewed certificate is used at once.
pub type Acceptor = Arc<dyn Fn() -> TlsAcceptor + Send + Sync>;

/// The connecting address, whichever listener accepted it.
#[derive(Debug, Clone, Copy)]
pub struct Peer(pub SocketAddr);

/// How long a connection may take over each thing.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub header: Duration,
    pub request: Duration,
    pub connections: usize,
    pub per_address: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            header: HEADER_TIMEOUT,
            request: REQUEST_TIMEOUT,
            connections: MAX_CONNECTIONS,
            per_address: MAX_PER_ADDRESS,
        }
    }
}

pub async fn serve(
    listener: TcpListener,
    acceptor: Option<Acceptor>,
    app: Router,
    shutdown: CancellationToken,
) -> std::io::Result<()> {
    serve_within(listener, acceptor, app, shutdown, Limits::default()).await
}

/// [`serve`] with other limits.
pub async fn serve_within(
    listener: TcpListener,
    acceptor: Option<Acceptor>,
    app: Router,
    shutdown: CancellationToken,
    limits: Limits,
) -> std::io::Result<()> {
    let slots = Arc::new(Semaphore::new(limits.connections));
    let addresses = Addresses::default();
    loop {
        let accepted = tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            accepted = listener.accept() => accepted,
        };
        let (stream, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(err) => {
                // Out of file descriptors, for example: wait, do not spin.
                tracing::warn!(%err, "admin listener could not accept");
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
        };
        // Closed rather than left waiting: an accepted connection that waits
        // for a slot costs as much as one that has it.
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            tracing::warn!(%peer, "admin connection refused: too many are open");
            continue;
        };
        let Some(place) = addresses.enter(peer.ip(), limits.per_address) else {
            tracing::warn!(%peer, "admin connection refused: too many from this address");
            continue;
        };
        let (app, acceptor, shutdown) = (app.clone(), acceptor.clone(), shutdown.clone());
        tokio::spawn(async move {
            let _held = (slot, place);
            match acceptor {
                None => connection(stream, peer, app, shutdown, limits).await,
                Some(acceptor) => {
                    let shake = acceptor().accept(stream);
                    match tokio::time::timeout(HANDSHAKE_TIMEOUT, shake).await {
                        Ok(Ok(stream)) => connection(stream, peer, app, shutdown, limits).await,
                        Ok(Err(err)) => tracing::debug!(%peer, %err, "admin TLS handshake failed"),
                        Err(_) => tracing::debug!(%peer, "admin TLS handshake timed out"),
                    }
                }
            }
        });
    }
}

async fn connection(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    peer: SocketAddr,
    app: Router,
    shutdown: CancellationToken,
    limits: Limits,
) {
    let service = hyper::service::service_fn(move |mut req: hyper::Request<_>| {
        req.extensions_mut().insert(ConnectInfo(Peer(peer)));
        let answer = app.clone().oneshot(req);
        async move {
            match tokio::time::timeout(limits.request, answer).await {
                Ok(answer) => answer,
                Err(_) => Ok(StatusCode::REQUEST_TIMEOUT.into_response()),
            }
        }
    });
    let served = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header)
        .serve_connection(TokioIo::new(stream), service);
    tokio::pin!(served);
    let result = tokio::select! {
        result = served.as_mut() => result,
        _ = shutdown.cancelled() => {
            // Finish the request under way, then close.
            served.as_mut().graceful_shutdown();
            served.await
        }
    };
    if let Err(err) = result {
        tracing::debug!(%peer, %err, "admin connection ended");
    }
}

/// Open connections by client address.
#[derive(Clone, Default)]
struct Addresses(Arc<Mutex<HashMap<IpAddr, usize>>>);

struct Place(Addresses, IpAddr);

impl Addresses {
    fn enter(&self, ip: IpAddr, most: usize) -> Option<Place> {
        let ip = ip.to_canonical();
        let mut open = self.0.lock().unwrap_or_else(|err| err.into_inner());
        let count = open.entry(ip).or_default();
        if *count >= most && !ip.is_loopback() {
            return None;
        }
        *count += 1;
        Some(Place(self.clone(), ip))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut open = self.0 .0.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(count) = open.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.1);
            }
        }
    }
}
