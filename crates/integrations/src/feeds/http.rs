//! Feed downloads. They fetch lists and send nothing about any message, so
//! they are not residency content endpoints, but a feed decides what mail is
//! blocked: the server is always verified, or on the operator's own network.
use super::FeedError;
use crate::export::tls;
use currawong_core::{
    config::{FeedConfig, TOKEN_PLACEHOLDER},
    Secret,
};
use ipnet::IpNet;
use reqwest::header::{HeaderMap, ACCEPT};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    time::Duration,
};
use url::{Host, Url};

const MAX_REDIRECTS: usize = 5;

enum Auth {
    None,
    Basic(String, Secret<String>),
    Bearer(Secret<String>),
}

/// The settings of one feed with its files read. Built for every import, so
/// a renewed password or certificate is used without a restart.
pub struct Client {
    http: reqwest::Client,
    pub url: Url,
    auth: Auth,
    max_bytes: u64,
}

pub struct Response {
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

/// Reads and parses every file the feed names, without touching the network.
pub fn check(cfg: &FeedConfig) -> Result<(), FeedError> {
    read_files(cfg).map(|_| ())
}

fn read_files(cfg: &FeedConfig) -> Result<(Url, Auth, rustls::ClientConfig), FeedError> {
    let token = cfg.token_file.as_deref().map(read_secret).transpose()?;
    let url = cfg
        .request_url(token.as_ref().map(|token| token.expose().as_str()))
        .map_err(FeedError::Config)?;
    let auth = match (&cfg.username, &cfg.password_file, token) {
        (Some(user), Some(path), _) => Auth::Basic(user.clone(), read_secret(path)?),
        (_, _, Some(token)) if !cfg.url.contains(TOKEN_PLACEHOLDER) => Auth::Bearer(token),
        _ => Auth::None,
    };
    let config = |err: String| FeedError::Config(err);
    let builder = tls::verifying(cfg.ca_file.as_deref()).map_err(|err| config(err.to_string()))?;
    let mut tls = match (&cfg.client_cert, &cfg.client_key) {
        (Some(cert), Some(key)) => builder
            .with_client_auth_cert(read_certs(cert)?, read_key(key)?)
            .map_err(|err| config(format!("{}: {err}", cert.display())))?,
        _ => builder.with_no_client_auth(),
    };
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((url, auth, tls))
}

impl Client {
    /// `on_premises` are the networks a plain http feed may be on.
    pub async fn open(cfg: &FeedConfig, on_premises: &[IpNet]) -> Result<Self, FeedError> {
        let (url, auth, tls) = read_files(cfg)?;
        let plain = url.scheme() == "http";
        let mut builder = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .https_only(!plain)
            .no_proxy()
            .user_agent("currawong")
            // Another host was not configured, and must not be sent the
            // credentials. A feed that moved is a configuration change.
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                let same = attempt
                    .previous()
                    .last()
                    .is_some_and(|last| last.origin() == attempt.url().origin());
                if !same {
                    attempt.error("redirected to another host: configure the new URL")
                } else if attempt.previous().len() > MAX_REDIRECTS {
                    attempt.error("too many redirects")
                } else {
                    attempt.follow()
                }
            }))
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(300));
        if plain {
            let (host, addresses) = resolve(&url).await?;
            let inside = |addr: &SocketAddr| on_premises.iter().any(|net| net.contains(&addr.ip()));
            if addresses.is_empty() || !addresses.iter().all(inside) {
                return Err(FeedError::Config(format!(
                    "{host} is not on this network (residency.allowed_cidrs), so its feed must use https"
                )));
            }
            // Connect to what was checked, whatever DNS says next.
            builder = builder.resolve_to_addrs(&host, &addresses);
        }
        Ok(Self {
            http: builder.build().map_err(transport)?,
            url,
            auth,
            max_bytes: cfg.max_download_bytes,
        })
    }

    pub async fn get(&self, url: Url, accept: &str) -> Result<Response, FeedError> {
        let request = self.http.get(url).header(ACCEPT, accept);
        let request = match &self.auth {
            Auth::None => request,
            Auth::Basic(user, password) => request.basic_auth(user, Some(password.expose())),
            Auth::Bearer(token) => request.bearer_auth(token.expose()),
        };
        let mut response = request.send().await.map_err(transport)?;
        let status = response.status();
        if !status.is_success() {
            return Err(FeedError::Response(match status.as_u16() {
                401 | 403 => format!("{status}: check the credentials and any address allow list"),
                406 => format!("{status}: the server does not speak TAXII 2.1"),
                _ => status.to_string(),
            }));
        }
        let too_big = || {
            FeedError::Response(format!(
                "larger than max_download_bytes ({})",
                self.max_bytes
            ))
        };
        if response
            .content_length()
            .is_some_and(|len| len > self.max_bytes)
        {
            return Err(too_big());
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(transport)? {
            if (body.len() + chunk.len()) as u64 > self.max_bytes {
                return Err(too_big());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Response {
            headers: response.headers().clone(),
            body,
        })
    }
}

/// Without the URL, which may hold a key.
fn transport(err: reqwest::Error) -> FeedError {
    FeedError::Transport(tls::error_chain(&err.without_url()))
}

async fn resolve(url: &Url) -> Result<(String, Vec<SocketAddr>), FeedError> {
    let port = url.port_or_known_default().unwrap_or(80);
    let literal = |ip: IpAddr| (ip.to_string(), vec![SocketAddr::new(ip, port)]);
    match url.host() {
        Some(Host::Ipv4(ip)) => Ok(literal(ip.into())),
        Some(Host::Ipv6(ip)) => Ok(literal(ip.into())),
        Some(Host::Domain(name)) => {
            let found = tokio::net::lookup_host((name, port))
                .await
                .map_err(|err| FeedError::Transport(format!("resolve {name}: {err}")))?;
            Ok((name.to_string(), found.collect()))
        }
        None => Err(FeedError::Config("url has no host".into())),
    }
}

fn read_file(path: &Path) -> Result<Vec<u8>, FeedError> {
    std::fs::read(path).map_err(|err| FeedError::Config(format!("{}: {err}", path.display())))
}

fn read_secret(path: &Path) -> Result<Secret<String>, FeedError> {
    let invalid = |what: &str| FeedError::Config(format!("{}: {what}", path.display()));
    let text = String::from_utf8(read_file(path)?).map_err(|_| invalid("is not text"))?;
    match text.trim() {
        "" => Err(invalid("is empty")),
        text => Ok(Secret::new(text.to_string())),
    }
}

fn read_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, FeedError> {
    let certs = rustls_pemfile::certs(&mut read_file(path)?.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| FeedError::Config(format!("{}: {err}", path.display())))?;
    if certs.is_empty() {
        return Err(FeedError::Config(format!(
            "{}: no certificate in this file",
            path.display()
        )));
    }
    Ok(certs)
}

fn read_key(path: &Path) -> Result<PrivateKeyDer<'static>, FeedError> {
    rustls_pemfile::private_key(&mut read_file(path)?.as_slice())
        .map_err(|err| FeedError::Config(format!("{}: {err}", path.display())))?
        .ok_or_else(|| {
            FeedError::Config(format!("{}: no private key in this file", path.display()))
        })
}
