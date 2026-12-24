//! HTTP client for the two services here that receive mail content, the
//! sandbox and the language model.
//!
//! The configured URL is checked by the residency guard before every request
//! and so is every address its name resolves to when a connection is made, so
//! a DNS change cannot move it. Neither API redirects, so a redirect is never followed and
//! reads as an error. Certificates are always verified.
use currawong_core::ResidencyGuard;
use reqwest::{
    dns::{Addrs, Name, Resolve, Resolving},
    header::{HeaderValue, AUTHORIZATION},
    Method, RequestBuilder, Response,
};
use rustls::{ClientConfig, RootCertStore};
use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};
use url::Url;

pub(crate) struct Endpoint {
    /// Exactly as configured: residency overrides match the whole URL.
    base: Url,
    guard: Arc<ResidencyGuard>,
    client: reqwest::Client,
    authorization: Option<HeaderValue>,
}

/// Where the API credential comes from and how it is presented.
pub(crate) struct Credential<'a> {
    /// `Token` or `Bearer`.
    pub scheme: &'static str,
    pub file: Option<&'a Path>,
}

impl Endpoint {
    pub fn new(
        guard: Arc<ResidencyGuard>,
        url: &str,
        credential: Credential<'_>,
        ca_file: Option<&Path>,
        timeout: Duration,
    ) -> Result<Self, String> {
        let base = Url::parse(url).map_err(|err| format!("{url}: {err}"))?;
        guard.check_request(&base).map_err(|err| err.to_string())?;
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls_config(ca_file)?)
            .https_only(base.scheme() == "https")
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Pinned {
                base: base.clone(),
                guard: Arc::clone(&guard),
            })
            .connect_timeout(timeout.min(Duration::from_secs(10)))
            .timeout(timeout)
            .build()
            .map_err(|err| error_chain(&err))?;
        let authorization = credential
            .file
            .map(|path| authorization(credential.scheme, path))
            .transpose()?;
        Ok(Self {
            base,
            guard,
            client,
            authorization,
        })
    }

    /// A request for `path` below the configured URL.
    pub fn request(&self, method: Method, path: &str) -> Result<RequestBuilder, String> {
        self.guard
            .check_request(&self.base)
            .map_err(|err| err.to_string())?;
        let url = format!("{}{path}", self.base.as_str().trim_end_matches('/'));
        let request = self.client.request(method, url);
        Ok(match &self.authorization {
            Some(value) => request.header(AUTHORIZATION, value.clone()),
            None => request,
        })
    }
}

/// Resolves the endpoint's name and has the guard check the answer. The
/// connection then goes to one of those addresses: all of them, because the
/// first may be IPv6 on a network without it. Every request goes to that one
/// name.
struct Pinned {
    base: Url,
    guard: Arc<ResidencyGuard>,
}

impl Resolve for Pinned {
    fn resolve(&self, name: Name) -> Resolving {
        let (base, guard) = (self.base.clone(), Arc::clone(&self.guard));
        Box::pin(async move {
            let port = base.port_or_known_default().unwrap_or(443);
            let found: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), port))
                .await?
                .collect();
            // Checks every address, not only the one it returns.
            guard.pin(&base, &found)?;
            Ok(Box::new(found.into_iter()) as Addrs)
        })
    }
}

/// Never put the value in an error: it is a credential.
fn authorization(scheme: &str, path: &Path) -> Result<HeaderValue, String> {
    let text = std::fs::read_to_string(path).map_err(|err| format!("{}: {err}", path.display()))?;
    let token = text.trim();
    if token.is_empty() {
        return Err(format!("{} is empty", path.display()));
    }
    let mut value = HeaderValue::from_str(&format!("{scheme} {token}"))
        .map_err(|_| format!("{} does not hold a usable token", path.display()))?;
    value.set_sensitive(true);
    Ok(value)
}

/// Public web roots plus an optional private CA (PEM).
fn tls_config(ca_file: Option<&Path>) -> Result<ClientConfig, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = ca_file {
        let fail = |err: String| format!("{}: {err}", path.display());
        let pem = std::fs::read(path).map_err(|err| fail(err.to_string()))?;
        let certs = rustls_pemfile::certs(&mut pem.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| fail(err.to_string()))?;
        if certs.is_empty() {
            return Err(fail("no certificate found".into()));
        }
        for cert in certs {
            roots.add(cert).map_err(|err| fail(err.to_string()))?;
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|err| err.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// The body, or an error when it is longer than `max`.
pub(crate) async fn read_body(mut response: Response, max: usize) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| error_chain(&err))? {
        if body.len() + chunk.len() > max {
            return Err(format!("reply is longer than {max} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The full cause chain, so a residency refusal or a certificate error shows.
pub(crate) fn error_chain(err: &dyn std::error::Error) -> String {
    let mut out = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        out.push_str(": ");
        out.push_str(&cause.to_string());
        source = cause.source();
    }
    out
}

/// Text from another system, or from a message, made safe for notes and logs.
pub(crate) fn clean_text(text: &str, max_chars: usize) -> String {
    let words: Vec<&str> = text
        .split(|c: char| c.is_control() || c.is_whitespace())
        .filter(|word| !word.is_empty())
        .collect();
    words.join(" ").chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use currawong_core::config::ResidencyConfig;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// An HTTPS server on loopback with a self-signed `localhost`
    /// certificate. Returns its port and the certificate file.
    async fn https_server(dir: &Path) -> (u16, std::path::PathBuf) {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let ca_file = dir.join("ca.pem");
        std::fs::write(&ca_file, cert.pem()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der())),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    continue;
                };
                let mut buf = [0u8; 4096];
                let _ = tls.read(&mut buf).await;
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = tls.shutdown().await;
            }
        });
        (port, ca_file)
    }

    fn endpoint(url: &str, ca_file: Option<&Path>, residency: ResidencyConfig) -> Endpoint {
        let guard = Arc::new(ResidencyGuard::from_config(&residency).unwrap());
        let credential = Credential {
            scheme: "Bearer",
            file: None,
        };
        Endpoint::new(guard, url, credential, ca_file, Duration::from_secs(5)).unwrap()
    }

    #[tokio::test]
    async fn sandbox_and_llm_endpoint_verifies_certificates() {
        let dir = tempfile::tempdir().unwrap();
        let (port, ca_file) = https_server(dir.path()).await;
        let url = format!("https://localhost:{port}/v1");
        let get = |endpoint: Endpoint| async move {
            let request = endpoint.request(Method::GET, "/x").unwrap();
            request.send().await.map_err(|err| error_chain(&err))
        };
        let trusted = endpoint(&url, Some(&ca_file), ResidencyConfig::default());
        let response = get(trusted).await.unwrap();
        assert_eq!(read_body(response, 2).await.unwrap(), b"ok");
        let err = get(endpoint(&url, None, ResidencyConfig::default()))
            .await
            .unwrap_err();
        assert!(err.contains("certificate"), "{err}");
    }

    /// A name rule trusts DNS, so what the name resolves to is checked when
    /// the connection is made: here `localhost` with loopback not allowed.
    #[tokio::test]
    async fn sandbox_and_llm_endpoint_refuses_a_name_that_resolves_elsewhere() {
        let residency = ResidencyConfig {
            allowed_names: vec!["localhost".into()],
            allowed_cidrs: vec!["10.0.0.0/8".into()],
            ..ResidencyConfig::default()
        };
        let endpoint = endpoint("https://localhost:9/", None, residency);
        let request = endpoint.request(Method::GET, "/x").unwrap();
        let err = error_chain(&request.send().await.unwrap_err());
        assert!(err.contains("Australia"), "{err}");
    }

    #[test]
    fn sandbox_and_llm_text_is_cleaned_for_logs() {
        assert_eq!(clean_text("a\r\n\u{1b}[31m  b\tc", 100), "a [31m b c");
        assert_eq!(clean_text("héllo", 2), "hé");
    }
}
