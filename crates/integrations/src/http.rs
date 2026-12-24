//! The HTTPS client under the mailbox providers.
//!
//! Every request checks its configured base URL with the residency guard, and
//! names resolve through the guard, so an on-premises name that DNS points
//! elsewhere is refused. Redirects are never followed: none of these APIs
//! uses them, and one would carry a token to another host.
use crate::{export::tls, mailbox::ProviderError};
use currawong_core::ResidencyGuard;
use reqwest::{
    dns::{Addrs, Name, Resolve, Resolving},
    Request,
};
use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};
use time::{format_description::well_known::Rfc2822, OffsetDateTime};
use url::Url;

/// A page of 999 directory users is about 1 MiB.
const MAX_BODY: usize = 16 * 1024 * 1024;
const MAX_TRIES: u32 = 4;
/// Longer waits go back to the caller, which has somewhere durable to wait.
const MAX_WAIT: Duration = Duration::from_secs(30);

pub(crate) struct Http {
    client: reqwest::Client,
    guard: Arc<ResidencyGuard>,
}

pub(crate) struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T, ProviderError> {
        // The parse error names a position, never the content.
        serde_json::from_slice(&self.body)
            .map_err(|err| ProviderError::Unreachable(format!("unexpected reply: {err}")))
    }
}

impl Http {
    /// `bases` are the only hosts this client can resolve.
    pub fn new(
        guard: Arc<ResidencyGuard>,
        bases: &[&Url],
        ca_file: Option<&Path>,
    ) -> Result<Self, ProviderError> {
        for base in bases {
            guard.check(base)?;
        }
        let refused = |err: String| ProviderError::Refused(err);
        let mut config = tls::client_config(ca_file).map_err(|err| refused(err.to_string()))?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let resolver = GuardedResolver {
            guard: Arc::clone(&guard),
            bases: bases.iter().map(|url| (*url).clone()).collect(),
        };
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(config)
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(resolver))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|err| refused(tls::error_chain(&err)))?;
        Ok(Self { client, guard })
    }

    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    /// Send `request`, waiting out short throttling (429, 503 and 504) as the
    /// server asks. `base` is the configured URL the request belongs to.
    pub async fn send(&self, base: &Url, request: Request) -> Result<Reply, ProviderError> {
        let mut tries = 0;
        loop {
            tries += 1;
            self.guard.check_request(base)?;
            let attempt = request
                .try_clone()
                .ok_or_else(|| ProviderError::Refused("request body cannot be resent".into()))?;
            let mut response = self.client.execute(attempt).await.map_err(unreachable)?;
            let status = response.status().as_u16();
            if matches!(status, 429 | 503 | 504) {
                let wait = response
                    .headers()
                    .get("retry-after")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| retry_after(value, OffsetDateTime::now_utc()))
                    .unwrap_or(Duration::from_secs(1 << tries));
                if tries < MAX_TRIES && wait <= MAX_WAIT {
                    tokio::time::sleep(wait).await;
                    continue;
                }
                return Err(ProviderError::Busy(wait));
            }
            if (300..400).contains(&status) {
                return Err(ProviderError::Refused(format!(
                    "{} answered with a redirect ({status}), which is not followed",
                    base.host_str().unwrap_or_default()
                )));
            }
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(unreachable)? {
                if body.len() + chunk.len() > MAX_BODY {
                    return Err(ProviderError::Refused(format!(
                        "reply is larger than {MAX_BODY} bytes"
                    )));
                }
                body.extend_from_slice(&chunk);
            }
            return Ok(Reply { status, body });
        }
    }
}

/// The URL holds a mailbox and a Message-ID, which the caller already knows.
fn unreachable(err: reqwest::Error) -> ProviderError {
    ProviderError::Unreachable(tls::error_chain(&err.without_url()))
}

/// Seconds, or an HTTP date.
fn retry_after(value: &str, now: OffsetDateTime) -> Option<Duration> {
    if let Ok(secs) = value.trim().parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let at = OffsetDateTime::parse(value.trim(), &Rfc2822).ok()?;
    Some((at - now).try_into().unwrap_or(Duration::ZERO))
}

/// `base` with path `segments` and `query` added, each percent-encoded.
pub(crate) fn endpoint(base: &Url, segments: &[&str], query: &[(&str, &str)]) -> Url {
    let mut url = base.clone();
    if let Ok(mut path) = url.path_segments_mut() {
        path.pop_if_empty().extend(segments);
    }
    if !query.is_empty() {
        // `%20`, not `+`: OData reads a plus sign as itself in some places.
        let text = query
            .iter()
            .map(|(key, value)| format!("{key}={}", encode(value)))
            .collect::<Vec<_>>()
            .join("&");
        url.set_query(Some(&text));
    }
    url
}

pub(crate) fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

struct GuardedResolver {
    guard: Arc<ResidencyGuard>,
    bases: Vec<Url>,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let guard = Arc::clone(&self.guard);
        let base = self
            .bases
            .iter()
            .find(|url| url.host_str() == Some(name.as_str()))
            .cloned();
        Box::pin(async move {
            let base = base.ok_or_else(|| format!("{} is not configured", name.as_str()))?;
            let port = base.port_or_known_default().unwrap_or(443);
            let found: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), port))
                .await?
                .collect();
            // Checks every address for an on-premises name, so any may be used.
            guard.pin(&base, &found)?;
            Ok(Box::new(found.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_takes_seconds_and_dates() {
        let now = OffsetDateTime::parse("Sun, 06 Nov 1994 08:49:07 GMT", &Rfc2822).unwrap();
        assert_eq!(retry_after("120", now), Some(Duration::from_secs(120)));
        assert_eq!(
            retry_after("Sun, 06 Nov 1994 08:49:37 GMT", now),
            Some(Duration::from_secs(30))
        );
        // A date that has passed means now.
        assert_eq!(
            retry_after("Sun, 06 Nov 1994 08:48:37 GMT", now),
            Some(Duration::ZERO)
        );
        assert_eq!(retry_after("soon", now), None);
    }

    #[test]
    fn endpoints_escape_every_value() {
        let base = Url::parse("https://graph.test/").unwrap();
        let url = endpoint(
            &base,
            &["v1.0", "users", "a/b?c"],
            &[("$filter", "x eq '<a+b&c#d>'")],
        );
        assert_eq!(
            url.as_str(),
            "https://graph.test/v1.0/users/a%2Fb%3Fc?$filter=x%20eq%20%27%3Ca%2Bb%26c%23d%3E%27"
        );
    }
}
