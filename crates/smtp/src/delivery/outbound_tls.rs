//! TLS client settings for outbound SMTP and policy fetches. Certificates are
//! always verified: against WebPKI roots, or against DANE TLSA records.
use super::{
    dane::DaneVerifier,
    pin::PinVerifier,
    route::{is_public, valid_domain},
};
use crate::dns::Tlsa;
use currawong_core::config::CertPin;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use rustls::{
    client::{danger::ServerCertVerifier, WebPkiServerVerifier},
    crypto::CryptoProvider,
    pki_types::ServerName,
    version::{TLS12, TLS13},
    ClientConfig, RootCertStore,
};
use std::net::SocketAddr;
use std::{sync::Arc, time::Duration};

#[derive(Clone)]
pub struct OutboundTls {
    roots: Arc<RootCertStore>,
    provider: Arc<CryptoProvider>,
}

impl OutboundTls {
    /// The Mozilla root programme, as shipped in `webpki-roots`.
    pub fn webpki() -> Self {
        Self::with_roots(RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
    }

    /// A different trust store, for private PKI or tests.
    pub fn with_roots(roots: RootCertStore) -> Self {
        Self {
            roots: Arc::new(roots),
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        }
    }

    /// These roots plus the CA certificates in a PEM file, for a route to a
    /// private PKI (an Exchange server's internal CA).
    pub fn with_ca_file(&self, path: &std::path::Path) -> Result<Self, String> {
        let certs = crate::tls::load_certs(path)
            .map_err(|err| format!("4.7.5 ca_file {}: {err}", path.display()))?;
        if certs.is_empty() {
            return Err(format!(
                "4.7.5 ca_file {} holds no certificates",
                path.display()
            ));
        }
        let mut roots = (*self.roots).clone();
        for cert in certs {
            roots
                .add(cert)
                .map_err(|err| format!("4.7.5 ca_file {}: {err}", path.display()))?;
        }
        Ok(Self {
            roots: Arc::new(roots),
            provider: Arc::clone(&self.provider),
        })
    }

    /// WebPKI: the chain must lead to a trusted root and name the host.
    pub fn webpki_config(&self) -> Result<Arc<ClientConfig>, String> {
        let config = ClientConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_protocol_versions(&[&TLS13, &TLS12])
            .map_err(|err| err.to_string())?
            .with_root_certificates(Arc::clone(&self.roots))
            .with_no_client_auth();
        Ok(Arc::new(config))
    }

    /// WebPKI, presenting the certificate chain and key in two PEM files when
    /// the server asks for one (Exchange domain secure mail).
    pub fn webpki_client_config(
        &self,
        cert: &std::path::Path,
        key: &std::path::Path,
    ) -> Result<Arc<ClientConfig>, String> {
        let certs = crate::tls::load_certs(cert)
            .map_err(|err| format!("4.7.5 client_cert {}: {err}", cert.display()))?;
        if certs.is_empty() {
            return Err(format!(
                "4.7.5 client_cert {} holds no certificates",
                cert.display()
            ));
        }
        let key = crate::tls::load_key(key)
            .map_err(|err| format!("4.7.5 client_key {}: {err}", key.display()))?;
        let config = ClientConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_protocol_versions(&[&TLS13, &TLS12])
            .map_err(|err| err.to_string())?
            .with_root_certificates(Arc::clone(&self.roots))
            .with_client_auth_cert(certs, key)
            .map_err(|err| format!("4.7.5 client certificate: {err}"))?;
        Ok(Arc::new(config))
    }

    /// The check a server certificate gets on an Exchange route: a chain to
    /// these roots or, when there are pins, a match with one of them.
    pub fn verifier(&self, pins: &[CertPin]) -> Result<Arc<dyn ServerCertVerifier>, String> {
        if !pins.is_empty() {
            let provider = Arc::clone(&self.provider);
            return Ok(Arc::new(PinVerifier::new(pins.to_vec(), provider)));
        }
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::clone(&self.roots),
            Arc::clone(&self.provider),
        )
        .build()
        .map_err(|err| err.to_string())?;
        Ok(verifier)
    }

    /// DANE: the chain must match one of `records` (already filtered to the
    /// usable ones).
    pub fn dane_config(
        &self,
        records: Vec<Tlsa>,
        names: Vec<ServerName<'static>>,
    ) -> Result<Arc<ClientConfig>, String> {
        let verifier = DaneVerifier::new(records, names, Arc::clone(&self.provider));
        let config = ClientConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_protocol_versions(&[&TLS13, &TLS12])
            .map_err(|err| err.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        Ok(Arc::new(config))
    }

    /// HTTPS client for MTA-STS policies and TLS-RPT uploads. No redirects
    /// (RFC 8461 section 3.3), the same WebPKI roots, and names resolve only
    /// to public addresses unless `allow_private` (`delivery.allow_private_mx`).
    /// Proxies from the environment are ignored: they would do the resolving.
    pub fn http_client(&self, allow_private: bool) -> Result<reqwest::Client, String> {
        let mut config = (*self.webpki_config()?).clone();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        reqwest::Client::builder()
            .use_preconfigured_tls(config)
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(PublicResolver { allow_private })
            .connect_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|err| err.to_string())
    }
}

/// Resolves with the system resolver, then drops loopback, private and other
/// non-public addresses, so a policy or report host cannot aim us inward.
struct PublicResolver {
    allow_private: bool,
}

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow_private = self.allow_private;
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 443))
                .await?
                .filter(|addr| allow_private || is_public(&addr.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(format!("{host} has no public address").into());
            }
            let addrs: Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

/// The only URLs policy fetches and report uploads may use: `https`, a plain
/// host name (no address literal, user or odd port) and port 443.
///
/// No residency check, by design: these hosts are chosen by the recipient
/// domain's DNS, like the MX itself, and carry no stored content beyond what
/// delivery sends. See docs/residency.md.
pub fn checked_url(url: &str) -> Result<reqwest::Url, String> {
    let parsed = reqwest::Url::parse(url).map_err(|err| format!("{url}: {err}"))?;
    let host_ok = matches!(parsed.host(), Some(url::Host::Domain(host)) if valid_domain(host));
    if parsed.scheme() != "https"
        || !host_ok
        || parsed.port().is_some_and(|port| port != 443)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(format!(
            "{url}: not an https URL on port 443 of a host name"
        ));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_host_names_on_443() {
        assert!(checked_url("https://mta-sts.example.test/.well-known/mta-sts.txt").is_ok());
        assert!(checked_url("https://reports.example.test:443/tlsrpt").is_ok());
        for bad in [
            "http://reports.example.test/",
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://reports.example.test:8443/",
            "https://user:pw@reports.example.test/",
            "https://169.254.169.254/latest",
        ] {
            assert!(checked_url(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn the_http_resolver_drops_private_addresses() {
        let name: Name = "localhost".parse().unwrap();
        assert!(PublicResolver {
            allow_private: false
        }
        .resolve(name)
        .await
        .is_err());
        let name: Name = "localhost".parse().unwrap();
        let addrs: Vec<_> = PublicResolver {
            allow_private: true,
        }
        .resolve(name)
        .await
        .unwrap()
        .collect();
        assert!(!addrs.is_empty());
    }
}
