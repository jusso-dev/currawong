//! TLS 1.2 and 1.3 only, with certificate reload.
use arc_swap::ArcSwap;
use currawong_core::{
    telemetry::TLS_CERT_EXPIRY,
    vitals::{self, Certificate},
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    server::ServerConfig,
    version::{TLS12, TLS13},
};
use std::{fs::File, io::BufReader, path::Path, sync::Arc};
use tokio_rustls::TlsAcceptor;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("tls i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("no private key in {0}")]
    NoKey(String),
}

pub struct TlsManager {
    acceptor: ArcSwap<TlsAcceptor>,
    cert_path: std::path::PathBuf,
    key_path: std::path::PathBuf,
}

impl TlsManager {
    pub fn load(cert: &Path, key: &Path) -> Result<Self, TlsError> {
        let acceptor = build_acceptor(cert, key)?;
        Ok(Self {
            acceptor: ArcSwap::from_pointee(acceptor),
            cert_path: cert.to_path_buf(),
            key_path: key.to_path_buf(),
        })
    }

    pub fn reload(&self) -> Result<(), TlsError> {
        let acceptor = build_acceptor(&self.cert_path, &self.key_path)?;
        self.acceptor.store(Arc::new(acceptor));
        Ok(())
    }

    /// Reload from explicit paths. Used by SIGHUP and by tests.
    pub fn reload_from(&self, cert: &Path, key: &Path) -> Result<(), TlsError> {
        let acceptor = build_acceptor(cert, key)?;
        self.acceptor.store(Arc::new(acceptor));
        Ok(())
    }

    pub fn acceptor(&self) -> Arc<TlsAcceptor> {
        self.acceptor.load_full()
    }
}

pub fn build_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, TlsError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13, &TLS12])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(config)
}

fn build_acceptor(cert: &Path, key: &Path) -> Result<TlsAcceptor, TlsError> {
    let certs = load_certs(cert)?;
    let key = load_key(key)?;
    let validity = certs.first().and_then(|leaf| validity(leaf));
    let config = build_server_config(certs, key)?;
    // Only for a pair that loads: a refused reload keeps the old one in use.
    if let Some(found) = validity {
        metrics::gauge!(TLS_CERT_EXPIRY).set(found.until as f64);
        vitals::update(|now| now.certificate = Some(found));
        if found.until <= time::OffsetDateTime::now_utc().unix_timestamp() {
            tracing::warn!(cert = %cert.display(), "the TLS certificate has expired; clients that check it will not connect");
        }
    }
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// What is wrong with the pair in `tls.cert` and `tls.key`, for
/// `--check-config`. Not an error there: setup checks the configuration before
/// it makes the certificate.
pub fn problem(cert: &Path, key: &Path, now: i64) -> Option<String> {
    let loaded = load_certs(cert).and_then(|certs| {
        let validity = certs.first().and_then(|leaf| validity(leaf));
        build_server_config(certs, load_key(key)?)?;
        Ok(validity)
    });
    let found = match loaded {
        Err(err) => {
            let (cert, key) = (cert.display(), key.display());
            return Some(format!("{cert} and {key} do not load: {err}"));
        }
        Ok(validity) => validity?,
    };
    let left = found.until - now;
    if left <= 0 {
        return Some(format!("{} has expired", cert.display()));
    }
    let days = left / 86_400;
    let text = || format!("{} expires in {days} days", cert.display());
    found.ends_soon(now).then(text)
}

fn validity(leaf: &CertificateDer) -> Option<Certificate> {
    let (_, cert) = x509_parser::parse_x509_certificate(leaf).ok()?;
    Some(Certificate {
        from: cert.validity().not_before.timestamp(),
        until: cert.validity().not_after.timestamp(),
    })
}

pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(TlsError::Io)
}

pub fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, TlsError> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)?
        .ok_or_else(|| TlsError::NoKey(path.display().to_string()))
}

pub fn tls_labels(conn: &rustls::ServerConnection) -> (String, String) {
    let version = conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "unknown".into());
    let cipher = conn
        .negotiated_cipher_suite()
        .map(|suite| format!("{:?}", suite.suite()))
        .unwrap_or_else(|| "unknown".into());
    (version, cipher)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pair_that_does_not_load_or_is_about_to_expire_is_a_problem() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
        let now = time::OffsetDateTime::now_utc();
        let write = |days: i64| {
            let pair = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(vec!["gw.test".into()]).unwrap();
            params.not_before = now - time::Duration::days(100);
            params.not_after = now + time::Duration::days(days) + time::Duration::hours(1);
            std::fs::write(&cert, params.self_signed(&pair).unwrap().pem()).unwrap();
            std::fs::write(&key, pair.serialize_pem()).unwrap();
        };
        let found = || problem(&cert, &key, now.unix_timestamp());
        assert!(found().unwrap().contains("cert.pem"), "missing");
        write(14);
        assert_eq!(found(), None);
        write(13);
        assert!(found().unwrap().ends_with("cert.pem expires in 13 days"));
        write(-1);
        assert!(found().unwrap().ends_with("cert.pem has expired"));
        // The key of another certificate.
        write(90);
        let other = rcgen::KeyPair::generate().unwrap();
        std::fs::write(&key, other.serialize_pem()).unwrap();
        assert!(found().unwrap().contains("do not load"));
    }
}
