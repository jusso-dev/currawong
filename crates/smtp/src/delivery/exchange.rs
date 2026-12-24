//! TLS client settings for Exchange on-premises routes. Built from the
//! route's CA file or pins and its client certificate, and cached until one
//! of those files changes, so a renewed certificate is picked up without a
//! restart.
use super::{pin::Recorder, OutboundTls};
use currawong_core::config::{CertPin, Config, MailboxPlatform};
use rustls::{
    client::{danger::ServerCertVerifier, Resumption},
    ClientConfig,
};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::SystemTime,
};

/// What one Exchange route's TLS client settings are built from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExchangeTlsFiles {
    pub ca_file: Option<PathBuf>,
    /// Certificate and key presented to Exchange, for a domain secure
    /// (mutual TLS) Receive connector.
    pub client: Option<(PathBuf, PathBuf)>,
    /// Accept a certificate that matches one of these in place of a chain.
    pub pins: Vec<CertPin>,
}

/// One route's settings, ready to use.
pub struct ExchangeTls {
    pub config: Arc<ClientConfig>,
    verifier: Arc<dyn ServerCertVerifier>,
}

impl ExchangeTls {
    /// The same settings, for one probe that also keeps the certificate the
    /// server presents.
    pub fn recording(&self) -> (Arc<ClientConfig>, Arc<Recorder>) {
        record(&self.config, Some(Arc::clone(&self.verifier)))
    }
}

/// `config` with its certificate check replaced by a [`Recorder`] around `inner`.
pub fn record(
    config: &ClientConfig,
    inner: Option<Arc<dyn ServerCertVerifier>>,
) -> (Arc<ClientConfig>, Arc<Recorder>) {
    let mut config = config.clone();
    let recorder = Arc::new(Recorder::new(inner, Arc::clone(config.crypto_provider())));
    // A resumed session would skip the certificate check.
    config.resumption = Resumption::disabled();
    let verifier: Arc<dyn ServerCertVerifier> = recorder.clone();
    config.dangerous().set_certificate_verifier(verifier);
    (Arc::new(config), recorder)
}

impl ExchangeTlsFiles {
    /// The TLS files for an Exchange route; `None` for any other platform.
    pub fn from_platform(platform: &MailboxPlatform) -> Option<Self> {
        let MailboxPlatform::ExchangeOnPrem {
            ca_file, tls_pins, ..
        } = platform
        else {
            return None;
        };
        Some(Self {
            ca_file: ca_file.clone(),
            client: platform
                .client_identity()
                .map(|(cert, key)| (cert.to_path_buf(), key.to_path_buf())),
            pins: tls_pins.clone(),
        })
    }

    fn paths(&self) -> impl Iterator<Item = &PathBuf> {
        self.ca_file
            .iter()
            .chain(self.client.iter().flat_map(|(cert, key)| [cert, key]))
    }
}

type Stamps = Vec<SystemTime>;

#[derive(Default)]
pub struct ExchangeTlsCache {
    entries: Mutex<HashMap<ExchangeTlsFiles, (Stamps, Arc<ExchangeTls>)>>,
}

impl ExchangeTlsCache {
    /// WebPKI roots plus the CA file, or the pins, and the client certificate
    /// when set. Certificates are always verified.
    pub async fn config(
        &self,
        tls: &OutboundTls,
        files: &ExchangeTlsFiles,
    ) -> Result<Arc<ExchangeTls>, String> {
        let mut stamps = Vec::new();
        for path in files.paths() {
            let modified = tokio::fs::metadata(path)
                .await
                .and_then(|meta| meta.modified())
                .map_err(|err| format!("4.7.5 {}: {err}", path.display()))?;
            stamps.push(modified);
        }
        if let Some((seen, config)) = self.lock().get(files) {
            if *seen == stamps {
                return Ok(Arc::clone(config));
            }
        }
        let (tls, owned) = (tls.clone(), files.clone());
        let config = tokio::task::spawn_blocking(move || build(&tls, &owned))
            .await
            .map_err(|err| format!("4.7.5 TLS settings: {err}"))??;
        self.lock()
            .insert(files.clone(), (stamps, Arc::clone(&config)));
        Ok(config)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<ExchangeTlsFiles, (Stamps, Arc<ExchangeTls>)>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Parse the files and build the client settings. Fails on an unreadable or
/// empty CA file, a bad certificate or key, or a key that does not match its
/// certificate.
fn build(tls: &OutboundTls, files: &ExchangeTlsFiles) -> Result<Arc<ExchangeTls>, String> {
    let tls = match &files.ca_file {
        Some(path) => tls.with_ca_file(path)?,
        None => tls.clone(),
    };
    let config = match &files.client {
        Some((cert, key)) => tls.webpki_client_config(cert, key)?,
        None => tls.webpki_config()?,
    };
    let verifier = tls.verifier(&files.pins)?;
    let mut config = (*config).clone();
    let check = Arc::clone(&verifier);
    config.dangerous().set_certificate_verifier(check);
    Ok(Arc::new(ExchangeTls {
        config: Arc::new(config),
        verifier,
    }))
}

/// Build every Exchange route's TLS settings once at startup and in
/// `--check-config`, so a bad file is reported then rather than deferring
/// the domain's mail.
pub fn check_exchange_tls(cfg: &Config) -> Result<(), String> {
    let tls = OutboundTls::webpki();
    for route in &cfg.domains.routes {
        let Some(files) = route
            .platform
            .as_ref()
            .and_then(ExchangeTlsFiles::from_platform)
        else {
            continue;
        };
        build(&tls, &files).map_err(|err| format!("route {}: {err}", route.domain))?;
    }
    Ok(())
}
