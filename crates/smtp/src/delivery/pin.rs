//! Certificate pins for Exchange routes: a verifier that accepts a pinned
//! certificate in place of a trusted chain, and one that keeps the
//! certificate a server presented so it can be reported.
use currawong_core::config::{CertPin, PinKind};
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_name,
    },
    crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
    CertificateError, DigitallySignedStruct, Error, SignatureScheme,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

/// The certificate a server presented, whether or not it was accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServerCertificate {
    /// Subject alternative names: DNS names and addresses.
    pub names: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    /// The value for `tls_pins` that pins this public key.
    pub key_pin: CertPin,
    /// The value for `tls_pins` that pins this exact certificate.
    pub certificate_pin: CertPin,
}

impl ServerCertificate {
    pub fn from_der(der: &[u8]) -> Result<Self, String> {
        let (_, cert) = X509Certificate::from_der(der).map_err(|err| err.to_string())?;
        let names = match cert.subject_alternative_name() {
            Ok(Some(san)) => san
                .value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(name) => Some(super::client::sanitise(name)),
                    GeneralName::IPAddress([a, b, c, d]) => Some(format!("{a}.{b}.{c}.{d}")),
                    GeneralName::IPAddress(bytes) => <[u8; 16]>::try_from(*bytes)
                        .ok()
                        .map(|v6| std::net::Ipv6Addr::from(v6).to_string()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        let pin = |kind, bytes: &[u8]| CertPin {
            kind,
            sha256: Sha256::digest(bytes).into(),
        };
        Ok(Self {
            names,
            not_before: cert.validity().not_before.to_datetime(),
            not_after: cert.validity().not_after.to_datetime(),
            key_pin: pin(PinKind::PublicKey, cert.public_key().raw),
            certificate_pin: pin(PinKind::Certificate, der),
        })
    }

    pub fn matches(&self, pins: &[CertPin]) -> bool {
        pins.contains(&self.key_pin) || pins.contains(&self.certificate_pin)
    }

    /// Whole days until it expires. Negative once it has.
    pub fn expiry_days(&self, now: OffsetDateTime) -> i64 {
        (self.not_after - now).whole_seconds().div_euclid(86_400)
    }
}

/// A pin replaces only the chain to a trusted root. The certificate must
/// still name the host and be in date, as on a route without pins.
#[derive(Debug)]
pub struct PinVerifier {
    pins: Vec<CertPin>,
    provider: Arc<CryptoProvider>,
}

impl PinVerifier {
    pub fn new(pins: Vec<CertPin>, provider: Arc<CryptoProvider>) -> Self {
        Self { pins, provider }
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let cert = ServerCertificate::from_der(end_entity)
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if !cert.matches(&self.pins) {
            return Err(Error::General(
                "the server certificate matches no tls_pins entry".into(),
            ));
        }
        verify_server_name(&ParsedCertificate::try_from(end_entity)?, server_name)?;
        let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        if now < cert.not_before.unix_timestamp() {
            return Err(Error::InvalidCertificate(CertificateError::NotValidYet));
        }
        if now > cert.not_after.unix_timestamp() {
            return Err(Error::InvalidCertificate(CertificateError::Expired));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Applies the route's own check and remembers the certificate and the
/// answer. It never accepts what the route would refuse.
#[derive(Debug)]
pub struct Recorder {
    /// `None` refuses every certificate: for reading one off a server without
    /// trusting it.
    inner: Option<Arc<dyn ServerCertVerifier>>,
    provider: Arc<CryptoProvider>,
    seen: Mutex<Option<Seen>>,
}

#[derive(Debug, Clone)]
pub struct Seen {
    pub certificate: Result<ServerCertificate, String>,
    pub error: Option<Error>,
}

impl Recorder {
    pub fn new(inner: Option<Arc<dyn ServerCertVerifier>>, provider: Arc<CryptoProvider>) -> Self {
        Self {
            inner,
            provider,
            seen: Mutex::new(None),
        }
    }

    pub fn seen(&self) -> Option<Seen> {
        let seen = self.seen.lock().unwrap_or_else(|err| err.into_inner());
        seen.clone()
    }
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let result = match &self.inner {
            Some(inner) => {
                inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
            }
            None => Err(Error::General("certificate read, not accepted".into())),
        };
        *self.seen.lock().unwrap_or_else(|err| err.into_inner()) = Some(Seen {
            certificate: ServerCertificate::from_der(end_entity),
            error: result.as_ref().err().cloned(),
        });
        result
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
