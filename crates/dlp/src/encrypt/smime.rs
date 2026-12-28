//! S/MIME enveloped-data (RFC 8551, RFC 5652): the message content goes in
//! an `application/pkcs7-mime` part, encrypted with AES-256-CBC under a
//! random key that is wrapped with each recipient's RSA public key. The
//! routing headers stay readable; `Content-*` headers move inside.
//!
//! The structures are the `cms` crate's ASN.1 types and the cryptography is
//! `aws-lc-rs`, so the gateway does not link a system OpenSSL. Recipient keys
//! must be RSA of 2048 to 8192 bits.
use super::{field_name, split_message};
use aws_lc_rs::{
    cipher::{PaddedBlockEncryptingKey, UnboundCipherKey, AES_256, AES_256_KEY_LEN},
    rsa::{Pkcs1PublicEncryptingKey, PublicEncryptingKey},
};
use base64::Engine;
use cms::{
    cert::IssuerAndSerialNumber,
    content_info::{CmsVersion, ContentInfo},
    enveloped_data::{
        EncryptedContentInfo, EnvelopedData, KeyTransRecipientInfo, RecipientIdentifier,
        RecipientInfo, RecipientInfos,
    },
};
use sha2::{Digest, Sha256};
use std::path::Path;
use x509_cert::{
    der::{asn1::OctetString, oid::ObjectIdentifier, Any, Decode, DecodePem, Encode},
    ext::pkix::{name::GeneralName, BasicConstraints, KeyUsage, SubjectAltName},
    name::Name,
    spki::AlgorithmIdentifierOwned,
    Certificate,
};
use zeroize::Zeroizing;

/// id-envelopedData, RFC 5652 section 6.
const ID_ENVELOPED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.3");
/// id-data, RFC 5652 section 4.
const ID_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
/// rsaEncryption (PKCS#1 v1.5), RFC 3370 section 4.2.1.
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
/// aes256-CBC, RFC 3565 section 4.1.
const AES256_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.42");

/// emailAddress in a name, RFC 2985 section 5.2.1.
const EMAIL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.1");
/// commonName and organizationName, RFC 5280 appendix A.1.
const COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const ORGANISATION: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.10");

#[derive(Debug, thiserror::Error)]
pub enum SmimeError {
    #[error("certificate for {0}: {1}")]
    Certificate(String, String),
    #[error("certificate for {0} has expired or is not yet valid")]
    NotValid(String),
    #[error("S/MIME encryption failed: {0}")]
    Encrypt(String),
}

/// A recipient's certificate, checked to hold an RSA key.
pub struct Recipient {
    pub address: String,
    /// Unix seconds.
    pub expires_at: u64,
    cert: Certificate,
    key: Pkcs1PublicEncryptingKey,
}

/// Every certificate in `dir`: the address, and when it expires or why it is of
/// no use. A file that is not named after an address is somebody's note.
pub fn survey(dir: &Path, now: u64) -> std::io::Result<Vec<(String, Result<u64, SmimeError>)>> {
    let mut all = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        let address = name.strip_suffix(".pem").filter(|a| a.contains('@'));
        let Some(address) = address else { continue };
        let found = Recipient::find(dir, address, now).transpose();
        if let Some(found) = found {
            all.push((
                address.to_string(),
                found.map(|recipient| recipient.expires_at),
            ));
        }
    }
    all.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(all)
}

impl Recipient {
    /// PEM or DER. The certificate must be valid at `now` (Unix seconds).
    pub fn from_bytes(address: &str, bytes: &[u8], now: u64) -> Result<Self, SmimeError> {
        let bad = |err: String| SmimeError::Certificate(address.to_string(), err);
        let cert = if bytes.starts_with(b"-----BEGIN") {
            Certificate::from_pem(bytes).map_err(|err| bad(err.to_string()))?
        } else {
            Certificate::from_der(bytes).map_err(|err| bad(err.to_string()))?
        };
        let validity = &cert.tbs_certificate.validity;
        let (from, until) = (
            validity.not_before.to_unix_duration().as_secs(),
            validity.not_after.to_unix_duration().as_secs(),
        );
        if now < from || now > until {
            return Err(SmimeError::NotValid(address.to_string()));
        }
        let spki = cert
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(|err| bad(err.to_string()))?;
        let key = PublicEncryptingKey::from_der(&spki)
            .ok()
            .and_then(|key| Pkcs1PublicEncryptingKey::new(key).ok())
            .ok_or_else(|| {
                bad("only RSA certificates with keys of 2048 to 8192 bits are supported".into())
            })?;
        Ok(Self {
            address: address.to_string(),
            expires_at: until,
            cert,
            key,
        })
    }

    /// `<dir>/<address>.pem`, the address in lower case. `None` when there
    /// is no file for that address.
    pub fn find(dir: &Path, address: &str, now: u64) -> Result<Option<Self>, SmimeError> {
        let name = address.trim().to_ascii_lowercase();
        // The address becomes a file name: no separators, no hidden files.
        if name.is_empty() || name.starts_with('.') || name.contains(['/', '\\', '\0']) {
            return Ok(None);
        }
        match std::fs::read(dir.join(format!("{name}.pem"))) {
            Ok(bytes) => Self::from_bytes(address, &bytes, now).map(Some),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(SmimeError::Certificate(
                address.to_string(),
                err.to_string(),
            )),
        }
    }
}

/// A certificate that somebody gives us for a recipient, checked more closely
/// than one in the directory: nobody may look at it again before mail is
/// encrypted with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upload {
    /// The one certificate, whatever came with it in the file.
    pub pem: String,
    /// Unix seconds.
    pub expires_at: u64,
    pub issuer: String,
    /// SHA-256, as other programs show it.
    pub fingerprint: String,
    /// The email addresses it was issued to, in lower case.
    pub names: Vec<String>,
}

impl Upload {
    /// PEM or DER. Of several in a PEM file, such as a chain, the one for
    /// `address`. The error is for whoever chose the file.
    pub fn read(address: &str, bytes: &[u8], now: u64) -> Result<Self, String> {
        const NOT_ONE: &str = "this is not a certificate: choose a .pem, .crt or .cer file";
        let text = String::from_utf8_lossy(bytes);
        if text.contains("PRIVATE KEY-----") {
            return Err(
                "this file has a private key in it, which only its owner should have: ask for the \
                 certificate alone"
                    .into(),
            );
        }
        let files = match text.contains("-----BEGIN") {
            true => pem_blocks(&text),
            false => vec![bytes.to_vec()],
        };
        let certs: Vec<(Vec<u8>, Certificate)> = files
            .into_iter()
            .filter_map(|der| Certificate::from_der(&der).ok().map(|cert| (der, cert)))
            .collect();
        let address = address.trim().to_lowercase();
        let until = |cert: &Certificate| {
            let validity = &cert.tbs_certificate.validity;
            validity.not_after.to_unix_duration().as_secs()
        };
        let (der, cert) = certs
            .iter()
            .min_by_key(|(_, cert)| {
                let named = names(cert).contains(&address);
                (!named, now > until(cert), is_ca(cert), !encrypts(cert))
            })
            .ok_or(NOT_ONE)?;
        if now > until(cert) {
            return Err("this certificate has expired: ask for a new one".into());
        }
        let usable = Recipient::from_bytes(&address, der, now).map_err(|err| match err {
            SmimeError::NotValid(_) => "this certificate is not valid yet".into(),
            SmimeError::Certificate(_, why) => why,
            other => other.to_string(),
        })?;
        if !encrypts(cert) {
            return Err(
                "this certificate is not for encryption, only for signing: ask for the one that \
                 mail to them is encrypted with"
                    .into(),
            );
        }
        let issuer = &cert.tbs_certificate.issuer;
        let digest: Vec<String> = Sha256::digest(der)
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect();
        Ok(Self {
            pem: to_pem(der),
            expires_at: usable.expires_at,
            issuer: attribute(issuer, COMMON_NAME)
                .or_else(|| attribute(issuer, ORGANISATION))
                .unwrap_or_else(|| issuer.to_string())
                .chars()
                .take(200)
                .collect(),
            fingerprint: digest.join(":"),
            names: names(cert),
        })
    }
}

/// What is in each `CERTIFICATE` of a PEM file. Programs write notes between
/// them, and lines of any length.
fn pem_blocks(text: &str) -> Vec<Vec<u8>> {
    text.split("-----BEGIN CERTIFICATE-----")
        .skip(1)
        .filter_map(|part| part.split_once("-----END CERTIFICATE-----"))
        .filter_map(|(body, _)| {
            let body: String = body.split_whitespace().collect();
            base64::engine::general_purpose::STANDARD.decode(body).ok()
        })
        .collect()
}

/// The bytes as they came, so that the fingerprint stays the recipient's.
fn to_pem(der: &[u8]) -> String {
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for (at, c) in body.chars().enumerate() {
        if at > 0 && at % 64 == 0 {
            pem.push('\n');
        }
        pem.push(c);
    }
    pem + "\n-----END CERTIFICATE-----\n"
}

/// The first text of kind `oid` in a name.
fn attribute(name: &Name, oid: ObjectIdentifier) -> Option<String> {
    let mut all = name.0.iter().flat_map(|set| set.0.iter());
    let found = all.find(|one| one.oid == oid)?;
    let text = std::str::from_utf8(found.value.value()).ok()?.trim();
    (!text.is_empty() && !text.contains(char::is_control)).then(|| text.to_string())
}

fn names(cert: &Certificate) -> Vec<String> {
    let cert = &cert.tbs_certificate;
    let mut all: Vec<String> = attribute(&cert.subject, EMAIL).into_iter().collect();
    if let Ok(Some((_, SubjectAltName(others)))) = cert.get::<SubjectAltName>() {
        all.extend(others.iter().filter_map(|name| match name {
            GeneralName::Rfc822Name(address) => Some(address.to_string()),
            _ => None,
        }));
    }
    let mut all: Vec<String> = all.iter().map(|one| one.trim().to_lowercase()).collect();
    all.retain(|one| one.contains('@') && !one.contains(char::is_control));
    all.sort();
    all.dedup();
    all
}

/// Keys may be wrapped with it: it says so, or does not say what it is for.
fn encrypts(cert: &Certificate) -> bool {
    match cert.tbs_certificate.get::<KeyUsage>() {
        Ok(Some((_, usage))) => usage.key_encipherment(),
        Ok(None) => true,
        Err(_) => false,
    }
}

fn is_ca(cert: &Certificate) -> bool {
    let found = cert.tbs_certificate.get::<BasicConstraints>();
    matches!(found, Ok(Some((_, BasicConstraints { ca: true, .. }))))
}

/// The message with its content replaced by enveloped-data for `recipients`.
pub fn encrypt(raw: &[u8], recipients: &[Recipient]) -> Result<Vec<u8>, SmimeError> {
    if recipients.is_empty() {
        return Err(SmimeError::Encrypt("no recipients".into()));
    }
    let (fields, body) = split_message(raw);
    // The inner entity: the Content-* fields and the body, in canonical CRLF form.
    let mut inner = Vec::with_capacity(raw.len());
    let mut outer = Vec::new();
    for field in fields {
        let name = field_name(field);
        if name.starts_with("content-") {
            inner.extend_from_slice(&crlf(field));
        } else if name != "mime-version" {
            outer.extend_from_slice(&crlf(field));
        }
    }
    inner.extend_from_slice(b"\r\n");
    inner.extend_from_slice(&crlf(body));

    let enveloped = enveloped_data(inner, recipients)?;
    let der = ContentInfo {
        content_type: ID_ENVELOPED_DATA,
        content: Any::encode_from(&enveloped)
            .map_err(|err| SmimeError::Encrypt(err.to_string()))?,
    }
    .to_der()
    .map_err(|err| SmimeError::Encrypt(err.to_string()))?;

    outer.extend_from_slice(
        b"MIME-Version: 1.0\r\n\
          Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\"\r\n\
          Content-Transfer-Encoding: base64\r\n\
          Content-Disposition: attachment; filename=\"smime.p7m\"\r\n\r\n",
    );
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    for line in encoded.as_bytes().chunks(76) {
        outer.extend_from_slice(line);
        outer.extend_from_slice(b"\r\n");
    }
    Ok(outer)
}

/// `content` under a fresh AES-256 key, wrapped for every recipient.
fn enveloped_data(
    mut content: Vec<u8>,
    recipients: &[Recipient],
) -> Result<EnvelopedData, SmimeError> {
    let failed = |what: &'static str| move |_| SmimeError::Encrypt(what.into());
    let der = |err: x509_cert::der::Error| SmimeError::Encrypt(err.to_string());
    let mut cek = Zeroizing::new([0u8; AES_256_KEY_LEN]);
    aws_lc_rs::rand::fill(cek.as_mut()).map_err(failed("no random bytes"))?;

    let mut infos = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        let mut wrapped = vec![0u8; recipient.key.ciphertext_size()];
        let wrapped = recipient
            .key
            .encrypt(cek.as_ref(), &mut wrapped)
            .map_err(failed("key transport"))?;
        infos.push(RecipientInfo::Ktri(KeyTransRecipientInfo {
            // v0 with an issuer and serial number, RFC 5652 section 6.2.1.
            version: CmsVersion::V0,
            rid: RecipientIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
                issuer: recipient.cert.tbs_certificate.issuer.clone(),
                serial_number: recipient.cert.tbs_certificate.serial_number.clone(),
            }),
            key_enc_alg: AlgorithmIdentifierOwned {
                oid: RSA_ENCRYPTION,
                parameters: Some(Any::null()),
            },
            enc_key: OctetString::new(&*wrapped).map_err(der)?,
        }));
    }

    let cipher = UnboundCipherKey::new(&AES_256, cek.as_ref())
        .and_then(PaddedBlockEncryptingKey::cbc_pkcs7)
        .map_err(failed("content cipher"))?;
    // Encrypts in place with a random IV, so no clear copy is left behind.
    let context = cipher
        .encrypt(&mut content)
        .map_err(failed("content encryption"))?;
    let iv: &[u8] = (&context).try_into().map_err(failed("content IV"))?;
    Ok(EnvelopedData {
        version: CmsVersion::V0,
        originator_info: None,
        recip_infos: RecipientInfos::try_from(infos).map_err(der)?,
        encrypted_content: EncryptedContentInfo {
            content_type: ID_DATA,
            content_enc_alg: AlgorithmIdentifierOwned {
                oid: AES256_CBC,
                parameters: Some(
                    Any::encode_from(&OctetString::new(iv).map_err(der)?).map_err(der)?,
                ),
            },
            encrypted_content: Some(OctetString::new(content).map_err(der)?),
        },
        unprotected_attrs: None,
    })
}

/// Bare LF line endings become CRLF.
fn crlf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 16);
    let mut prev = 0u8;
    for &b in bytes {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::{
        cipher::{DecryptionContext, PaddedBlockDecryptingKey},
        encoding::{AsDer, Pkcs8V1Der},
        iv::FixedLength,
        rsa::{KeySize, Pkcs1PrivateDecryptingKey, PrivateDecryptingKey},
    };

    const NOW: u64 = 1_790_000_000;

    /// A self-signed RSA certificate generated for the test.
    fn identity(address: &str) -> (Pkcs1PrivateDecryptingKey, Vec<u8>) {
        let key = PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap();
        let der: Pkcs8V1Der = key.as_der().unwrap();
        let pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
            &der.as_ref().to_vec().into(),
            &rcgen::PKCS_RSA_SHA256,
        )
        .unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, address);
        params.not_before = rcgen::date_time_ymd(2025, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 1, 1);
        let cert = params.self_signed(&pair).unwrap();
        (
            Pkcs1PrivateDecryptingKey::new(key).unwrap(),
            cert.pem().into_bytes(),
        )
    }

    fn decrypt(message: &[u8], key: &Pkcs1PrivateDecryptingKey) -> Vec<u8> {
        let (_, body) = split_message(message);
        let text: String = String::from_utf8_lossy(body).split_whitespace().collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(text)
            .unwrap();
        let info = ContentInfo::from_der(&der).unwrap();
        assert_eq!(info.content_type, ID_ENVELOPED_DATA);
        let enveloped: EnvelopedData = info.content.decode_as().unwrap();
        // PKCS#1 v1.5 decryption with the wrong key returns random bytes
        // (implicit rejection), so try every recipient's key on the content.
        enveloped
            .recip_infos
            .0
            .iter()
            .find_map(|ri| {
                let RecipientInfo::Ktri(ktri) = ri else {
                    return None;
                };
                let mut cek = vec![0u8; key.min_output_size()];
                let cek = key.decrypt(ktri.enc_key.as_bytes(), &mut cek).ok()?;
                let content = &enveloped.encrypted_content;
                assert_eq!(content.content_enc_alg.oid, AES256_CBC);
                let iv: OctetString = content
                    .content_enc_alg
                    .parameters
                    .as_ref()
                    .unwrap()
                    .decode_as()
                    .unwrap();
                let iv = FixedLength::<16>::try_from(iv.as_bytes()).unwrap();
                let cipher = UnboundCipherKey::new(&AES_256, cek)
                    .and_then(PaddedBlockDecryptingKey::cbc_pkcs7)
                    .ok()?;
                let mut text = content.encrypted_content.as_ref()?.as_bytes().to_vec();
                let plain = cipher
                    .decrypt(&mut text, DecryptionContext::Iv128(iv))
                    .ok()?;
                plain.starts_with(b"Content-Type:").then(|| plain.to_vec())
            })
            .expect("a recipient info for this key")
    }

    const MESSAGE: &[u8] = b"From: payroll@example.com.au\r\n\
To: partner@partner.example.com.au\r\n\
Subject: Payroll\r\n\
MIME-Version: 1.0\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
TFN 123 456 782\r\n";

    #[test]
    fn encrypt_smime_round_trips_for_every_recipient() {
        let (alice, alice_pem) = identity("partner@partner.example.com.au");
        let (bob, bob_pem) = identity("audit@partner.example.com.au");
        let recipients = [
            Recipient::from_bytes("partner@partner.example.com.au", &alice_pem, NOW).unwrap(),
            Recipient::from_bytes("audit@partner.example.com.au", &bob_pem, NOW).unwrap(),
        ];
        let sealed = encrypt(MESSAGE, &recipients).unwrap();
        let text = String::from_utf8_lossy(&sealed);
        assert!(text.contains("Subject: Payroll\r\n"));
        assert!(text.contains("smime-type=enveloped-data"));
        assert!(!text.contains("123 456 782"));
        assert!(!text.contains("text/plain"));
        let expected = b"Content-Type: text/plain; charset=utf-8\r\n\r\nTFN 123 456 782\r\n";
        assert_eq!(decrypt(&sealed, &alice), expected);
        assert_eq!(decrypt(&sealed, &bob), expected);
    }

    #[test]
    fn encrypt_smime_finds_certificates_by_address() {
        let dir = tempfile::tempdir().unwrap();
        let (_, pem) = identity("partner@partner.example.com.au");
        std::fs::write(dir.path().join("partner@partner.example.com.au.pem"), &pem).unwrap();
        let found = Recipient::find(dir.path(), "Partner@Partner.example.com.au", NOW).unwrap();
        assert!(found.is_some());
        assert!(
            Recipient::find(dir.path(), "other@partner.example.com.au", NOW)
                .unwrap()
                .is_none()
        );
        assert!(Recipient::find(dir.path(), "../etc/passwd", NOW)
            .unwrap()
            .is_none());
        // Outside its validity period the certificate is refused.
        assert!(matches!(
            Recipient::from_bytes("partner@partner.example.com.au", &pem, 4_000_000_000),
            Err(SmimeError::NotValid(_))
        ));
    }

    #[test]
    fn encrypt_smime_refuses_non_rsa_certificates() {
        let pair = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .self_signed(&pair)
            .unwrap();
        let err = Recipient::from_bytes("a@example.com.au", cert.der(), NOW)
            .err()
            .unwrap();
        assert!(err.to_string().contains("only RSA"), "{err}");
    }

    #[test]
    fn encrypt_smime_surveys_the_certificates_there_are() {
        let dir = tempfile::tempdir().unwrap();
        let (_, pem) = identity("a@example.com.au");
        for name in ["a@example.com.au.pem", "ca.pem", "a@example.com.au.txt"] {
            std::fs::write(dir.path().join(name), &pem).unwrap();
        }
        std::fs::write(dir.path().join("b@example.com.au.pem"), b"not one").unwrap();
        let seen = |now| -> Vec<(String, Option<u64>)> {
            let all = survey(dir.path(), now).unwrap();
            all.into_iter()
                .map(|(who, state)| (who, state.ok()))
                .collect()
        };
        // 1 January 2035.
        let until = 2_051_222_400;
        assert_eq!(
            seen(NOW),
            [
                ("a@example.com.au".into(), Some(until)),
                ("b@example.com.au".into(), None)
            ]
        );
        assert_eq!(seen(until + 1)[0].1, None);
        assert!(survey(&dir.path().join("missing"), NOW).is_err());
    }

    fn sample(name: &str) -> String {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/smime");
        std::fs::read_to_string(format!("{dir}/{name}.pem")).unwrap()
    }

    #[test]
    fn an_uploaded_certificate_is_the_recipients_own_and_for_encryption() {
        let read = |text: &str| Upload::read("Ops@partner.example", text.as_bytes(), NOW);
        let (own, signing, ca) = (sample("ops"), sample("ops-signing"), sample("ca"));
        let found = read(&own).unwrap();
        assert_eq!(found.names, ["ops@partner.example"]);
        assert_eq!(found.issuer, "Example Partner CA");
        assert_eq!(found.fingerprint.len(), 95);
        // Whatever else is in the file, and in whatever order.
        let chain = format!("Bag Attributes\n{ca}\nsubject=x\n{signing}{own}");
        assert_eq!(read(&chain).unwrap(), found);
        // What is stored is what mail is encrypted with.
        let stored = Recipient::from_bytes("ops@partner.example", found.pem.as_bytes(), NOW);
        assert_eq!(stored.unwrap().expires_at, found.expires_at);
        // DER, as Windows exports it.
        let der = Certificate::from_pem(&found.pem).unwrap().to_der().unwrap();
        assert_eq!(
            Upload::read("ops@partner.example", &der, NOW).unwrap(),
            found
        );

        // Renewed, with the old one still in the file.
        let renewed = format!("{}{own}", sample("ops-old"));
        assert_eq!(read(&renewed).unwrap(), found);
        // One line, and something unreadable beside it.
        let body: String = own.lines().filter(|line| !line.starts_with('-')).collect();
        let long = format!(
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n\
             -----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"
        );
        assert_eq!(read(&long).unwrap(), found);
        // Never the authority's own because the recipient's will not do.
        let other = Upload::read(
            "boss@partner.example",
            format!("{signing}{ca}").as_bytes(),
            NOW,
        );
        assert!(other.unwrap_err().contains("only for signing"));

        let refused = |text: &str, now| Upload::read("ops@partner.example", text.as_bytes(), now);
        let why = |text: &str| refused(text, NOW).unwrap_err();
        assert!(why(&signing).contains("only for signing"));
        assert!(why("PK\x03\x04").contains("not a certificate"));
        assert!(why("").contains("not a certificate"));
        assert!(why("-----BEGIN PKCS7-----\nAAAA\n-----END PKCS7-----").contains("not a cert"));
        let key = format!("{own}-----BEGIN PRIVATE KEY-----\n");
        assert!(why(&key).contains("private key"));
        let late = refused(&own, found.expires_at + 1).unwrap_err();
        assert!(late.contains("has expired"), "{late}");
        assert!(refused(&own, 1).unwrap_err().contains("not valid yet"));
    }
}
