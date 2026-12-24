//! Single sign-on with OpenID Connect: authorisation code flow with PKCE,
//! for Microsoft Entra ID, Google and other providers.
//!
//! Accounts are never created here. The first sign-in links an existing
//! account by address, and only when the provider vouches for the address
//! (`email_verified`, or `trust_email` for a directory the customer runs).
//! After that only the provider's subject counts, so somebody who later
//! acquires the same address elsewhere does not acquire the account.
use super::{random_token, same};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use currawong_core::config::OidcConfig;
use currawong_integrations::export::tls;
use currawong_store::Sealer;
use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

pub const FLOW_COOKIE: &str = "__Host-cw_oidc";
/// Time to finish signing in at the provider.
pub const FLOW_SECS: u32 = 10 * 60;
const METADATA_TTL: Duration = Duration::from_secs(3600);
/// An unknown key id fetches the keys again, at most this often.
const REFETCH_AFTER: Duration = Duration::from_secs(60);
const MAX_REPLY: usize = 1024 * 1024;

const ALGORITHMS: [Algorithm; 4] = [
    Algorithm::RS256,
    Algorithm::PS256,
    Algorithm::ES256,
    Algorithm::EdDSA,
];

#[derive(Debug, Clone, Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

struct Cached {
    metadata: Metadata,
    keys: JwkSet,
    at: Instant,
}

pub struct Provider {
    pub id: String,
    pub name: String,
    pub issuer: String,
    client_id: String,
    secret: Zeroizing<String>,
    trust_email: bool,
    http: reqwest::Client,
    cache: Mutex<Option<Cached>>,
}

/// What must come back with the browser. Sealed into a cookie, so the
/// gateway keeps nothing for sign-ins that are never finished.
#[derive(Serialize, Deserialize)]
struct Flow {
    provider: String,
    state: String,
    nonce: String,
    verifier: String,
    next: String,
    expires: i64,
}

/// The person a verified ID token names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub subject: String,
    /// Only when the provider vouches for it.
    pub email: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Claims {
    sub: String,
    nonce: Option<String>,
    azp: Option<String>,
    aud: serde_json::Value,
    email: Option<String>,
    /// Entra ID puts the sign-in name here and often has no `email`.
    preferred_username: Option<String>,
    /// A boolean, or a string from some providers.
    email_verified: Option<serde_json::Value>,
}

impl Provider {
    pub fn new(cfg: &OidcConfig) -> Result<Self, String> {
        let at = |err: String| format!("admin.oidc {}: {err}", cfg.id);
        let secret = std::fs::read_to_string(&cfg.client_secret_file)
            .map_err(|err| at(format!("{}: {err}", cfg.client_secret_file.display())))?;
        let tls = tls::client_config(cfg.ca_file.as_deref()).map_err(|err| at(err.to_string()))?;
        // No redirects: discovery, keys and tokens come from where the
        // provider says they do.
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|err| at(err.to_string()))?;
        Ok(Self {
            id: cfg.id.clone(),
            name: cfg.name.clone(),
            issuer: cfg.issuer.clone(),
            client_id: cfg.client_id.clone(),
            secret: Zeroizing::new(secret.trim().to_string()),
            trust_email: cfg.trust_email,
            http,
            cache: Mutex::new(None),
        })
    }

    async fn get<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T, String> {
        let reply = self.http.get(url).send().await;
        read(reply.map_err(|err| tls::error_chain(&err))?).await
    }

    /// The provider's endpoints and keys. `refresh` fetches them again.
    async fn metadata(&self, refresh: bool) -> Result<(Metadata, JwkSet), String> {
        let mut cache = self.cache.lock().await;
        if let Some(cached) = &*cache {
            let age = cached.at.elapsed();
            if age < METADATA_TTL && !(refresh && age >= REFETCH_AFTER) {
                return Ok((cached.metadata.clone(), cached.keys.clone()));
            }
        }
        let base = self.issuer.trim_end_matches('/');
        let metadata: Metadata = self
            .get(&format!("{base}/.well-known/openid-configuration"))
            .await?;
        // OpenID Connect Discovery section 4.3.
        if metadata.issuer != self.issuer {
            return Err(format!(
                "the provider calls itself {}, not {}",
                metadata.issuer, self.issuer
            ));
        }
        let keys: JwkSet = self.get(&metadata.jwks_uri).await?;
        *cache = Some(Cached {
            metadata: metadata.clone(),
            keys: keys.clone(),
            at: Instant::now(),
        });
        Ok((metadata, keys))
    }

    /// Where to send the browser, and the cookie value to send with it.
    pub async fn begin(
        &self,
        sealer: &Sealer,
        redirect_uri: &str,
        next: &str,
        now: i64,
    ) -> Result<(String, String), String> {
        let (metadata, _) = self.metadata(false).await?;
        let flow = Flow {
            provider: self.id.clone(),
            state: random_token(),
            nonce: random_token(),
            verifier: random_token(),
            next: next.into(),
            expires: now + i64::from(FLOW_SECS),
        };
        let mut url = Url::parse(&metadata.authorization_endpoint).map_err(|e| e.to_string())?;
        if url.scheme() != "https" {
            return Err("the provider's sign-in page is not https".into());
        }
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(flow.verifier.as_bytes()));
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", "openid email profile")
            .append_pair("state", &flow.state)
            .append_pair("nonce", &flow.nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        let plain = serde_json::to_vec(&flow).map_err(|err| err.to_string())?;
        let sealed = sealer
            .seal(FLOW_COOKIE, &plain)
            .map_err(|e| e.to_string())?;
        Ok((url.into(), URL_SAFE_NO_PAD.encode(sealed)))
    }

    /// Finish a sign-in: the identity, and the page to go to.
    pub async fn finish(
        &self,
        sealer: &Sealer,
        cookie: &str,
        state: &str,
        code: &str,
        redirect_uri: &str,
        now: i64,
    ) -> Result<(Identity, String), String> {
        let flow: Flow = URL_SAFE_NO_PAD
            .decode(cookie)
            .ok()
            .and_then(|sealed| sealer.open(FLOW_COOKIE, &sealed).ok())
            .and_then(|plain| serde_json::from_slice(&plain).ok())
            .ok_or("the sign-in cookie is missing or damaged")?;
        if flow.provider != self.id || !same(flow.state.as_bytes(), state.as_bytes()) {
            return Err("the reply does not belong to this sign-in".into());
        }
        if now > flow.expires {
            return Err("the sign-in took too long".into());
        }
        let (metadata, _) = self.metadata(false).await?;
        let body: String = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", code)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("client_id", &self.client_id)
            .append_pair("client_secret", &self.secret)
            .append_pair("code_verifier", &flow.verifier)
            .finish();
        let reply = self
            .http
            .post(&metadata.token_endpoint)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|err| tls::error_chain(&err))?;
        #[derive(Deserialize)]
        struct Tokens {
            id_token: String,
        }
        let tokens: Tokens = read(reply).await?;
        let identity = self.verify(&tokens.id_token, &flow.nonce).await?;
        Ok((identity, flow.next))
    }

    async fn verify(&self, token: &str, nonce: &str) -> Result<Identity, String> {
        let header = decode_header(token).map_err(|err| format!("ID token: {err}"))?;
        if !ALGORITHMS.contains(&header.alg) {
            return Err(format!("ID token: {:?} is not accepted", header.alg));
        }
        let (metadata, mut keys) = self.metadata(false).await?;
        let find = |keys: &JwkSet| match &header.kid {
            Some(kid) => keys.find(kid).cloned(),
            None if keys.keys.len() == 1 => keys.keys.first().cloned(),
            None => None,
        };
        let mut key = find(&keys);
        if key.is_none() {
            keys = self.metadata(true).await?.1;
            key = find(&keys);
        }
        let key = key.ok_or("ID token: signed with a key the provider does not publish")?;
        let key = DecodingKey::from_jwk(&key).map_err(|err| format!("provider key: {err}"))?;
        let mut rules = Validation::new(header.alg);
        rules.set_issuer(&[&metadata.issuer]);
        rules.set_audience(&[&self.client_id]);
        rules.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        let claims = decode::<Claims>(token, &key, &rules)
            .map_err(|err| format!("ID token: {err}"))?
            .claims;
        // OpenID Connect Core section 3.1.3.7.
        if claims.aud.as_array().is_some_and(|aud| aud.len() > 1)
            && claims.azp.as_deref() != Some(&self.client_id)
        {
            return Err("ID token: issued to another application".into());
        }
        let nonce_ok = claims
            .nonce
            .is_some_and(|given| same(given.as_bytes(), nonce.as_bytes()));
        if !nonce_ok {
            return Err("ID token: not made for this sign-in".into());
        }
        let vouched = match &claims.email_verified {
            Some(serde_json::Value::Bool(verified)) => *verified,
            Some(serde_json::Value::String(text)) => text == "true",
            _ => false,
        };
        let email = if vouched {
            claims.email
        } else if self.trust_email {
            claims.email.or(claims.preferred_username)
        } else {
            None
        };
        Ok(Identity {
            subject: claims.sub,
            email,
        })
    }
}

async fn read<T: serde::de::DeserializeOwned>(mut reply: reqwest::Response) -> Result<T, String> {
    let status = reply.status();
    let mut body = Vec::new();
    while let Some(chunk) = reply.chunk().await.map_err(|err| tls::error_chain(&err))? {
        if body.len() + chunk.len() > MAX_REPLY {
            return Err("the provider's reply is too large".into());
        }
        body.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        #[derive(Deserialize)]
        struct Refusal {
            error: Option<String>,
        }
        // The code only: a description can hold personal details.
        let code = serde_json::from_slice::<Refusal>(&body)
            .ok()
            .and_then(|refusal| refusal.error)
            .unwrap_or_default();
        return Err(format!("the provider answered {status} {code}"));
    }
    serde_json::from_slice(&body).map_err(|err| format!("the provider's reply: {err}"))
}
