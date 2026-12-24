//! Where the mailbox providers get their secrets, and the access tokens they
//! trade them for. Neither ever appears in `Debug` output or an error.
use crate::mailbox::ProviderError;
use currawong_core::{config::MailboxesConfig, Secret};
use currawong_store::{SecretStore, StoreError};
use std::{
    collections::HashMap,
    future::Future,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

/// Names in the sealed store. Whoever saves a secret, such as the admin UI,
/// uses the same ones.
pub fn m365_secret(tenant: &str) -> String {
    format!("m365/{tenant}/client_secret")
}

pub fn google_secret(tenant: &str) -> String {
    format!("google_workspace/{tenant}/service_account_key")
}

pub fn ews_secret(tenant: &str) -> String {
    format!("exchange_ews/{tenant}/password")
}

/// Secrets the configuration relies on that nobody has entered yet.
pub fn missing(cfg: &MailboxesConfig, secrets: &SecretStore) -> Result<Vec<String>, StoreError> {
    let stored = |file: &Option<PathBuf>, name: String| file.is_none().then_some(name);
    let names = cfg
        .m365
        .iter()
        .filter_map(|c| stored(&c.client_secret_file, m365_secret(&c.tenant)))
        .chain(
            cfg.google_workspace
                .iter()
                .filter_map(|c| stored(&c.service_account_key_file, google_secret(&c.tenant))),
        )
        .chain(
            cfg.exchange_ews
                .iter()
                .filter_map(|c| stored(&c.password_file, ews_secret(&c.tenant))),
        );
    let mut out = Vec::new();
    for name in names {
        if !secrets.exists(&name)? {
            out.push(name);
        }
    }
    Ok(out)
}

/// A secret in the sealed store, or in a file when one is configured. Read
/// each time a token is needed, so one entered in the admin UI or replaced on
/// disk takes effect without a restart.
#[derive(Clone)]
pub struct SecretSource {
    store: SecretStore,
    name: String,
    file: Option<PathBuf>,
}

impl std::fmt::Debug for SecretSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretSource")
            .field("name", &self.name)
            .field("file", &self.file)
            .finish_non_exhaustive()
    }
}

impl SecretSource {
    pub fn new(store: SecretStore, name: String, file: Option<PathBuf>) -> Self {
        Self { store, name, file }
    }

    pub async fn load(&self) -> Result<Secret<Zeroizing<String>>, ProviderError> {
        let source = self.clone();
        tokio::task::spawn_blocking(move || source.read())
            .await
            .map_err(|err| ProviderError::Auth(err.to_string()))?
            .map_err(ProviderError::Auth)
    }

    /// Without its trailing newline.
    fn read(&self) -> Result<Secret<Zeroizing<String>>, String> {
        let bytes = match &self.file {
            Some(path) => Zeroizing::new(
                std::fs::read(path).map_err(|err| format!("{}: {err}", path.display()))?,
            ),
            None => self
                .store
                .get(&self.name)
                .map_err(|err| err.to_string())?
                .ok_or_else(|| format!("the secret {} has not been entered", self.name))?,
        };
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| format!("the secret {} is not text", self.name))?;
        let text = text.trim_end_matches(['\r', '\n']);
        if text.is_empty() {
            return Err(format!("the secret {} is empty", self.name));
        }
        Ok(Secret::new(Zeroizing::new(text.to_string())))
    }
}

pub(crate) type Token = Secret<String>;

struct Cached {
    token: Token,
    renew_at: Instant,
}

/// Tokens by subject (the mailbox acted for, or empty for the application),
/// kept until shortly before they expire. Callers after the same token wait
/// for one request.
#[derive(Default)]
pub(crate) struct TokenCache {
    slots: Mutex<HashMap<String, Arc<Mutex<Option<Cached>>>>>,
}

/// Google needs a token per mailbox, and a removal can touch thousands.
const MAX_TOKENS: usize = 1000;
const RENEW_EARLY: Duration = Duration::from_secs(300);

impl TokenCache {
    /// `fetch` returns a token and how long it lasts.
    pub async fn get<F>(&self, subject: &str, fetch: F) -> Result<Token, ProviderError>
    where
        F: Future<Output = Result<(Token, Duration), ProviderError>>,
    {
        let slot = {
            let mut slots = self.slots.lock().await;
            if slots.len() >= MAX_TOKENS && !slots.contains_key(subject) {
                slots.clear();
            }
            Arc::clone(slots.entry(subject.to_string()).or_default())
        };
        let mut cached = slot.lock().await;
        if let Some(cached) = cached.as_ref().filter(|c| Instant::now() < c.renew_at) {
            return Ok(cached.token.clone());
        }
        let (token, lifetime) = fetch.await?;
        *cached = Some(Cached {
            token: token.clone(),
            renew_at: Instant::now() + lifetime - RENEW_EARLY.min(lifetime / 2),
        });
        Ok(token)
    }

    /// The API refused `token`: ask for a new one next time.
    pub async fn forget(&self, subject: &str, token: &Token) {
        let slot = self.slots.lock().await.get(subject).cloned();
        if let Some(slot) = slot {
            let mut cached = slot.lock().await;
            if cached.as_ref().is_some_and(|c| c.token == *token) {
                *cached = None;
            }
        }
    }
}

/// A token endpoint's reply. The error description is dropped: it can quote
/// the request.
#[derive(serde::Deserialize)]
struct TokenReply {
    access_token: Option<Secret<String>>,
    expires_in: Option<u64>,
    error: Option<String>,
    error_codes: Option<Vec<u32>>,
}

pub(crate) fn token_from(reply: &crate::http::Reply) -> Result<(Token, Duration), ProviderError> {
    if reply.status >= 500 {
        return Err(ProviderError::Unreachable(format!(
            "the sign-in service returned {}",
            reply.status
        )));
    }
    let parsed: TokenReply = reply.json()?;
    match parsed.access_token {
        Some(token) if reply.ok() => Ok((
            token,
            Duration::from_secs(parsed.expires_in.unwrap_or(0).min(86_400)),
        )),
        _ => {
            let codes: String = parsed
                .error_codes
                .unwrap_or_default()
                .iter()
                .map(|code| format!(" AADSTS{code}"))
                .collect();
            Err(ProviderError::Auth(format!(
                "sign-in refused ({}): {}{codes}",
                reply.status,
                parsed.error.as_deref().unwrap_or("no reason given")
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use currawong_store::State;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[tokio::test]
    async fn tokens_are_reused_until_shortly_before_they_expire() {
        let cache = TokenCache::default();
        let fetched = AtomicU32::new(0);
        // Counts when it runs, not when it is offered.
        let fetch = |lifetime| {
            let fetched = &fetched;
            async move {
                let n = fetched.fetch_add(1, Ordering::SeqCst);
                Ok((Secret::new(format!("t{n}")), Duration::from_secs(lifetime)))
            }
        };
        let mut seen = Vec::new();
        for (subject, lifetime) in [("", 3600), ("", 3600), ("sam", 0), ("sam", 3600)] {
            let token = cache.get(subject, fetch(lifetime)).await.unwrap();
            seen.push(token.expose().clone());
        }
        assert_eq!(seen, ["t0", "t0", "t1", "t2"]);
        let stale = Secret::new("t0".to_string());
        cache.forget("", &stale).await;
        assert_eq!(cache.get("", fetch(3600)).await.unwrap().expose(), "t3");
        // An old token does not throw away its replacement.
        cache.forget("", &stale).await;
        assert_eq!(cache.get("", fetch(3600)).await.unwrap().expose(), "t3");
    }

    #[tokio::test]
    async fn secrets_come_from_the_file_when_one_is_set() {
        let state = State::in_memory().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("secret");
        let source = |file| SecretSource::new(state.secrets.clone(), "m365/a/x".into(), file);
        let err = source(None).load().await.unwrap_err().to_string();
        assert!(err.contains("m365/a/x has not been entered"), "{err}");
        state.secrets.put("m365/a/x", b"from-store\n").unwrap();
        let read = |source: SecretSource| async move {
            source.load().await.unwrap().expose().as_str().to_string()
        };
        assert_eq!(read(source(None)).await, "from-store");
        std::fs::write(&file, "from-file\n").unwrap();
        assert_eq!(read(source(Some(file))).await, "from-file");
        assert!(!format!("{:?}", source(None)).contains("from-store"));
    }
}
