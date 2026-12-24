//! Google Workspace through the Gmail and Admin SDK Directory APIs, with a
//! service account that has domain-wide delegation. Each mailbox is reached
//! with a token issued for its own user. See
//! `docs/integrations/google-workspace.md`.
use crate::{
    credentials::{google_secret, token_from, SecretSource, Token, TokenCache},
    http::{encode, endpoint, Http, Reply},
    mailbox::{Found, Item, MailboxProvider, Members, ProviderError},
};
use async_trait::async_trait;
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{RsaKeyPair, RSA_PKCS1_SHA256},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use currawong_core::{
    config::{GoogleWorkspaceConfig, RemovalMode},
    ResidencyGuard, Secret,
};
use currawong_store::{Recipient, RecipientLocation, State};
use reqwest::Method;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::json;
use std::{collections::HashSet, sync::Arc, time::Duration};
use time::OffsetDateTime;
use url::Url;

/// Read mail and move it to the trash. It cannot delete for good.
const GMAIL_SCOPE: &str = "https://www.googleapis.com/auth/gmail.modify";
const DIRECTORY_SCOPE: &str = "https://www.googleapis.com/auth/admin.directory.user.readonly \
     https://www.googleapis.com/auth/admin.directory.group.readonly";
const MAX_PAGES: usize = 5000;

/// The API a request is for, which decides its host, scope and token.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Api {
    Gmail,
    Directory,
}

pub struct GoogleWorkspace {
    tenant: String,
    admin_user: String,
    key: SecretSource,
    token_url: Url,
    gmail: Url,
    directory: Url,
    vip_group: Option<String>,
    http: Http,
    gmail_tokens: TokenCache,
    directory_tokens: TokenCache,
}

impl std::fmt::Debug for GoogleWorkspace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GoogleWorkspace")
            .field("tenant", &self.tenant)
            .field("admin_user", &self.admin_user)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct ServiceAccount {
    client_email: String,
    private_key: Secret<String>,
    #[serde(default)]
    private_key_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct User {
    id: String,
    primary_email: String,
    #[serde(default)]
    name: UserName,
    #[serde(default)]
    aliases: Vec<String>,
    /// Aliases that come from the organisation's alias domains.
    #[serde(default)]
    non_editable_aliases: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserName {
    #[serde(default)]
    full_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Group {
    email: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    non_editable_aliases: Vec<String>,
}

#[derive(Deserialize)]
struct Member {
    id: Option<String>,
    email: Option<String>,
    /// `USER`, `GROUP`, `CUSTOMER` or `EXTERNAL`.
    #[serde(rename = "type", default)]
    kind: String,
}

#[derive(Deserialize)]
struct Id {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Message {
    id: String,
    #[serde(default)]
    label_ids: Vec<String>,
    /// Milliseconds since the epoch, as a string.
    internal_date: Option<String>,
    #[serde(default)]
    payload: Payload,
}

#[derive(Default, Deserialize)]
struct Payload {
    #[serde(default)]
    headers: Vec<Header>,
}

#[derive(Deserialize)]
struct Header {
    name: String,
    value: String,
}

#[derive(Deserialize)]
struct GoogleError {
    error: GoogleErrorBody,
}

#[derive(Deserialize)]
struct GoogleErrorBody {
    #[serde(default)]
    message: String,
    #[serde(default)]
    errors: Vec<GoogleErrorReason>,
}

#[derive(Deserialize)]
struct GoogleErrorReason {
    #[serde(default)]
    reason: String,
}

impl GoogleWorkspace {
    pub fn new(
        cfg: &GoogleWorkspaceConfig,
        guard: &Arc<ResidencyGuard>,
        state: &State,
    ) -> Result<Self, ProviderError> {
        let parse = |url: &str| {
            Url::parse(url).map_err(|err| ProviderError::Refused(format!("{url}: {err}")))
        };
        let token_url = parse(&cfg.token_url)?;
        let gmail = parse(&cfg.gmail_url)?;
        let directory = parse(&cfg.directory_url)?;
        Ok(Self {
            http: Http::new(
                Arc::clone(guard),
                &[&token_url, &gmail, &directory],
                cfg.ca_file.as_deref(),
            )?,
            tenant: cfg.tenant.clone(),
            admin_user: cfg.admin_user.clone(),
            key: SecretSource::new(
                state.secrets.clone(),
                google_secret(&cfg.tenant),
                cfg.service_account_key_file.clone(),
            ),
            token_url,
            gmail,
            directory,
            vip_group: cfg.vip_group.clone(),
            gmail_tokens: TokenCache::default(),
            directory_tokens: TokenCache::default(),
        })
    }

    /// Trade a signed assertion for a token that acts as `subject`.
    async fn fetch_token(
        &self,
        subject: &str,
        scope: &str,
    ) -> Result<(Token, Duration), ProviderError> {
        let key = self.key.load().await?;
        // The error would quote the key file.
        let account: ServiceAccount = serde_json::from_str(key.expose()).map_err(|_| {
            ProviderError::Auth("the service account key is not the JSON file Google issued".into())
        })?;
        let url = endpoint(&self.token_url, &["token"], &[]);
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let claims = json!({
            "iss": account.client_email,
            "sub": subject,
            "scope": scope,
            "aud": url.as_str(),
            "iat": now,
            "exp": now + 3600,
        });
        let assertion = sign(&account, &claims).map_err(ProviderError::Auth)?;
        let body = format!(
            "grant_type={}&assertion={}",
            encode("urn:ietf:params:oauth:grant-type:jwt-bearer"),
            assertion.expose()
        );
        let request = self
            .http
            .client()
            .post(url)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .build()
            .map_err(|_| ProviderError::Refused("sign-in request could not be built".into()))?;
        token_from(&self.http.send(&self.token_url, request).await?)
    }

    async fn call(
        &self,
        api: Api,
        method: Method,
        url: Url,
        subject: &str,
    ) -> Result<Reply, ProviderError> {
        let (base, tokens, scope) = match api {
            Api::Gmail => (&self.gmail, &self.gmail_tokens, GMAIL_SCOPE),
            Api::Directory => (&self.directory, &self.directory_tokens, DIRECTORY_SCOPE),
        };
        let mut renewed = false;
        loop {
            let token = tokens
                .get(subject, self.fetch_token(subject, scope))
                .await
                .map_err(|err| match err {
                    // Google's answer for one suspended user, not for the
                    // service account.
                    ProviderError::Auth(text)
                        if api == Api::Gmail && text.contains("invalid_grant") =>
                    {
                        ProviderError::Retry(text)
                    }
                    other => other,
                })?;
            let mut request = self
                .http
                .client()
                .request(method.clone(), url.clone())
                .bearer_auth(token.expose());
            if method == Method::POST {
                // Google answers 411 without it.
                request = request.header("content-length", "0");
            }
            let request = request
                .build()
                .map_err(|_| ProviderError::Refused("request could not be built".into()))?;
            let reply = self.http.send(base, request).await?;
            if reply.status == 401 && !renewed {
                tokens.forget(subject, &token).await;
                renewed = true;
                continue;
            }
            return Ok(reply);
        }
    }

    async fn directory_get(
        &self,
        path: &[&str],
        query: &[(&str, &str)],
    ) -> Result<Reply, ProviderError> {
        let mut segments = vec!["admin", "directory", "v1"];
        segments.extend(path);
        let url = endpoint(&self.directory, &segments, query);
        self.call(Api::Directory, Method::GET, url, &self.admin_user)
            .await
    }

    /// Every page of `list` in the reply. `None` when the resource is not there.
    async fn directory_all<T: DeserializeOwned>(
        &self,
        path: &[&str],
        list: &str,
        query: &[(&str, &str)],
    ) -> Result<Option<Vec<T>>, ProviderError> {
        let mut out = Vec::new();
        let mut page_token: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut query = query.to_vec();
            query.extend(page_token.as_deref().map(|token| ("pageToken", token)));
            let reply = self.directory_get(path, &query).await?;
            if reply.status == 404 {
                return Ok(None);
            }
            if !reply.ok() {
                return Err(google_error(&reply));
            }
            let mut page: serde_json::Value = reply.json()?;
            // An empty page leaves the list out.
            if let Some(items) = page.get_mut(list).map(serde_json::Value::take) {
                let items: Vec<T> = serde_json::from_value(items).map_err(|err| {
                    ProviderError::Unreachable(format!("unexpected reply: {err}"))
                })?;
                out.extend(items);
            }
            match page["nextPageToken"].as_str().filter(|t| !t.is_empty()) {
                Some(token) => page_token = Some(token.into()),
                None => return Ok(Some(out)),
            }
        }
        Err(ProviderError::Refused(format!(
            "Google sent more than {MAX_PAGES} pages"
        )))
    }

    async fn gmail_get<T: DeserializeOwned>(
        &self,
        user: &str,
        path: &[&str],
        query: &[(&str, &str)],
    ) -> Result<T, ProviderError> {
        let reply = self
            .call(
                Api::Gmail,
                Method::GET,
                self.gmail_url(user, path, query),
                user,
            )
            .await?;
        if reply.ok() {
            reply.json()
        } else {
            Err(google_error(&reply))
        }
    }

    fn gmail_url(&self, user: &str, path: &[&str], query: &[(&str, &str)]) -> Url {
        let mut segments = vec!["gmail", "v1", "users", user];
        segments.extend(path);
        endpoint(&self.gmail, &segments, query)
    }

    async fn group_members(&self, group: &str) -> Result<Option<Vec<Member>>, ProviderError> {
        self.directory_all(
            &["groups", group, "members"],
            "members",
            &[("includeDerivedMembership", "true"), ("maxResults", "200")],
        )
        .await
    }
}

#[async_trait]
impl MailboxProvider for GoogleWorkspace {
    fn name(&self) -> &'static str {
        "google_workspace"
    }

    async fn find(&self, mailbox: &str, internet_message_id: &str) -> Result<Found, ProviderError> {
        // Tokens are only issued for primary addresses.
        let reply = self
            .directory_get(&["users", mailbox], &[("projection", "basic")])
            .await?;
        if reply.status == 404 {
            return Err(ProviderError::NoMailbox);
        }
        if !reply.ok() {
            return Err(google_error(&reply));
        }
        let user = reply.json::<User>()?.primary_email;
        let query = search_query(internet_message_id)?;
        let mut found = Found::default();
        let mut page_token: Option<String> = None;
        loop {
            let mut params = vec![("q", query.as_str()), ("includeSpamTrash", "true")];
            params.extend(page_token.as_deref().map(|token| ("pageToken", token)));
            let page: serde_json::Value = self.gmail_get(&user, &["messages"], &params).await?;
            let ids: Vec<Id> = match page.get("messages") {
                Some(ids) => serde_json::from_value(ids.clone()).map_err(|err| {
                    ProviderError::Unreachable(format!("unexpected reply: {err}"))
                })?,
                None => Vec::new(),
            };
            for Id { id } in ids {
                // The search is Gmail's own syntax, so trust only the header.
                let message: Message = self
                    .gmail_get(
                        &user,
                        &["messages", &id],
                        &[("format", "metadata"), ("metadataHeaders", "Message-ID")],
                    )
                    .await?;
                let matches = message.payload.headers.iter().any(|header| {
                    header.name.eq_ignore_ascii_case("message-id")
                        && header.value.trim() == internet_message_id
                });
                if !matches {
                    continue;
                }
                if message.label_ids.iter().any(|label| label == "TRASH") {
                    found.already_removed += 1;
                    continue;
                }
                found.items.push(Item {
                    mailbox: user.clone(),
                    id: message.id,
                    change_key: String::new(),
                    received_at: message
                        .internal_date
                        .and_then(|ms| ms.parse::<i64>().ok())
                        .map(|ms| ms / 1000),
                });
            }
            match page["nextPageToken"].as_str() {
                Some(token) => page_token = Some(token.into()),
                None => return Ok(found),
            }
        }
    }

    /// Gmail has no recoverable items and no hidden folders, so both modes
    /// move the message to the trash, which Gmail empties after 30 days.
    async fn remove(&self, item: &Item, _mode: RemovalMode) -> Result<(), ProviderError> {
        let url = self.gmail_url(&item.mailbox, &["messages", &item.id, "trash"], &[]);
        let reply = self
            .call(Api::Gmail, Method::POST, url, &item.mailbox)
            .await?;
        match reply.status {
            _ if reply.ok() => Ok(()),
            404 => Err(ProviderError::Retry(
                "the message was deleted while it was being removed".into(),
            )),
            _ => Err(google_error(&reply)),
        }
    }

    async fn members(&self, address: &str) -> Result<Option<Members>, ProviderError> {
        Ok(self.group_members(address).await?.map(|members| Members {
            keeps_copy: false,
            addresses: members
                .into_iter()
                .filter(|member| member.kind == "USER")
                .filter_map(|member| member.email)
                .collect(),
        }))
    }

    async fn sync_directory(&self) -> Result<Vec<Recipient>, ProviderError> {
        let missing = |what: &str| ProviderError::Refused(format!("Google has no {what}"));
        let vips: HashSet<String> = match &self.vip_group {
            Some(group) => self
                .group_members(group)
                .await?
                .ok_or_else(|| missing(&format!("group {group} (vip_group)")))?
                .into_iter()
                .filter_map(|member| member.id)
                .collect(),
            None => HashSet::new(),
        };
        let mut out = Vec::new();
        let mut add = |primary: &str, aliases: Vec<String>, name: &str, vip: bool| {
            for address in std::iter::once(primary.to_string()).chain(aliases) {
                out.push(Recipient {
                    address,
                    mailbox: primary.into(),
                    name: name.into(),
                    vip,
                    location: RecipientLocation::Cloud,
                });
            }
        };
        let users: Vec<User> = self
            .directory_all(
                &["users"],
                "users",
                &[
                    ("customer", "my_customer"),
                    ("maxResults", "500"),
                    ("projection", "basic"),
                ],
            )
            .await?
            .ok_or_else(|| missing("users"))?;
        for user in users {
            let vip = vips.contains(&user.id);
            let aliases = [user.aliases, user.non_editable_aliases].concat();
            add(&user.primary_email, aliases, &user.name.full_name, vip);
        }
        let groups: Vec<Group> = self
            .directory_all(
                &["groups"],
                "groups",
                &[("customer", "my_customer"), ("maxResults", "200")],
            )
            .await?
            .ok_or_else(|| missing("groups"))?;
        for group in groups {
            let aliases = [group.aliases, group.non_editable_aliases].concat();
            // No name: BEC checks only want people.
            add(&group.email, aliases, "", false);
        }
        Ok(out)
    }
}

/// A Message-ID is the sender's text. Spaces and Gmail's own operators would
/// widen the search, so those go in quotes, and a quote cannot be searched.
fn search_query(internet_message_id: &str) -> Result<String, ProviderError> {
    let id = internet_message_id;
    if id.contains('"') || id.chars().any(char::is_control) {
        return Err(ProviderError::Refused(
            "Gmail cannot search for this Message-ID".into(),
        ));
    }
    let plain = !id.contains(|c: char| c.is_whitespace() || "(){}".contains(c));
    Ok(if plain {
        format!("rfc822msgid:{id}")
    } else {
        format!("rfc822msgid:\"{id}\"")
    })
}

/// A JWT signed with RS256 (RFC 7515, RFC 7518 section 3.3).
fn sign(account: &ServiceAccount, claims: &serde_json::Value) -> Result<Secret<String>, String> {
    let bad_key = || "the service account's private_key is not a PKCS#8 RSA key".to_string();
    let mut pem = account.private_key.expose().as_bytes();
    let der = rustls_pemfile::pkcs8_private_keys(&mut pem)
        .next()
        .and_then(Result::ok)
        .ok_or_else(bad_key)?;
    let key = RsaKeyPair::from_pkcs8(der.secret_pkcs8_der()).map_err(|_| bad_key())?;
    let header = json!({ "alg": "RS256", "typ": "JWT", "kid": account.private_key_id });
    let signed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let mut signature = vec![0; key.public_modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        signed.as_bytes(),
        &mut signature,
    )
    .map_err(|_| "signing with the service account key failed".to_string())?;
    Ok(Secret::new(format!(
        "{signed}.{}",
        URL_SAFE_NO_PAD.encode(signature)
    )))
}

fn google_error(reply: &Reply) -> ProviderError {
    let (message, reason) = match serde_json::from_slice::<GoogleError>(&reply.body) {
        Ok(GoogleError { error }) => (
            error.message.chars().take(200).collect::<String>(),
            error
                .errors
                .into_iter()
                .next()
                .map(|first| first.reason)
                .unwrap_or_default(),
        ),
        Err(_) => Default::default(),
    };
    let text = format!("Google returned {} {reason}: {message}", reply.status);
    match (reply.status, reason.as_str()) {
        // Google reports some throttling as 403.
        (403, "rateLimitExceeded" | "userRateLimitExceeded" | "quotaExceeded") => {
            ProviderError::Busy(Duration::from_secs(60))
        }
        (401, _) => ProviderError::Auth(text),
        (403 | 404 | 409, _) => ProviderError::Retry(text),
        // The account has no Gmail licence.
        (400, "failedPrecondition") => ProviderError::NoMailbox,
        (500.., _) => ProviderError::Unreachable(text),
        _ => ProviderError::Refused(text),
    }
}
