//! Microsoft 365 through Microsoft Graph v1.0, with the client credentials
//! flow. Application permissions: `Mail.ReadWrite` to find and move mail,
//! and `User.Read.All`, `GroupMember.Read.All` and `OrgContact.Read.All` for
//! the directory. See `docs/integrations/m365.md`.
use crate::{
    credentials::{m365_secret, token_from, SecretSource, Token, TokenCache},
    http::{encode, endpoint, Http, Reply},
    mailbox::{Found, Item, MailboxProvider, Members, ProviderError},
};
use async_trait::async_trait;
use currawong_core::{
    config::{M365Config, RemovalMode},
    ResidencyGuard,
};
use currawong_store::{Recipient, RecipientLocation, State};
use reqwest::Method;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::json;
use std::{collections::HashSet, sync::Arc, time::Duration};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use url::Url;

/// Directory pages. Microsoft's maximum.
const PAGE: &str = "999";
/// Far more than any directory has at `PAGE` objects each.
const MAX_PAGES: usize = 2000;

pub struct M365 {
    tenant: String,
    directory_id: String,
    client_id: String,
    secret: SecretSource,
    login: Url,
    graph: Url,
    folder: String,
    vip_group: Option<String>,
    /// The tenant has an Exchange Server too, so a synced object's mailbox
    /// may be there.
    hybrid: bool,
    http: Http,
    tokens: TokenCache,
}

impl std::fmt::Debug for M365 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("M365")
            .field("tenant", &self.tenant)
            .field("directory_id", &self.directory_id)
            .field("client_id", &self.client_id)
            .field("secret", &self.secret)
            .field("graph", &self.graph.as_str())
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct Page<T> {
    value: Vec<T>,
    #[serde(rename = "@odata.nextLink")]
    next: Option<String>,
}

#[derive(Deserialize)]
struct Id {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Message {
    id: String,
    internet_message_id: Option<String>,
    received_date_time: Option<String>,
    parent_folder_id: Option<String>,
}

/// A user, group or mail contact.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Object {
    id: String,
    display_name: Option<String>,
    mail: Option<String>,
    /// Missing when the app may not read it.
    proxy_addresses: Option<Vec<String>>,
    /// Users only. Off for shared, room and equipment mailboxes.
    account_enabled: Option<bool>,
    user_type: Option<String>,
    on_premises_sync_enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Group {
    id: String,
    #[serde(default)]
    group_types: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Member {
    #[serde(rename = "@odata.type")]
    kind: Option<String>,
    id: String,
    mail: Option<String>,
}

#[derive(Default, Deserialize)]
struct GraphError {
    #[serde(default)]
    error: GraphErrorBody,
}

#[derive(Default, Deserialize)]
struct GraphErrorBody {
    #[serde(default)]
    code: String,
    #[serde(default)]
    message: String,
}

impl M365 {
    pub fn new(
        cfg: &M365Config,
        folder: &str,
        hybrid: bool,
        guard: &Arc<ResidencyGuard>,
        state: &State,
    ) -> Result<Self, ProviderError> {
        let parse = |url: &str| {
            Url::parse(url).map_err(|err| ProviderError::Refused(format!("{url}: {err}")))
        };
        let (login, graph) = (parse(&cfg.login_url)?, parse(&cfg.graph_url)?);
        Ok(Self {
            http: Http::new(Arc::clone(guard), &[&login, &graph], cfg.ca_file.as_deref())?,
            tenant: cfg.tenant.clone(),
            directory_id: cfg.directory_id.clone(),
            client_id: cfg.client_id.clone(),
            secret: SecretSource::new(
                state.secrets.clone(),
                m365_secret(&cfg.tenant),
                cfg.client_secret_file.clone(),
            ),
            login,
            graph,
            folder: folder.into(),
            vip_group: cfg.vip_group.clone(),
            hybrid,
            tokens: TokenCache::default(),
        })
    }

    async fn fetch_token(&self) -> Result<(Token, Duration), ProviderError> {
        let secret = self.secret.load().await?;
        let url = endpoint(
            &self.login,
            &[&self.directory_id, "oauth2", "v2.0", "token"],
            &[],
        );
        let scope = format!("{}/.default", self.graph.as_str().trim_end_matches('/'));
        let body = format!(
            "grant_type=client_credentials&client_id={}&client_secret={}&scope={}",
            encode(&self.client_id),
            encode(secret.expose()),
            encode(&scope)
        );
        let request = self
            .http
            .client()
            .post(url)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .build()
            .map_err(|_| ProviderError::Refused("sign-in request could not be built".into()))?;
        token_from(&self.http.send(&self.login, request).await?)
    }

    fn url(&self, path: &[&str], query: &[(&str, &str)]) -> Url {
        let mut segments = vec!["v1.0"];
        segments.extend(path);
        endpoint(&self.graph, &segments, query)
    }

    /// One Graph request. A token refused with 401 is replaced once.
    async fn call(
        &self,
        method: Method,
        url: Url,
        body: Option<serde_json::Value>,
    ) -> Result<Reply, ProviderError> {
        let mut renewed = false;
        loop {
            let token = self.tokens.get("", self.fetch_token()).await?;
            let mut request = self
                .http
                .client()
                .request(method.clone(), url.clone())
                .bearer_auth(token.expose());
            if let Some(body) = &body {
                request = request
                    .header("content-type", "application/json")
                    .body(body.to_string());
            }
            let request = request
                .build()
                .map_err(|_| ProviderError::Refused("Graph request could not be built".into()))?;
            let reply = self.http.send(&self.graph, request).await?;
            if reply.status == 401 && !renewed {
                self.tokens.forget("", &token).await;
                renewed = true;
                continue;
            }
            return Ok(reply);
        }
    }

    async fn get<T: DeserializeOwned>(&self, url: Url) -> Result<T, ProviderError> {
        let reply = self.call(Method::GET, url, None).await?;
        if reply.ok() {
            reply.json()
        } else {
            Err(graph_error(&reply))
        }
    }

    /// Every page. Anything short of the last page is an error.
    async fn all<T: DeserializeOwned>(&self, first: Url) -> Result<Vec<T>, ProviderError> {
        let mut out = Vec::new();
        let mut url = first;
        for _ in 0..MAX_PAGES {
            let page: Page<T> = self.get(url).await?;
            out.extend(page.value);
            let Some(next) = page.next else {
                return Ok(out);
            };
            url = Url::parse(&next)
                .ok()
                // The link gets our token, so it must stay on Graph.
                .filter(|next| next.origin() == self.graph.origin())
                .ok_or_else(|| {
                    ProviderError::Refused("Graph sent a next page link to another host".into())
                })?;
        }
        Err(ProviderError::Refused(format!(
            "Graph sent more than {MAX_PAGES} pages"
        )))
    }

    /// Graph addresses users by id or sign-in name, neither of which has to
    /// be an address, so look the address up first.
    async fn user_id(&self, address: &str) -> Result<String, ProviderError> {
        let filter = proxy_filter(address);
        let found: Page<Id> = self
            .get(self.url(&["users"], &[("$filter", &filter), ("$select", "id")]))
            .await?;
        if let Some(user) = found.value.into_iter().next() {
            return Ok(user.id);
        }
        let url = self.url(&["users", address], &[("$select", "id")]);
        let reply = self.call(Method::GET, url, None).await?;
        match reply.status {
            404 => Err(ProviderError::NoMailbox),
            _ if reply.ok() => Ok(reply.json::<Id>()?.id),
            _ => Err(graph_error(&reply)),
        }
    }

    async fn quarantine_folder(&self, user: &str) -> Result<Option<String>, ProviderError> {
        let filter = format!("displayName eq '{}'", odata(&self.folder));
        let found: Page<Id> = self
            .get(self.url(
                &["users", user, "mailFolders"],
                &[
                    ("includeHiddenFolders", "true"),
                    ("$filter", &filter),
                    ("$select", "id"),
                ],
            ))
            .await?;
        Ok(found.value.into_iter().next().map(|folder| folder.id))
    }

    /// Hidden, so the user does not open the message from there.
    async fn create_folder(&self, user: &str) -> Result<String, ProviderError> {
        let reply = self
            .call(
                Method::POST,
                self.url(&["users", user, "mailFolders"], &[]),
                Some(json!({ "displayName": self.folder, "isHidden": true })),
            )
            .await?;
        if reply.ok() {
            return Ok(reply.json::<Id>()?.id);
        }
        // Another removal in this mailbox created it first.
        if reply.status == 409 {
            if let Some(id) = self.quarantine_folder(user).await? {
                return Ok(id);
            }
        }
        Err(graph_error(&reply))
    }

    async fn search(
        &self,
        path: &[&str],
        internet_message_id: &str,
    ) -> Result<Vec<Message>, ProviderError> {
        let filter = format!("internetMessageId eq '{}'", odata(internet_message_id));
        let mut found: Vec<Message> = self
            .all(self.url(
                path,
                &[
                    ("$filter", &filter),
                    (
                        "$select",
                        "id,internetMessageId,receivedDateTime,parentFolderId",
                    ),
                    ("$top", "50"),
                ],
            ))
            .await?;
        found.retain(|message| {
            message.internet_message_id.as_deref().map(str::trim) == Some(internet_message_id)
        });
        Ok(found)
    }

    async fn vip_members(&self) -> Result<HashSet<String>, ProviderError> {
        let Some(group) = &self.vip_group else {
            return Ok(HashSet::new());
        };
        let id = if group.contains('@') {
            self.group(group)
                .await?
                .ok_or_else(|| ProviderError::Refused(format!("vip_group {group} is not a group")))?
                .id
        } else {
            group.clone()
        };
        let members = self.group_members(&id).await?;
        Ok(members.into_iter().map(|member| member.id).collect())
    }

    async fn group(&self, address: &str) -> Result<Option<Group>, ProviderError> {
        let filter = proxy_filter(address);
        let found: Page<Group> = self
            .get(self.url(
                &["groups"],
                &[("$filter", &filter), ("$select", "id,groupTypes")],
            ))
            .await?;
        Ok(found.value.into_iter().next())
    }

    /// Users in the group and in the groups inside it.
    async fn group_members(&self, id: &str) -> Result<Vec<Member>, ProviderError> {
        let mut members: Vec<Member> = self
            .all(self.url(
                &["groups", id, "transitiveMembers"],
                &[("$select", "id,mail"), ("$top", PAGE)],
            ))
            .await?;
        members.retain(|member| member.kind.as_deref() == Some("#microsoft.graph.user"));
        Ok(members)
    }
}

#[async_trait]
impl MailboxProvider for M365 {
    fn name(&self) -> &'static str {
        "m365"
    }

    async fn find(&self, mailbox: &str, internet_message_id: &str) -> Result<Found, ProviderError> {
        let user = self.user_id(mailbox).await?;
        // Covers every folder, including Deleted Items.
        let found = self
            .search(&["users", &user, "messages"], internet_message_id)
            .await?;
        let folder = self.quarantine_folder(&user).await?;
        let (held, live): (Vec<Message>, Vec<Message>) = found
            .into_iter()
            .partition(|message| folder.is_some() && message.parent_folder_id == folder);
        let mut already_removed = held.len();
        if let (true, 0, Some(folder)) = (live.is_empty(), already_removed, &folder) {
            // Graph does not say whether the search above covers hidden folders.
            let path = ["users", &user, "mailFolders", folder, "messages"];
            already_removed = self.search(&path, internet_message_id).await?.len();
        }
        let items = live
            .into_iter()
            .map(|message| Item {
                mailbox: user.clone(),
                id: message.id,
                change_key: String::new(),
                received_at: message
                    .received_date_time
                    .and_then(|at| OffsetDateTime::parse(&at, &Rfc3339).ok())
                    .map(OffsetDateTime::unix_timestamp),
            })
            .collect();
        Ok(Found {
            items,
            already_removed,
        })
    }

    async fn remove(&self, item: &Item, mode: RemovalMode) -> Result<(), ProviderError> {
        let destination = match mode {
            RemovalMode::RecoverableItems => "recoverableitemsdeletions".to_string(),
            RemovalMode::QuarantineFolder => match self.quarantine_folder(&item.mailbox).await? {
                Some(id) => id,
                None => self.create_folder(&item.mailbox).await?,
            },
        };
        let url = self.url(&["users", &item.mailbox, "messages", &item.id, "move"], &[]);
        let body = json!({ "destinationId": destination });
        let reply = self.call(Method::POST, url, Some(body)).await?;
        match reply.status {
            _ if reply.ok() => Ok(()),
            404 => Err(ProviderError::Retry(
                "the message was moved or deleted while it was being removed".into(),
            )),
            _ => Err(graph_error(&reply)),
        }
    }

    async fn members(&self, address: &str) -> Result<Option<Members>, ProviderError> {
        let Some(group) = self.group(address).await? else {
            return Ok(None);
        };
        Ok(Some(Members {
            // A Microsoft 365 group files its own copy in the group mailbox.
            keeps_copy: group.group_types.iter().any(|kind| kind == "Unified"),
            addresses: self
                .group_members(&group.id)
                .await?
                .into_iter()
                .filter_map(|member| member.mail)
                .collect(),
        }))
    }

    /// Users (shared, room and equipment mailboxes are users too), mail
    /// enabled groups and mail contacts, with every alias.
    async fn sync_directory(&self) -> Result<Vec<Recipient>, ProviderError> {
        let vips = self.vip_members().await?;
        let mut out = Vec::new();
        for (kind, filter, select) in [
            (
                "users",
                None,
                "id,displayName,mail,proxyAddresses,accountEnabled,userType,onPremisesSyncEnabled",
            ),
            (
                "groups",
                Some("mailEnabled eq true"),
                "id,displayName,mail,proxyAddresses,onPremisesSyncEnabled",
            ),
            (
                "contacts",
                None,
                "id,displayName,mail,proxyAddresses,onPremisesSyncEnabled",
            ),
        ] {
            let mut query = vec![("$select", select), ("$top", PAGE)];
            query.extend(filter.map(|filter| ("$filter", filter)));
            for object in self.all::<Object>(self.url(&[kind], &query)).await? {
                self.recipients(kind, object, &vips, &mut out)?;
            }
        }
        Ok(out)
    }
}

impl M365 {
    fn recipients(
        &self,
        kind: &str,
        object: Object,
        vips: &HashSet<String>,
        out: &mut Vec<Recipient>,
    ) -> Result<(), ProviderError> {
        // Graph leaves out what the app may not read instead of refusing. A
        // list without aliases would have mail to them refused.
        let addresses = object.proxy_addresses.ok_or_else(|| {
            ProviderError::Refused(format!(
                "Graph left proxyAddresses out of its {kind}, so aliases are unknown: grant the \
                 app User.Read.All, GroupMember.Read.All and OrgContact.Read.All"
            ))
        })?;
        let primary = addresses
            .iter()
            .find_map(|address| address.strip_prefix("SMTP:"))
            .or(object.mail.as_deref())
            .unwrap_or_default()
            .to_string();
        // Only people have names here: BEC checks compare them with the
        // display names on outside mail, and "Accounts Payable" is not a person.
        let person = kind == "users"
            && object.account_enabled == Some(true)
            && object.user_type.as_deref() != Some("Guest");
        let location = if self.hybrid && object.on_premises_sync_enabled == Some(true) {
            RecipientLocation::Auto
        } else {
            RecipientLocation::Cloud
        };
        let all = addresses
            .iter()
            .filter_map(|address| {
                let (scheme, address) = address.split_once(':')?;
                scheme.eq_ignore_ascii_case("smtp").then_some(address)
            })
            .chain(object.mail.as_deref())
            .collect::<HashSet<_>>();
        out.extend(all.into_iter().map(|address| Recipient {
            address: address.into(),
            mailbox: primary.clone(),
            name: match &object.display_name {
                Some(name) if person => name.clone(),
                _ => String::new(),
            },
            vip: vips.contains(&object.id),
            location,
        }));
        Ok(())
    }
}

/// An OData string literal doubles its single quotes.
fn odata(value: &str) -> String {
    value.replace('\'', "''")
}

fn proxy_filter(address: &str) -> String {
    format!("proxyAddresses/any(p:p eq 'smtp:{}')", odata(address))
}

fn graph_error(reply: &Reply) -> ProviderError {
    let GraphErrorBody { code, message } = serde_json::from_slice::<GraphError>(&reply.body)
        .unwrap_or_default()
        .error;
    let message: String = message.chars().take(200).collect();
    let text = format!("Graph returned {} {code}: {message}", reply.status);
    match (reply.status, code.as_str()) {
        // Not licensed, soft-deleted or kept on an Exchange Server.
        (
            404,
            "MailboxNotEnabledForRESTAPI"
            | "MailboxNotSupportedForRESTAPI"
            | "ErrorInvalidUser"
            | "ResourceNotFound"
            | "Request_ResourceNotFound",
        ) => ProviderError::NoMailbox,
        (401, _) => ProviderError::Auth(text),
        // Missing consent, or an access policy that leaves this mailbox out.
        (403 | 404 | 409 | 423, _) => ProviderError::Retry(text),
        (500.., _) => ProviderError::Unreachable(text),
        _ => ProviderError::Refused(text),
    }
}
