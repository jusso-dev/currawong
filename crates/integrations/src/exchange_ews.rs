//! Exchange Server 2016, 2019 and Subscription Edition through Exchange Web
//! Services, for on-premises mailboxes only. Exchange Online is refused: EWS
//! is being switched off there and is gone from 1 April 2027.
//!
//! Compiled only with the `ews` feature. The service account signs in with
//! Basic authentication over TLS and acts as each mailbox through
//! `ExchangeImpersonation`. NTLM is not supported, see
//! `docs/integrations/exchange-remediation.md`.
use crate::{
    credentials::{ews_secret, SecretSource},
    http::{Http, Reply},
    mailbox::{Found, Item, MailboxProvider, Members, ProviderError},
};
use async_trait::async_trait;
use currawong_core::{
    config::{check_ews_url, ExchangeEwsConfig, RemovalMode},
    ResidencyGuard,
};
use currawong_store::{Recipient, State};
use quick_xml::{escape::escape, events::Event, Reader};
use std::{sync::Arc, time::Duration};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use url::Url;

/// Folders per `FindFolder` page and per `FindItem` request. Exchange's
/// default throttling policy returns at most 1000 of anything.
const FOLDER_PAGE: usize = 500;
const FOLDERS_PER_SEARCH: usize = 100;
/// PidTagInternetMessageId.
const MESSAGE_ID: &str = r#"<t:ExtendedFieldURI PropertyTag="0x1035" PropertyType="String"/>"#;
/// PidTagAttributeHidden.
const HIDDEN: &str = r#"<t:ExtendedFieldURI PropertyTag="0x10F4" PropertyType="Boolean"/>"#;
const ROOT: &str = r#"<t:DistinguishedFolderId Id="msgfolderroot"/>"#;

pub struct ExchangeEws {
    tenant: String,
    url: Url,
    username: String,
    password: SecretSource,
    folder: String,
    http: Http,
}

impl std::fmt::Debug for ExchangeEws {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExchangeEws")
            .field("tenant", &self.tenant)
            .field("url", &self.url.as_str())
            .field("username", &self.username)
            .field("password", &self.password)
            .finish_non_exhaustive()
    }
}

impl ExchangeEws {
    pub fn new(
        cfg: &ExchangeEwsConfig,
        folder: &str,
        guard: &Arc<ResidencyGuard>,
        state: &State,
    ) -> Result<Self, ProviderError> {
        let url = check_ews_url(&cfg.url).map_err(ProviderError::Refused)?;
        Ok(Self {
            http: Http::new(Arc::clone(guard), &[&url], cfg.ca_file.as_deref())?,
            tenant: cfg.tenant.clone(),
            url,
            username: cfg.username.clone(),
            password: SecretSource::new(
                state.secrets.clone(),
                ews_secret(&cfg.tenant),
                cfg.password_file.clone(),
            ),
            folder: folder.into(),
        })
    }

    /// Send one operation, as `mailbox` when given, and return the response
    /// messages. Each is checked: a partial answer is an error.
    async fn call(&self, mailbox: Option<&str>, body: &str) -> Result<Vec<Node>, ProviderError> {
        let impersonate = match mailbox {
            Some(mailbox) => format!(
                "<t:ExchangeImpersonation><t:ConnectingSID><t:SmtpAddress>{}</t:SmtpAddress>\
                 </t:ConnectingSID></t:ExchangeImpersonation>",
                xml(mailbox)?
            ),
            None => String::new(),
        };
        let envelope = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
             <soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\" \
             xmlns:t=\"http://schemas.microsoft.com/exchange/services/2006/types\" \
             xmlns:m=\"http://schemas.microsoft.com/exchange/services/2006/messages\">\
             <soap:Header><t:RequestServerVersion Version=\"Exchange2013_SP1\"/>{impersonate}\
             </soap:Header><soap:Body>{body}</soap:Body></soap:Envelope>"
        );
        let password = self.password.load().await?;
        let mut request = self
            .http
            .client()
            .post(self.url.clone())
            .basic_auth(&self.username, Some(password.expose().as_str()))
            .header("content-type", "text/xml; charset=utf-8")
            .body(envelope);
        // Sends the request to the server that holds the mailbox.
        if let Some(mailbox) = mailbox.filter(|m| m.bytes().all(|b| (0x21..0x7f).contains(&b))) {
            request = request.header("x-anchormailbox", mailbox);
        }
        let request = request
            .build()
            .map_err(|_| ProviderError::Refused("EWS request could not be built".into()))?;
        let reply = self.http.send(&self.url, request).await?;
        self.responses(&reply)
    }

    fn responses(&self, reply: &Reply) -> Result<Vec<Node>, ProviderError> {
        match reply.status {
            200 | 500 => {}
            401 => {
                return Err(ProviderError::Auth(format!(
                    "Exchange refused {}. Check the password, and that Basic authentication is \
                     on for the EWS virtual directory",
                    self.username
                )))
            }
            status => {
                return Err(ProviderError::Unreachable(format!(
                    "Exchange returned {status}"
                )))
            }
        }
        let document = parse(&reply.body).map_err(|err| {
            ProviderError::Unreachable(format!("Exchange returned {}: {err}", reply.status))
        })?;
        if let Some(fault) = document.find("Fault") {
            let code = fault.text_of("ResponseCode").unwrap_or("unknown");
            let text = fault
                .text_of("Message")
                .or_else(|| fault.text_of("faultstring"))
                .unwrap_or_default();
            return Err(ews_error(code, text, fault));
        }
        let messages = document
            .into_child("Body")
            .and_then(|body| body.children.into_iter().next())
            .and_then(|response| response.into_child("ResponseMessages"))
            .map(|messages| messages.children)
            .unwrap_or_default();
        if messages.is_empty() {
            return Err(ProviderError::Unreachable(
                "Exchange sent an empty response".into(),
            ));
        }
        for message in &messages {
            if message.attribute("ResponseClass") != Some("Success") {
                let code = message.text_of("ResponseCode").unwrap_or("unknown");
                let text = message.text_of("MessageText").unwrap_or_default();
                return Err(ews_error(code, text, message));
            }
        }
        Ok(messages)
    }

    /// Our folder at the top of the mailbox, as an XML `FolderId`.
    async fn quarantine_folder(&self, mailbox: &str) -> Result<Option<String>, ProviderError> {
        let body = format!(
            "<m:FindFolder Traversal=\"Shallow\"><m:FolderShape><t:BaseShape>IdOnly</t:BaseShape>\
             </m:FolderShape><m:Restriction><t:IsEqualTo>\
             <t:FieldURI FieldURI=\"folder:DisplayName\"/><t:FieldURIOrConstant>\
             <t:Constant Value=\"{}\"/></t:FieldURIOrConstant></t:IsEqualTo></m:Restriction>\
             <m:ParentFolderIds>{ROOT}</m:ParentFolderIds></m:FindFolder>",
            xml(&self.folder)?
        );
        let found = self.call(Some(mailbox), &body).await?;
        found
            .iter()
            .find_map(|message| message.find("FolderId"))
            .map(folder_id)
            .transpose()
    }

    /// Hidden, so the user does not open the message from there.
    async fn create_folder(&self, mailbox: &str) -> Result<String, ProviderError> {
        let body = format!(
            "<m:CreateFolder><m:ParentFolderId>{ROOT}</m:ParentFolderId><m:Folders><t:Folder>\
             <t:FolderClass>IPF.Note</t:FolderClass><t:DisplayName>{}</t:DisplayName>\
             <t:ExtendedProperty>{HIDDEN}<t:Value>true</t:Value></t:ExtendedProperty>\
             </t:Folder></m:Folders></m:CreateFolder>",
            xml(&self.folder)?
        );
        match self.call(Some(mailbox), &body).await {
            Ok(created) => created
                .iter()
                .find_map(|message| message.find("FolderId"))
                .map(folder_id)
                .transpose()?
                .ok_or_else(|| ProviderError::Retry("Exchange created no folder".into())),
            // Another removal in this mailbox may have created it first.
            Err(err) => self.quarantine_folder(mailbox).await?.ok_or(err),
        }
    }

    /// Every folder a user can reach, at any depth.
    async fn folders(&self, mailbox: &str) -> Result<Vec<String>, ProviderError> {
        let mut out = Vec::new();
        loop {
            let body = format!(
                "<m:FindFolder Traversal=\"Deep\"><m:FolderShape><t:BaseShape>IdOnly\
                 </t:BaseShape></m:FolderShape><m:IndexedPageFolderView \
                 MaxEntriesReturned=\"{FOLDER_PAGE}\" Offset=\"{}\" BasePoint=\"Beginning\"/>\
                 <m:ParentFolderIds>{ROOT}</m:ParentFolderIds></m:FindFolder>",
                out.len()
            );
            let messages = self.call(Some(mailbox), &body).await?;
            let root = messages[0]
                .find("RootFolder")
                .ok_or_else(|| ProviderError::Retry("Exchange listed no folders".into()))?;
            let before = out.len();
            for id in root.all("FolderId") {
                out.push(folder_id(id)?);
            }
            if root.attribute("IncludesLastItemInRange") == Some("true") {
                return Ok(out);
            }
            if out.len() == before {
                return Err(ProviderError::Retry(
                    "Exchange stopped before the last folder".into(),
                ));
            }
        }
    }

    async fn search(
        &self,
        mailbox: &str,
        folders: &[String],
        internet_message_id: &str,
    ) -> Result<Vec<Item>, ProviderError> {
        let wanted = xml(internet_message_id)?;
        let mut items = Vec::new();
        for folders in folders.chunks(FOLDERS_PER_SEARCH) {
            let body = format!(
                "<m:FindItem Traversal=\"Shallow\"><m:ItemShape><t:BaseShape>IdOnly\
                 </t:BaseShape><t:AdditionalProperties>\
                 <t:FieldURI FieldURI=\"item:DateTimeReceived\"/>{MESSAGE_ID}\
                 </t:AdditionalProperties></m:ItemShape><m:Restriction><t:IsEqualTo>{MESSAGE_ID}\
                 <t:FieldURIOrConstant><t:Constant Value=\"{wanted}\"/></t:FieldURIOrConstant>\
                 </t:IsEqualTo></m:Restriction><m:ParentFolderIds>{}</m:ParentFolderIds>\
                 </m:FindItem>",
                folders.concat()
            );
            for message in self.call(Some(mailbox), &body).await? {
                let Some(found) = message.find("Items") else {
                    continue;
                };
                for item in &found.children {
                    let exact = item
                        .find("ExtendedProperty")
                        .and_then(|property| property.text_of("Value"))
                        .map(str::trim);
                    let (Some(id), true) =
                        (item.find("ItemId"), exact == Some(internet_message_id))
                    else {
                        continue;
                    };
                    items.push(Item {
                        mailbox: mailbox.into(),
                        id: id.attribute("Id").unwrap_or_default().into(),
                        change_key: id.attribute("ChangeKey").unwrap_or_default().into(),
                        received_at: item
                            .text_of("DateTimeReceived")
                            .and_then(|at| OffsetDateTime::parse(at, &Rfc3339).ok())
                            .map(OffsetDateTime::unix_timestamp),
                    });
                }
            }
        }
        Ok(items)
    }
}

#[async_trait]
impl MailboxProvider for ExchangeEws {
    fn name(&self) -> &'static str {
        "exchange_ews"
    }

    async fn find(&self, mailbox: &str, internet_message_id: &str) -> Result<Found, ProviderError> {
        let quarantine = self.quarantine_folder(mailbox).await?;
        let mut folders = self.folders(mailbox).await?;
        folders.retain(|id| Some(id) != quarantine.as_ref());
        let items = self.search(mailbox, &folders, internet_message_id).await?;
        let already_removed = match &quarantine {
            Some(id) => self
                .search(mailbox, std::slice::from_ref(id), internet_message_id)
                .await?
                .len(),
            None => 0,
        };
        Ok(Found {
            items,
            already_removed,
        })
    }

    async fn remove(&self, item: &Item, mode: RemovalMode) -> Result<(), ProviderError> {
        let destination = match mode {
            RemovalMode::RecoverableItems => {
                r#"<t:DistinguishedFolderId Id="recoverableitemsdeletions"/>"#.to_string()
            }
            RemovalMode::QuarantineFolder => match self.quarantine_folder(&item.mailbox).await? {
                Some(id) => id,
                None => self.create_folder(&item.mailbox).await?,
            },
        };
        let body = format!(
            "<m:MoveItem><m:ToFolderId>{destination}</m:ToFolderId><m:ItemIds>\
             <t:ItemId Id=\"{}\" ChangeKey=\"{}\"/></m:ItemIds></m:MoveItem>",
            xml(&item.id)?,
            xml(&item.change_key)?
        );
        self.call(Some(&item.mailbox), &body).await.map(|_| ())
    }

    /// One level. A group inside the group is expanded in its own turn.
    async fn members(&self, address: &str) -> Result<Option<Members>, ProviderError> {
        let body = format!(
            "<m:ExpandDL><m:Mailbox><t:EmailAddress>{}</t:EmailAddress></m:Mailbox></m:ExpandDL>",
            xml(address)?
        );
        let expanded = match self.call(None, &body).await {
            Ok(messages) => messages,
            Err(ProviderError::NoMailbox) => return Ok(None),
            Err(err) => return Err(err),
        };
        let addresses = expanded
            .iter()
            .flat_map(|message| message.all("EmailAddress"))
            .map(|address| address.text.trim().to_string())
            .filter(|address| address.contains('@'))
            .collect();
        Ok(Some(Members {
            addresses,
            keeps_copy: false,
        }))
    }

    async fn sync_directory(&self) -> Result<Vec<Recipient>, ProviderError> {
        Err(ProviderError::Refused(
            "Exchange Web Services has no directory listing; import a CSV of recipients".into(),
        ))
    }
}

fn folder_id(node: &Node) -> Result<String, ProviderError> {
    Ok(format!(
        "<t:FolderId Id=\"{}\"/>",
        xml(node.attribute("Id").unwrap_or_default())?
    ))
}

/// Escape a value for an attribute or text. XML 1.0 has no way to write most
/// control characters, so a value with one cannot be sent.
fn xml(value: &str) -> Result<String, ProviderError> {
    let legal = |c: char| matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}');
    if !value.chars().all(legal) {
        return Err(ProviderError::Refused(
            "a value has a control character that XML cannot carry".into(),
        ));
    }
    Ok(escape(value).into_owned())
}

fn ews_error(code: &str, text: &str, node: &Node) -> ProviderError {
    let text: String = text.chars().take(200).collect();
    match code {
        "ErrorNonExistentMailbox"
        | "ErrorMailboxNotFound"
        | "ErrorNameResolutionNoResults"
        | "ErrorNameResolutionNoMailbox"
        | "ErrorInvalidSmtpAddress" => ProviderError::NoMailbox,
        "ErrorServerBusy" => {
            let wait = node
                .all("Value")
                .into_iter()
                .find(|value| value.attribute("Name") == Some("BackOffMilliseconds"))
                .and_then(|value| value.text.trim().parse().ok())
                .map_or(Duration::from_secs(60), Duration::from_millis);
            ProviderError::Busy(wait)
        }
        "ErrorItemNotFound" => ProviderError::Retry(
            "the message was moved or deleted while it was being removed".into(),
        ),
        "ErrorImpersonateUserDenied" | "ErrorImpersonationDenied" => ProviderError::Retry(format!(
            "{code}: the service account may not act as this mailbox. Check the management scope"
        )),
        "ErrorSchemaValidation" | "ErrorInvalidRequest" => {
            ProviderError::Refused(format!("Exchange returned {code}: {text}"))
        }
        _ => ProviderError::Retry(format!("Exchange returned {code}: {text}")),
    }
}

/// An element of a SOAP reply. Names have no prefix.
#[derive(Debug, Default)]
struct Node {
    name: String,
    attributes: Vec<(String, String)>,
    text: String,
    children: Vec<Node>,
}

impl Node {
    fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// The first element called `name` below this one, at any depth.
    fn find(&self, name: &str) -> Option<&Node> {
        self.children.iter().find_map(|child| {
            if child.name == name {
                Some(child)
            } else {
                child.find(name)
            }
        })
    }

    fn all(&self, name: &str) -> Vec<&Node> {
        let mut out = Vec::new();
        for child in &self.children {
            if child.name == name {
                out.push(child);
            }
            out.extend(child.all(name));
        }
        out
    }

    fn text_of(&self, name: &str) -> Option<&str> {
        self.find(name).map(|node| node.text.as_str())
    }

    fn into_child(self, name: &str) -> Option<Node> {
        self.children.into_iter().find(|child| child.name == name)
    }
}

/// Deeper than any EWS reply, and shallow enough to recurse over.
const MAX_DEPTH: usize = 64;

/// The envelope element. The parser expands no entities beyond XML's own
/// five, and a document type is refused.
fn parse(body: &[u8]) -> Result<Node, String> {
    let mut reader = Reader::from_reader(body);
    let mut stack = vec![Node::default()];
    let mut buffer = Vec::new();
    loop {
        let event = reader
            .read_event_into(&mut buffer)
            .map_err(|err| format!("not valid XML: {err}"))?;
        match event {
            Event::Start(start) => {
                if stack.len() > MAX_DEPTH {
                    return Err("the reply is nested too deeply".into());
                }
                stack.push(element(&start)?);
            }
            Event::Empty(start) => {
                let node = element(&start)?;
                stack.last_mut().expect("a root").children.push(node);
            }
            Event::End(_) => {
                let node = stack.pop().expect("a root");
                stack
                    .last_mut()
                    .ok_or("an element ends that never started")?
                    .children
                    .push(node);
            }
            Event::Text(text) => {
                let text = text.xml10_content();
                stack.last_mut().expect("a root").text.push_str(&text);
            }
            Event::CData(text) => {
                let text = text.xml10_content();
                stack.last_mut().expect("a root").text.push_str(&text);
            }
            Event::GeneralRef(reference) => {
                let entity = format!("&{};", &*reference);
                let decoded = quick_xml::escape::unescape(&entity)
                    .map_err(|err| format!("not valid XML: {err}"))?;
                stack.last_mut().expect("a root").text.push_str(&decoded);
            }
            Event::DocType(_) => return Err("the reply has a document type".into()),
            Event::Eof => break,
            Event::Decl(_) | Event::Comment(_) | Event::PI(_) => {}
        }
        buffer.clear();
    }
    let mut root = stack.pop().unwrap_or_default();
    if !stack.is_empty() || root.children.len() != 1 {
        return Err("the reply is not one whole document".into());
    }
    let envelope = root.children.remove(0);
    if envelope.name != "Envelope" {
        return Err("the reply is not a SOAP envelope".into());
    }
    Ok(envelope)
}

fn element(start: &quick_xml::events::BytesStart) -> Result<Node, String> {
    let mut attributes = Vec::new();
    for attribute in start.attributes() {
        let attribute = attribute.map_err(|err| format!("not valid XML: {err}"))?;
        let value = quick_xml::escape::unescape(&attribute.value)
            .map_err(|err| format!("not valid XML: {err}"))?
            .into_owned();
        attributes.push((attribute.key.local_name().as_ref().to_string(), value));
    }
    Ok(Node {
        name: start.local_name().as_ref().to_string(),
        attributes,
        ..Node::default()
    })
}
