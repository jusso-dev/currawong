//! A small Microsoft Graph: users, groups, contacts, mail folders and
//! messages, with the filters, paging and errors the gateway relies on.
use super::{Reply, Request, Server};
use currawong_core::config::M365Config;
use serde_json::{json, Value};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};

pub const SECRET: &str = "graph-client-secret-value";
/// Objects per page, whatever was asked for.
const PAGE: usize = 2;

#[derive(Debug, Clone)]
pub struct Mail {
    pub id: String,
    pub user: String,
    pub folder: String,
    pub message_id: String,
    pub received: String,
}

#[derive(Default)]
pub struct Tenant {
    pub users: Vec<Value>,
    pub groups: Vec<Value>,
    pub contacts: Vec<Value>,
    /// Group id and its members as `transitiveMembers` lists them.
    pub members: Vec<(String, Vec<Value>)>,
    pub mail: Vec<Mail>,
    /// User id, folder id, name, hidden.
    pub folders: Vec<(String, String, String, bool)>,
    /// Users whose mailbox is not in Exchange Online.
    pub on_premises: Vec<String>,
    /// Replies to give first to requests whose path contains the text.
    pub fail: Vec<(&'static str, Reply)>,
    /// While set, every Graph request gets this reply.
    pub outage: Option<Reply>,
    pub token: u32,
    pub next_link: Option<String>,
}

pub struct FakeGraph {
    pub server: Server,
    pub tenant: Arc<Mutex<Tenant>>,
}

/// A user whose id is `id-<local part>`.
pub fn user(primary: &str, name: &str, aliases: &[&str]) -> Value {
    let local = primary.split('@').next().unwrap();
    let mut proxies = vec![format!("SMTP:{primary}"), format!("SIP:{primary}")];
    proxies.extend(aliases.iter().map(|alias| format!("smtp:{alias}")));
    json!({
        "id": format!("id-{local}"), "displayName": name, "mail": primary,
        "userPrincipalName": format!("{local}@agency.onmicrosoft.com"),
        "proxyAddresses": proxies, "accountEnabled": true, "userType": "Member",
        "onPremisesSyncEnabled": null,
    })
}

pub fn received(offset_secs: i64) -> String {
    (time::OffsetDateTime::now_utc() + time::Duration::seconds(offset_secs))
        .replace_nanosecond(0)
        .unwrap()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

impl Tenant {
    pub fn deliver(&mut self, user: &str, folder: &str, message_id: &str) -> String {
        self.deliver_at(user, folder, message_id, received(0))
    }

    pub fn deliver_at(
        &mut self,
        user: &str,
        folder: &str,
        message_id: &str,
        received: String,
    ) -> String {
        let id = format!("AAMk{}=", self.mail.len());
        self.mail.push(Mail {
            id: id.clone(),
            user: user.into(),
            folder: folder.into(),
            message_id: message_id.into(),
            received,
        });
        id
    }

    /// The folder each copy of the message is in, by user.
    pub fn places(&self, message_id: &str) -> Vec<(String, String)> {
        let mut out: Vec<_> = self
            .mail
            .iter()
            .filter(|mail| mail.message_id == message_id)
            .map(|mail| (mail.user.clone(), mail.folder.clone()))
            .collect();
        out.sort();
        out
    }
}

impl FakeGraph {
    pub async fn start(dir: &Path) -> Self {
        let tenant: Arc<Mutex<Tenant>> = Arc::default();
        let state = Arc::clone(&tenant);
        let server = Server::start(dir, move |request| {
            answer(&mut state.lock().unwrap(), request)
        })
        .await;
        Self { server, tenant }
    }

    pub fn config(&self, tenant: &str, dir: &Path) -> M365Config {
        let secret = dir.join(format!("{tenant}.secret"));
        std::fs::write(&secret, format!("{SECRET}\n")).unwrap();
        toml::from_str(&format!(
            "tenant = {tenant:?}\ndirectory_id = \"agency.example\"\nclient_id = \"app-1\"\n\
             client_secret_file = {secret:?}\nlogin_url = {url:?}\ngraph_url = {url:?}\n\
             ca_file = {ca:?}\n",
            url = self.server.url(""),
            ca = self.server.ca_file,
        ))
        .unwrap()
    }

    pub fn tokens_issued(&self) -> usize {
        self.server
            .count(|r| r.path.last().is_some_and(|p| p == "token"))
    }
}

fn error(status: u16, code: &str) -> Reply {
    Reply::json(
        status,
        json!({ "error": { "code": code, "message": "The request failed." } }),
    )
}

/// The value in `<start>'<value>'<end>`, with doubled quotes undone.
fn literal(filter: &str, start: &str, end: &str) -> Option<String> {
    let quoted = filter.strip_prefix(start)?.strip_suffix(end)?;
    let inner = quoted.strip_prefix('\'')?.strip_suffix('\'')?;
    // A quote that is not doubled ends the literal early: Graph answers 400.
    let undone = inner.replace("''", "\u{0}");
    (!undone.contains('\'')).then(|| undone.replace('\u{0}', "'"))
}

fn page(request: &Request, tenant: &Tenant, all: Vec<Value>) -> Reply {
    let skip: usize = request.query("$skiptoken").parse().unwrap_or(0);
    let mut body = json!({ "value": all.iter().skip(skip).take(PAGE).collect::<Vec<_>>() });
    if skip + PAGE < all.len() {
        body["@odata.nextLink"] = json!(tenant.next_link.clone().unwrap_or_else(|| {
            let mut url = url::Url::parse(&format!("https://{}", request.header("host"))).unwrap();
            url.set_path(&request.path.join("/"));
            let filter = request.query("$filter");
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("$skiptoken", &(skip + PAGE).to_string());
            if !filter.is_empty() {
                pairs.append_pair("$filter", filter);
            }
            drop(pairs);
            url.to_string()
        }));
    }
    Reply::json(200, body)
}

fn by_address(objects: &[Value], filter: &str) -> Option<Vec<Value>> {
    let wanted = literal(filter, "proxyAddresses/any(p:p eq ", ")")?.to_lowercase();
    let has = |object: &&Value| {
        object["proxyAddresses"].as_array().is_some_and(|all| {
            all.iter()
                .any(|p| p.as_str().unwrap().to_lowercase() == wanted)
        })
    };
    Some(objects.iter().filter(has).cloned().collect())
}

fn answer(tenant: &mut Tenant, request: &Request) -> Reply {
    let path = request.path.join("/");
    if path.ends_with("oauth2/v2.0/token") {
        let form: std::collections::BTreeMap<String, String> =
            url::form_urlencoded::parse(request.body.as_bytes())
                .into_owned()
                .collect();
        if form["client_secret"] != SECRET || form["grant_type"] != "client_credentials" {
            return Reply::json(
                401,
                json!({
                    "error": "invalid_client", "error_codes": [7000215],
                    "error_description": format!("bad secret {}", form["client_secret"]),
                }),
            );
        }
        assert!(form["scope"].ends_with("/.default"));
        tenant.token += 1;
        return Reply::json(
            200,
            json!({ "access_token": format!("token-{}", tenant.token), "expires_in": 3599 }),
        );
    }
    if let Some(reply) = &tenant.outage {
        return reply.clone();
    }
    if let Some(n) = tenant.fail.iter().position(|(part, _)| path.contains(part)) {
        return tenant.fail.remove(n).1;
    }
    if request.header("authorization") != format!("Bearer token-{}", tenant.token) {
        return error(401, "InvalidAuthenticationToken");
    }
    let filter = request.query("$filter");
    match (request.method.as_str(), request.segments().as_slice()) {
        ("GET", ["v1.0", kind @ ("users" | "groups" | "contacts")]) => {
            let all = match *kind {
                "users" => &tenant.users,
                "groups" => &tenant.groups,
                _ => &tenant.contacts,
            };
            match filter {
                "" | "mailEnabled eq true" => page(request, tenant, all.clone()),
                _ => match by_address(all, filter) {
                    Some(found) => Reply::json(200, json!({ "value": found })),
                    None => error(400, "BadRequest"),
                },
            }
        }
        ("GET", ["v1.0", "users", id]) => match tenant
            .users
            .iter()
            .find(|user| user["id"] == *id || user["userPrincipalName"] == *id)
        {
            Some(user) => Reply::json(200, user.clone()),
            None => error(404, "Request_ResourceNotFound"),
        },
        ("GET", ["v1.0", "groups", id, "transitiveMembers"]) => {
            match tenant.members.iter().find(|(group, _)| group == id) {
                Some((_, members)) => page(request, tenant, members.clone()),
                None => error(404, "Request_ResourceNotFound"),
            }
        }
        (_, ["v1.0", "users", user, ..]) if tenant.on_premises.iter().any(|u| u == user) => {
            error(404, "MailboxNotEnabledForRESTAPI")
        }
        ("GET", ["v1.0", "users", user, "messages"]) => search(request, tenant, user, None),
        ("GET", ["v1.0", "users", user, "mailFolders", folder, "messages"]) => {
            search(request, tenant, user, Some(folder))
        }
        ("GET", ["v1.0", "users", user, "mailFolders"]) => {
            let Some(name) = literal(filter, "displayName eq ", "") else {
                return error(400, "BadRequest");
            };
            let hidden_too = request.query("includeHiddenFolders") == "true";
            let found: Vec<Value> = tenant
                .folders
                .iter()
                .filter(|(u, _, n, hidden)| u == user && *n == name && (hidden_too || !hidden))
                .map(|(_, id, ..)| json!({ "id": id }))
                .collect();
            Reply::json(200, json!({ "value": found }))
        }
        ("POST", ["v1.0", "users", user, "mailFolders"]) => {
            let body: Value = serde_json::from_str(&request.body).unwrap();
            let name = body["displayName"].as_str().unwrap().to_string();
            if tenant
                .folders
                .iter()
                .any(|(u, _, n, _)| u == user && *n == name)
            {
                return error(409, "ErrorFolderExists");
            }
            let id = format!("folder-{user}");
            let hidden = body["isHidden"] == true;
            tenant
                .folders
                .push((user.to_string(), id.clone(), name, hidden));
            Reply::json(201, json!({ "id": id }))
        }
        ("POST", ["v1.0", "users", user, "messages", id, "move"]) => {
            let body: Value = serde_json::from_str(&request.body).unwrap();
            let folder = body["destinationId"].as_str().unwrap().to_string();
            let moved = tenant.mail.len();
            match tenant
                .mail
                .iter_mut()
                .find(|mail| mail.id == *id && mail.user == *user)
            {
                Some(mail) => {
                    mail.folder = folder;
                    // Moving makes a new copy with a new id.
                    mail.id = format!("AAMk{moved}-moved-{user}=");
                    Reply::json(201, json!({ "id": mail.id }))
                }
                None => error(404, "ErrorItemNotFound"),
            }
        }
        _ => error(400, "BadRequest"),
    }
}

fn search(request: &Request, tenant: &Tenant, user: &str, folder: Option<&str>) -> Reply {
    let Some(wanted) = literal(request.query("$filter"), "internetMessageId eq ", "") else {
        return error(400, "BadRequest");
    };
    let hidden = |id: &str| {
        tenant
            .folders
            .iter()
            .any(|(_, f, _, hide)| f == id && *hide)
    };
    let found = tenant
        .mail
        .iter()
        // Exchange compares without regard to case.
        .filter(|mail| mail.user == user && mail.message_id.eq_ignore_ascii_case(&wanted))
        .filter(|mail| match folder {
            Some(folder) => mail.folder == folder,
            None => !hidden(&mail.folder) && mail.folder != "recoverableitemsdeletions",
        })
        .map(|mail| {
            json!({
                "id": mail.id, "internetMessageId": mail.message_id,
                "receivedDateTime": mail.received, "parentFolderId": mail.folder,
            })
        })
        .collect();
    page(request, tenant, found)
}
