//! The OpenAPI document at `/api/v1/openapi.json`.
use crate::{error::ErrorBody, routes::*};
use utoipa::{
    openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme},
    IntoResponses, Modify, OpenApi,
};

/// Errors any route can answer with.
#[derive(IntoResponses)]
#[allow(dead_code)]
pub enum Errors {
    /// The request is not valid.
    #[response(status = 400)]
    Invalid(ErrorBody),
    /// No valid token or session.
    #[response(status = 401)]
    Unauthenticated(ErrorBody),
    /// The caller's role does not allow this.
    #[response(status = 403)]
    Forbidden(ErrorBody),
    /// No such thing, or it belongs to a tenant the caller cannot see.
    #[response(status = 404)]
    NotFound(ErrorBody),
    /// The current state does not allow this.
    #[response(status = 409)]
    Conflict(ErrorBody),
}

struct Token;

impl Modify for Token {
    fn modify(&self, api: &mut utoipa::openapi::OpenApi) {
        let mut scheme = HttpBuilder::new().scheme(HttpAuthScheme::Bearer).build();
        scheme.description = Some(
            "An API token from Account, or POST /api/v1/me/tokens. Starts with `cwk_`.".into(),
        );
        api.components
            .get_or_insert_with(Default::default)
            .add_security_scheme("token", SecurityScheme::Http(scheme));
    }
}

/// `get_messages_id` for `GET /api/v1/messages/{id}`. Clients are generated
/// from these, and handler names such as `list` repeat.
struct OperationIds;

impl Modify for OperationIds {
    fn modify(&self, api: &mut utoipa::openapi::OpenApi) {
        for (path, item) in &mut api.paths.paths {
            let words: Vec<String> = path
                .trim_start_matches("/api/v1")
                .split('/')
                .filter(|part| !part.is_empty())
                .map(|part| part.trim_matches(['{', '}']).replace('-', "_"))
                .collect();
            for (method, operation) in [
                ("get", &mut item.get),
                ("post", &mut item.post),
                ("put", &mut item.put),
                ("patch", &mut item.patch),
                ("delete", &mut item.delete),
            ] {
                if let Some(operation) = operation {
                    operation.operation_id = Some(format!("{method}_{}", words.join("_")));
                }
            }
        }
    }
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Currawong admin API",
        description = "Message tracking, quarantine, policies, domains, users, tenants and audit. \
            `?tenant=` narrows any list to one tenant. Things in a tenant the caller cannot see \
            are reported as not found.",
        license(name = "MIT", identifier = "MIT"),
    ),
    servers((url = "/", description = "This gateway")),
    security(("token" = [])),
    modifiers(&Token, &OperationIds),
    components(schemas(ErrorBody)),
    tags(
        (name = "account", description = "The caller's own profile and API tokens"),
        (name = "messages", description = "Message tracking and removal"),
        (name = "quarantine", description = "Held mail"),
        (name = "policies", description = "Policies and the policy pack"),
        (name = "domains", description = "Domains, ownership checks and mail routes"),
        (name = "users", description = "People who can sign in"),
        (name = "smtp-logins", description = "Logins that servers and devices send mail with"),
        (name = "tenants", description = "Customers, MSPs and branding"),
        (name = "reports", description = "Usage and verdict counts"),
        (name = "health", description = "Exchange servers, mail flow, directory syncs and feeds"),
        (name = "certificates", description = "S/MIME certificates of recipients"),
        (name = "audit", description = "The tamper-evident audit log"),
        (name = "settings", description = "The gateway's configuration"),
    ),
    paths(
        account::me, account::list_tokens, account::create_token, account::revoke_token,
        messages::list, messages::get, messages::remove, messages::portal, messages::withdraw, messages::unlock,
        refusals::list, removals::list, removals::create,
        quarantine::list, quarantine::get, quarantine::release, quarantine::delete,
        policies::list, policies::get, policies::put, policies::delete, policies::get_trial, policies::get_default, policies::export,
        policies::import, policies::list_new, policies::add_new, policies::dismiss_new,
        certificates::list, certificates::create, certificates::delete,
        domains::list, domains::create, domains::get, domains::delete, domains::verify,
        domains::set_route, records::get, records::create_key, records::activate_key, domains::activate, domains::deactivate,
        setup::get, setup::check_now, setup::check_pasted, setup::journal,
        users::list, users::create, users::get, users::update, users::delete, users::reset,
        smtp_logins::list, smtp_logins::create, smtp_logins::reset, smtp_logins::delete,
        tenants::list, tenants::create, tenants::get, tenants::update, tenants::delete,
        tenants::branding, tenants::set_branding, tenants::set_logo,
        mailboxes::get, mailboxes::put_secret, mailboxes::sync_now, mailboxes::put_recipients,
        reports::usage, reports::summary, reports::trial,
        health::get, health::import,
        audit::list, audit::verify,
        settings::get,
    )
)]
pub struct ApiDoc;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn walk(value: &serde_json::Value, found: &mut Vec<(String, String)>) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    if let ("$ref" | "operationId", Some(text)) = (key.as_str(), value.as_str()) {
                        found.push((key.clone(), text.to_string()));
                    }
                    walk(value, found);
                }
            }
            serde_json::Value::Array(items) => items.iter().for_each(|item| walk(item, found)),
            _ => {}
        }
    }

    /// What `npx @redocly/cli lint` found missing once.
    #[test]
    fn every_reference_resolves_and_every_operation_has_its_own_id() {
        let json = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let mut found = Vec::new();
        walk(&json, &mut found);
        let mut ids = BTreeSet::new();
        for (kind, text) in found {
            if kind == "$ref" {
                let target = json.pointer(text.trim_start_matches('#'));
                assert!(target.is_some(), "{text} is not in the document");
            } else {
                assert!(ids.insert(text.clone()), "{text} is used twice");
            }
        }
        assert!(ids.contains("get_messages_id"), "{ids:?}");
    }

    /// Every API route is documented, and nothing else is.
    #[test]
    fn the_document_lists_exactly_the_routes_in_the_table() {
        let json = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let documented: BTreeSet<String> = json["paths"]
            .as_object()
            .unwrap()
            .iter()
            .flat_map(|(path, item)| {
                item.as_object()
                    .unwrap()
                    .keys()
                    .map(move |method| format!("{} {path}", method.to_uppercase()))
            })
            .collect();
        let routed: BTreeSet<String> = api()
            .iter()
            .map(|route| format!("{} {}", route.method, route.path))
            .collect();
        assert_eq!(documented, routed);
    }
}
