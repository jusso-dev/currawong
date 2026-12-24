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
    modifiers(&Token),
    tags(
        (name = "account", description = "The caller's own profile and API tokens"),
        (name = "messages", description = "Message tracking and removal"),
        (name = "quarantine", description = "Held mail"),
        (name = "policies", description = "Policies and the policy pack"),
        (name = "domains", description = "Domains, ownership checks and mail routes"),
        (name = "users", description = "People who can sign in"),
        (name = "tenants", description = "Customers, MSPs and branding"),
        (name = "reports", description = "Usage and verdict counts"),
        (name = "health", description = "Exchange servers, mail flow, directory syncs and feeds"),
        (name = "audit", description = "The tamper-evident audit log"),
        (name = "settings", description = "The gateway's configuration"),
    ),
    paths(
        account::me, account::list_tokens, account::create_token, account::revoke_token,
        messages::list, messages::get, messages::remove, removals::list, removals::create,
        quarantine::list, quarantine::get, quarantine::release, quarantine::delete,
        policies::list, policies::get, policies::put, policies::delete, policies::export,
        policies::import,
        domains::list, domains::create, domains::get, domains::delete, domains::verify,
        domains::set_route, domains::activate, domains::deactivate,
        setup::get, setup::check_now, setup::check_pasted, setup::journal,
        users::list, users::create, users::get, users::update, users::delete, users::reset,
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
