//! Every admin route, in one table: its method, path and the permission it
//! needs. The router, the RBAC tests, the cross-tenant tests and the check
//! that the OpenAPI document is complete are all driven by it, so a route
//! cannot be added without them.
/// `method "path" Permission handler;` for each route.
macro_rules! table {
    ($($method:ident $path:literal $permission:ident $handler:path;)*) => {
        vec![$(Route::new(table!(@ $method), $path, $permission, $method($handler))),*]
    };
    (@ get) => { Method::GET };
    (@ post) => { Method::POST };
    (@ put) => { Method::PUT };
    (@ patch) => { Method::PATCH };
    (@ delete) => { Method::DELETE };
}

pub mod account;
pub mod audit;
pub mod certificates;
pub mod click;
pub mod domains;
pub mod health;
pub mod mailboxes;
pub mod messages;
pub mod policies;
pub mod portal;
pub mod quarantine;
pub mod records;
pub mod refusals;
pub mod removals;
pub mod reports;
pub mod settings;
pub mod setup;
pub mod smtp_logins;
pub mod tenants;
pub mod ui;
pub mod users;

use crate::{
    auth,
    rbac::Permission::{self, *},
    state::AppState,
};
use axum::{
    extract::Request,
    http::Method,
    middleware::{from_fn, Next},
    routing::{delete, get, patch, post, put, MethodRouter},
};

pub struct Route {
    pub method: Method,
    pub path: &'static str,
    pub permission: Permission,
    pub handler: MethodRouter<AppState>,
}

impl Route {
    fn new(
        method: Method,
        path: &'static str,
        permission: Permission,
        handler: MethodRouter<AppState>,
    ) -> Self {
        // The check wraps the handler here, so a table entry is protected
        // however the table is used.
        let guard = from_fn(move |req: Request, next: Next| auth::require(permission, req, next));
        Self {
            method,
            path,
            permission,
            handler: handler.route_layer(guard),
        }
    }
}

/// `/api/v1`.
pub fn api() -> Vec<Route> {
    table! {
        get "/api/v1/me" OwnAccount account::me;
        get "/api/v1/me/tokens" OwnAccount account::list_tokens;
        post "/api/v1/me/tokens" OwnAccount account::create_token;
        delete "/api/v1/me/tokens/{id}" OwnAccount account::revoke_token;

        get "/api/v1/messages" MessagesRead messages::list;
        get "/api/v1/messages/{id}" MessagesRead messages::get;
        post "/api/v1/messages/{id}/remove" MessagesRemove messages::remove;
        get "/api/v1/messages/{id}/portal" MessagesRead messages::portal;
        post "/api/v1/messages/{id}/withdraw" MessagesRemove messages::withdraw;
        post "/api/v1/messages/{id}/unlock" MessagesRemove messages::unlock;
        get "/api/v1/refusals" MessagesRead refusals::list;
        get "/api/v1/removals" MessagesRead removals::list;
        post "/api/v1/removals" MessagesRemove removals::create;

        get "/api/v1/quarantine" QuarantineRead quarantine::list;
        get "/api/v1/quarantine/{id}" QuarantineRead quarantine::get;
        post "/api/v1/quarantine/{id}/release" QuarantineAct quarantine::release;
        post "/api/v1/quarantine/{id}/delete" QuarantineAct quarantine::delete;

        get "/api/v1/policies" PoliciesRead policies::list;
        get "/api/v1/policies/{id}" PoliciesRead policies::get;
        put "/api/v1/policies/{id}" PoliciesWrite policies::put;
        delete "/api/v1/policies/{id}" PoliciesWrite policies::delete;
        get "/api/v1/policies/{id}/trial" PoliciesRead policies::get_trial;
        get "/api/v1/policies/{id}/default" PoliciesRead policies::get_default;
        get "/api/v1/policy-pack" PoliciesRead policies::export;
        put "/api/v1/policy-pack" PoliciesWrite policies::import;
        get "/api/v1/policy-pack/new" PlatformRead policies::list_new;
        post "/api/v1/policy-pack/new/{id}" PlatformWrite policies::add_new;
        delete "/api/v1/policy-pack/new/{id}" PlatformWrite policies::dismiss_new;

        get "/api/v1/certificates" PoliciesRead certificates::list;
        post "/api/v1/certificates" TenantSettings certificates::create;
        delete "/api/v1/certificates/{id}" TenantSettings certificates::delete;

        get "/api/v1/domains" DomainsRead domains::list;
        post "/api/v1/domains" DomainsWrite domains::create;
        get "/api/v1/domains/{domain}" DomainsRead domains::get;
        delete "/api/v1/domains/{domain}" DomainsWrite domains::delete;
        post "/api/v1/domains/{domain}/verify" DomainsWrite domains::verify;
        put "/api/v1/domains/{domain}/route" DomainsWrite domains::set_route;
        post "/api/v1/domains/{domain}/activate" DomainsWrite domains::activate;
        post "/api/v1/domains/{domain}/deactivate" DomainsWrite domains::deactivate;
        get "/api/v1/domains/{domain}/records" DomainsRead records::get;
        post "/api/v1/domains/{domain}/dkim" DomainsWrite records::create_key;
        post "/api/v1/domains/{domain}/dkim/{selector}/activate" DomainsWrite records::activate_key;
        get "/api/v1/domains/{domain}/setup" DomainsRead setup::get;
        post "/api/v1/domains/{domain}/check" DomainsWrite setup::check_now;
        post "/api/v1/domains/{domain}/bypass" DomainsWrite setup::check_pasted;

        get "/api/v1/users" UsersRead users::list;
        post "/api/v1/users" UsersWrite users::create;
        get "/api/v1/users/{id}" UsersRead users::get;
        patch "/api/v1/users/{id}" UsersWrite users::update;
        delete "/api/v1/users/{id}" UsersWrite users::delete;
        post "/api/v1/users/{id}/reset" UsersWrite users::reset;

        get "/api/v1/smtp-logins" UsersRead smtp_logins::list;
        post "/api/v1/smtp-logins" UsersWrite smtp_logins::create;
        post "/api/v1/smtp-logins/{username}/reset" UsersWrite smtp_logins::reset;
        delete "/api/v1/smtp-logins/{username}" UsersWrite smtp_logins::delete;

        get "/api/v1/tenants" TenantsRead tenants::list;
        post "/api/v1/tenants" TenantsWrite tenants::create;
        get "/api/v1/tenants/{id}" TenantsRead tenants::get;
        patch "/api/v1/tenants/{id}" TenantsWrite tenants::update;
        delete "/api/v1/tenants/{id}" TenantsWrite tenants::delete;
        get "/api/v1/tenants/{id}/branding" TenantsRead tenants::branding;
        put "/api/v1/tenants/{id}/branding" TenantSettings tenants::set_branding;
        put "/api/v1/tenants/{id}/branding/logo" TenantSettings tenants::set_logo;
        get "/api/v1/tenants/{id}/mailboxes" TenantsRead mailboxes::get;
        put "/api/v1/tenants/{id}/mailboxes/{platform}/secret" TenantSettings mailboxes::put_secret;
        post "/api/v1/tenants/{id}/mailboxes/sync" TenantSettings mailboxes::sync_now;
        put "/api/v1/tenants/{id}/recipients" TenantSettings mailboxes::put_recipients;
        get "/api/v1/tenants/{id}/journal" TenantsRead setup::journal;

        get "/api/v1/reports/usage" ReportsRead reports::usage;
        get "/api/v1/reports/summary" ReportsRead reports::summary;
        get "/api/v1/reports/trial" ReportsRead reports::trial;

        get "/api/v1/health" DomainsRead health::get;
        post "/api/v1/feeds/{name}/import" PlatformWrite health::import;

        get "/api/v1/audit" AuditRead audit::list;
        get "/api/v1/audit/verify" PlatformRead audit::verify;
        get "/api/v1/settings" PlatformRead settings::get;
    }
}

pub fn table() -> Vec<Route> {
    let mut routes = api();
    routes.extend(ui::table());
    routes
}
