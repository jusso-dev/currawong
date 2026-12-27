//! Every route in the table, for every role.
mod common;

use axum::http::StatusCode;
use common::{admin, Admin, Browser};
use currawong_admin::{rbac, routes};
use currawong_quarantine::Role;
use currawong_store::TenantKind;

const ROLES: [Role; 5] = [
    Role::PlatformAdmin,
    Role::MspAdmin,
    Role::TenantAdmin,
    Role::Auditor,
    Role::EndUser,
];

/// Ids that exist nowhere: the permission check comes first.
fn concrete(path: &str) -> String {
    path.replace("{id}", "nothing")
        .replace("{domain}", "nothing.example")
        .replace("{platform}", "m365")
        .replace("{name}", "nothing")
        .replace("{username}", "nothing")
}

async fn everyone() -> (Admin, Vec<(Role, Browser)>) {
    let admin = admin().await;
    admin.tenant("msp", TenantKind::Msp, None);
    admin.tenant("acme", TenantKind::Customer, Some("msp"));
    let people = ROLES
        .into_iter()
        .map(|role| {
            let tenant = match role {
                Role::PlatformAdmin => None,
                Role::MspAdmin => Some("msp"),
                _ => Some("acme"),
            };
            let email = format!("{}@example.com.au", role.as_str());
            (role, admin.browser(admin.user(&email, role, tenant)))
        })
        .collect();
    (admin, people)
}

#[tokio::test]
async fn rbac_every_route_checks_its_permission_for_every_role() {
    let (admin, people) = everyone().await;
    for (role, browser) in &people {
        for route in routes::table() {
            let path = concrete(route.path);
            let reply = admin
                .call(Some(browser), route.method.clone(), &path, "{}")
                .await;
            let what = format!("{} {} as {}", route.method, route.path, role.as_str());
            if rbac::allows(*role, route.permission) {
                assert_ne!(reply.status, StatusCode::UNAUTHORIZED, "{what}");
                assert!(
                    reply.status != StatusCode::FORBIDDEN,
                    "{what} was refused: {}",
                    reply.body
                );
                assert_ne!(reply.status, StatusCode::INTERNAL_SERVER_ERROR, "{what}");
            } else {
                assert_eq!(reply.status, StatusCode::FORBIDDEN, "{what}");
            }
        }
    }
}

#[tokio::test]
async fn rbac_an_auditor_can_change_nothing_on_any_route() {
    let (admin, people) = everyone().await;
    let auditor = &people
        .iter()
        .find(|(role, _)| *role == Role::Auditor)
        .unwrap()
        .1;
    let mut checked = 0;
    for route in routes::table() {
        // Their own password and tokens are the only things that are theirs.
        if route.method.is_safe() || route.permission == rbac::Permission::OwnAccount {
            continue;
        }
        assert!(route.permission.writes(), "{} {}", route.method, route.path);
        let path = concrete(route.path);
        let reply = admin
            .call(Some(auditor), route.method.clone(), &path, "{}")
            .await;
        assert_eq!(
            reply.status,
            StatusCode::FORBIDDEN,
            "{} {path}",
            route.method
        );
        checked += 1;
    }
    assert!(checked > 30, "only {checked} routes checked");
}

#[tokio::test]
async fn rbac_nothing_answers_without_signing_in() {
    let admin = admin().await;
    for route in routes::table() {
        let path = concrete(route.path);
        let reply = admin.call(None, route.method.clone(), &path, "{}").await;
        if route.path.starts_with("/api/") {
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{path}");
            assert_eq!(reply.json()["code"], "unauthenticated");
        } else {
            assert_eq!(reply.status, StatusCode::SEE_OTHER, "{path}");
            assert!(reply.location().starts_with("/login"), "{path}");
        }
    }
}

#[tokio::test]
async fn rbac_nobody_can_hand_out_more_than_they_hold() {
    let (admin, people) = everyone().await;
    let person = |role: Role| &people.iter().find(|(r, _)| *r == role).unwrap().1;
    let create = |email: &str, role: &str, tenant: &str| {
        format!(r#"{{"email":"{email}","name":"N","role":"{role}","tenant_id":{tenant}}}"#)
    };
    for (who, role, tenant, expected) in [
        (
            Role::TenantAdmin,
            "platform_admin",
            "null",
            StatusCode::FORBIDDEN,
        ),
        (
            Role::TenantAdmin,
            "msp_admin",
            "\"acme\"",
            StatusCode::FORBIDDEN,
        ),
        (
            Role::TenantAdmin,
            "tenant_admin",
            "\"msp\"",
            StatusCode::FORBIDDEN,
        ),
        (Role::TenantAdmin, "auditor", "null", StatusCode::FORBIDDEN),
        (
            Role::TenantAdmin,
            "end_user",
            "\"acme\"",
            StatusCode::CREATED,
        ),
        (
            Role::MspAdmin,
            "platform_admin",
            "null",
            StatusCode::FORBIDDEN,
        ),
        (
            Role::MspAdmin,
            "tenant_admin",
            "\"acme\"",
            StatusCode::CREATED,
        ),
        (
            Role::PlatformAdmin,
            "msp_admin",
            "\"acme\"",
            StatusCode::BAD_REQUEST,
        ),
        (
            Role::PlatformAdmin,
            "platform_admin",
            "null",
            StatusCode::CREATED,
        ),
    ] {
        let email = format!("{}-{role}@example.com.au", who.as_str());
        let body = create(&email, role, tenant);
        let reply = admin.post(person(who), "/api/v1/users", &body).await;
        assert_eq!(
            reply.status,
            expected,
            "{} -> {role} {tenant}: {}",
            who.as_str(),
            reply.body
        );
    }
    // Nor take over somebody who holds more.
    let root = &person(Role::PlatformAdmin).user.id;
    let msp = &person(Role::MspAdmin).user.id;
    let tenant_admin = person(Role::TenantAdmin);
    for path in [
        format!("/api/v1/users/{root}/reset"),
        format!("/api/v1/users/{msp}/reset"),
    ] {
        assert_eq!(
            admin.post(tenant_admin, &path, "{}").await.status,
            StatusCode::NOT_FOUND
        );
    }
    // Nor raise themselves.
    let own = format!("/api/v1/users/{}", tenant_admin.user.id);
    let reply = admin
        .call(
            Some(tenant_admin),
            axum::http::Method::PATCH,
            &own,
            r#"{"role":"platform_admin"}"#,
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
}
