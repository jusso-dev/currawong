//! Domains: claim, prove ownership with a TXT record, say where mail goes,
//! then activate. Nothing is accepted for a domain until all of that is done.
use crate::{auth::Actor, error::ApiError, openapi::Errors, state::AppState, tenant::TenantScope};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use currawong_core::config::{normalise_domain, DomainRoute, MailboxPlatform};
use currawong_quarantine::Role;
use currawong_store::{Domain, Scope};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

#[derive(Debug, Default, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Tenant {
    /// The tenant the domain belongs to. The caller's own by default.
    pub tenant: Option<String>,
}

/// A domain and how to prove it.
#[derive(Debug, Serialize, ToSchema)]
pub struct DomainInfo {
    pub domain: String,
    pub tenant_id: Option<String>,
    /// `file` for one set in the configuration file, else `admin`.
    pub source: String,
    /// Publish a TXT record here...
    pub txt_name: Option<String>,
    /// ...with this value.
    pub txt_value: Option<String>,
    pub verified_at: Option<i64>,
    /// Mail is accepted.
    pub active: bool,
    /// Where mail is delivered, with the fields of `[[domains.routes]]`.
    #[schema(value_type = Option<Object>)]
    pub route: Option<DomainRoute>,
    /// The gateway's operator set the route, so it may lead to a private
    /// address.
    pub route_vetted: bool,
}

impl From<Domain> for DomainInfo {
    fn from(domain: Domain) -> Self {
        Self {
            txt_name: Some(domain.txt_name()),
            txt_value: Some(domain.txt_value),
            domain: domain.domain,
            tenant_id: Some(domain.tenant_id),
            source: "admin".into(),
            verified_at: domain.verified_at,
            active: domain.active,
            route: domain.route,
            route_vetted: domain.route_vetted,
        }
    }
}

#[derive(Deserialize, ToSchema)]
pub struct NewDomain {
    pub domain: String,
    pub tenant: Option<String>,
}

/// The fields of `[[domains.routes]]` in the configuration, without `domain`.
#[derive(Deserialize, ToSchema)]
pub struct RouteBody {
    #[serde(flatten)]
    #[schema(value_type = Object)]
    pub fields: serde_json::Map<String, serde_json::Value>,
}

/// Domains from the configuration file and from the database.
pub async fn all(state: &AppState, scope: Scope) -> Result<Vec<DomainInfo>, ApiError> {
    state
        .run(move |s| {
            let cfg = &s.cfg;
            let live = cfg.live();
            let mut names: Vec<String> = cfg
                .domains
                .accept
                .iter()
                .map(|domain| normalise_domain(domain))
                .collect();
            for tenant in &cfg.relay.tenants {
                names.extend(tenant.domains.iter().map(|domain| normalise_domain(domain)));
            }
            names.sort();
            names.dedup();
            let mut out: Vec<DomainInfo> = names
                .into_iter()
                .map(|domain| DomainInfo {
                    tenant_id: live.owner(&domain),
                    source: "file".into(),
                    txt_name: None,
                    txt_value: None,
                    verified_at: None,
                    active: live.accepts(&domain),
                    route: cfg.domains.route_for(&domain).cloned(),
                    route_vetted: true,
                    domain,
                })
                .filter(|info| scope.allows(info.tenant_id.as_deref()))
                .collect();
            out.extend(s.store.tenants.domains(&scope)?.into_iter().map(Into::into));
            out.sort_by(|a, b| a.domain.cmp(&b.domain));
            Ok(out)
        })
        .await
}

pub async fn one(
    state: &AppState,
    actor: &Actor,
    at: &Tenant,
    domain: &str,
) -> Result<DomainInfo, ApiError> {
    let domain = normalise_domain(domain);
    let scope = actor.narrow(at.tenant.as_deref())?;
    all(state, scope)
        .await?
        .into_iter()
        .find(|info| info.domain == domain)
        .ok_or(ApiError::NotFound)
}

pub async fn claim(
    state: &AppState,
    actor: &Actor,
    new: NewDomain,
) -> Result<DomainInfo, ApiError> {
    let tenant = actor.target(new.tenant.as_deref())?;
    let domain = normalise_domain(&new.domain);
    if state
        .cfg
        .live()
        .owner(&domain)
        .is_some_and(|owner| owner == tenant)
    {
        return Err(ApiError::Conflict(format!("{domain} is already set up")));
    }
    let work = {
        let (tenant, domain) = (tenant.clone(), domain.clone());
        state.run(move |s| Ok(s.store.tenants.add_domain(&tenant, &domain)?))
    };
    let made = state
        .audited(
            actor,
            Some(&tenant),
            "domain.add",
            &domain,
            serde_json::Value::Null,
            work,
        )
        .await?;
    Ok(made.into())
}

/// Look the TXT record up now and mark the domain as proved.
pub async fn prove(
    state: &AppState,
    actor: &Actor,
    at: &Tenant,
    domain: &str,
) -> Result<DomainInfo, ApiError> {
    let (tenant, claim) = claimed(state, actor, at, domain).await?;
    let records = state.dns.txt(&claim.txt_name()).await.map_err(|err| {
        tracing::warn!(domain = %claim.domain, %err, "ownership lookup failed");
        ApiError::Conflict(format!(
            "the DNS lookup for {} failed. Try again shortly",
            claim.txt_name()
        ))
    })?;
    let work = {
        let (tenant, domain) = (tenant.clone(), claim.domain.clone());
        state.run(move |s| Ok(s.store.tenants.verify_domain(&tenant, &domain, &records)?))
    };
    let done = state
        .audited(
            actor,
            Some(&tenant),
            "domain.verify",
            &claim.domain,
            serde_json::Value::Null,
            work,
        )
        .await?;
    state.publish_tenants().await?;
    Ok(done.into())
}

/// The database claim. Domains in the configuration file have none.
async fn claimed(
    state: &AppState,
    actor: &Actor,
    at: &Tenant,
    domain: &str,
) -> Result<(String, Domain), ApiError> {
    let info = one(state, actor, at, domain).await?;
    let Some(tenant) = info.tenant_id.filter(|_| info.source == "admin") else {
        return Err(ApiError::Conflict(format!(
            "{} is set in the configuration file: change it there",
            info.domain
        )));
    };
    let (id, domain) = (tenant.clone(), info.domain);
    let claim = state
        .run(move |s| Ok(s.store.tenants.domain(&id, &domain)?))
        .await?;
    Ok((tenant, claim))
}

/// Files on the gateway are named by its operator only: a tenant's
/// administrator could otherwise point the daemon at any path.
fn check_route(actor: &Actor, route: &DomainRoute) -> Result<(), ApiError> {
    if actor.role == Role::PlatformAdmin {
        return Ok(());
    }
    if let Some(
        MailboxPlatform::ExchangeOnPrem {
            ca_file: Some(_), ..
        }
        | MailboxPlatform::ExchangeOnPrem {
            client_cert: Some(_),
            ..
        },
    ) = &route.platform
    {
        return Err(ApiError::Invalid(
            "only a platform administrator can name certificate files on the gateway".into(),
        ));
    }
    Ok(())
}

/// Refuse a route whose servers would not take our mail.
async fn probe(
    state: &AppState,
    route: &DomainRoute,
    vetted: bool,
    refusal: &str,
) -> Result<(), ApiError> {
    let Some(check) = &state.route_check else {
        return Ok(());
    };
    match check.check(route, vetted).await {
        Some(found) if !found.passed => Err(ApiError::Conflict(format!(
            "{refusal} {}",
            found.messages.join(" ")
        ))),
        _ => Ok(()),
    }
}

/// Set where mail goes. An active domain moves to the new servers at once if
/// they pass the check, and stays with the old ones if they do not.
pub async fn route_to(
    state: &AppState,
    actor: &Actor,
    at: &Tenant,
    domain: &str,
    mut fields: serde_json::Map<String, serde_json::Value>,
) -> Result<DomainInfo, ApiError> {
    let (tenant, claim) = claimed(state, actor, at, domain).await?;
    fields.insert("domain".into(), claim.domain.clone().into());
    let route: DomainRoute =
        serde_json::from_value(fields.into()).map_err(|err| ApiError::Invalid(err.to_string()))?;
    check_route(actor, &route)?;
    let vetted = actor.role == Role::PlatformAdmin;
    if claim.active {
        let refusal = "nothing was changed.";
        probe(state, &route, vetted, refusal).await?;
    }
    let details = serde_json::to_value(&route).map_err(ApiError::internal)?;
    state
        .audit(actor, Some(&tenant), "domain.route", &claim.domain, details)
        .await?;
    let saved = {
        let domain = claim.domain.clone();
        state
            .run(move |s| {
                let tenants = &s.store.tenants;
                let saved = tenants.set_route(&tenant, &domain, &route, vetted)?;
                // Saving switches it off. Nothing is published in between.
                if claim.active {
                    return Ok(tenants.set_active(&tenant, &domain, true)?);
                }
                Ok(saved)
            })
            .await?
    };
    state.publish_tenants().await?;
    Ok(saved.into())
}

/// Switch mail on or off. Switching on first checks that the domain is
/// proved and routed, and that the mail server answers as it should.
pub async fn switch(
    state: &AppState,
    actor: &Actor,
    at: &Tenant,
    domain: &str,
    active: bool,
) -> Result<DomainInfo, ApiError> {
    let (tenant, claim) = claimed(state, actor, at, domain).await?;
    if let (true, Some(_), Some(route)) = (active, claim.verified_at, &claim.route) {
        let refusal = "the domain was not activated.";
        probe(state, route, claim.route_vetted, refusal).await?;
    }
    let work = {
        let (tenant, domain) = (tenant.clone(), claim.domain.clone());
        state.run(move |s| Ok(s.store.tenants.set_active(&tenant, &domain, active)?))
    };
    let action = if active {
        "domain.activate"
    } else {
        "domain.deactivate"
    };
    let done = state
        .audited(
            actor,
            Some(&tenant),
            action,
            &claim.domain,
            serde_json::Value::Null,
            work,
        )
        .await?;
    state.publish_tenants().await?;
    Ok(done.into())
}

/// Retire a tenant's signing keys, for one domain or for all.
pub async fn stop_signing(
    state: &AppState,
    tenant: &str,
    domain: Option<&str>,
) -> Result<(), ApiError> {
    match &state.sending {
        Some(sending) => sending
            .retire_keys(tenant, domain)
            .await
            .map_err(ApiError::internal),
        None => Ok(()),
    }
}

pub async fn drop_claim(
    state: &AppState,
    actor: &Actor,
    at: &Tenant,
    domain: &str,
) -> Result<(), ApiError> {
    let (tenant, claim) = claimed(state, actor, at, domain).await?;
    state
        .audit(
            actor,
            Some(&tenant),
            "domain.remove",
            &claim.domain,
            serde_json::Value::Null,
        )
        .await?;
    // Before the claim goes: somebody else may prove the domain next, and mail
    // must not be signed for it here any more.
    stop_signing(state, &tenant, Some(&claim.domain)).await?;
    state
        .run(move |s| Ok(s.store.tenants.remove_domain(&tenant, &claim.domain)?))
        .await?;
    state.publish_tenants().await
}

/// List domains
#[utoipa::path(get, path = "/api/v1/domains", tag = "domains", params(Tenant),
    responses((status = 200, description = "From the file and the database", body = Vec<DomainInfo>), Errors))]
pub async fn list(
    State(state): State<AppState>,
    TenantScope(scope): TenantScope,
) -> Result<Json<Vec<DomainInfo>>, ApiError> {
    all(&state, scope).await.map(Json)
}

/// Add a domain
///
/// Answers with the TXT record that proves it. The domain receives nothing
/// until it is verified, routed and activated.
#[utoipa::path(post, path = "/api/v1/domains", tag = "domains", request_body = NewDomain,
    responses((status = 201, description = "Added", body = DomainInfo), Errors))]
pub async fn create(
    State(state): State<AppState>,
    actor: Actor,
    Json(new): Json<NewDomain>,
) -> Result<(StatusCode, Json<DomainInfo>), ApiError> {
    let made = claim(&state, &actor, new).await?;
    Ok((StatusCode::CREATED, Json(made)))
}

/// One domain
#[utoipa::path(get, path = "/api/v1/domains/{domain}", tag = "domains",
    params(("domain" = String, Path, description = "Domain name"), Tenant),
    responses((status = 200, description = "The domain", body = DomainInfo), Errors))]
pub async fn get(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Query(at): Query<Tenant>,
) -> Result<Json<DomainInfo>, ApiError> {
    one(&state, &actor, &at, &domain).await.map(Json)
}

/// Remove a domain
#[utoipa::path(delete, path = "/api/v1/domains/{domain}", tag = "domains",
    params(("domain" = String, Path, description = "Domain name"), Tenant),
    responses((status = 204, description = "Removed"), Errors))]
pub async fn delete(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Query(at): Query<Tenant>,
) -> Result<StatusCode, ApiError> {
    drop_claim(&state, &actor, &at, &domain).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Check the TXT record now
#[utoipa::path(post, path = "/api/v1/domains/{domain}/verify", tag = "domains",
    params(("domain" = String, Path, description = "Domain name"), Tenant),
    responses((status = 200, description = "Verified", body = DomainInfo), Errors))]
pub async fn verify(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Query(at): Query<Tenant>,
) -> Result<Json<DomainInfo>, ApiError> {
    prove(&state, &actor, &at, &domain).await.map(Json)
}

/// Set where mail is delivered
///
/// An active domain stays active: mail goes to the new servers at once. If
/// Exchange servers fail their check, nothing is changed.
#[utoipa::path(put, path = "/api/v1/domains/{domain}/route", tag = "domains",
    params(("domain" = String, Path, description = "Domain name"), Tenant), request_body = RouteBody,
    responses((status = 200, description = "Saved", body = DomainInfo), Errors))]
pub async fn set_route(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Query(at): Query<Tenant>,
    Json(body): Json<RouteBody>,
) -> Result<Json<DomainInfo>, ApiError> {
    route_to(&state, &actor, &at, &domain, body.fields)
        .await
        .map(Json)
}

/// Start accepting mail
#[utoipa::path(post, path = "/api/v1/domains/{domain}/activate", tag = "domains",
    params(("domain" = String, Path, description = "Domain name"), Tenant),
    responses((status = 200, description = "Active", body = DomainInfo), Errors))]
pub async fn activate(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Query(at): Query<Tenant>,
) -> Result<Json<DomainInfo>, ApiError> {
    switch(&state, &actor, &at, &domain, true).await.map(Json)
}

/// Stop accepting mail
#[utoipa::path(post, path = "/api/v1/domains/{domain}/deactivate", tag = "domains",
    params(("domain" = String, Path, description = "Domain name"), Tenant),
    responses((status = 200, description = "Not active", body = DomainInfo), Errors))]
pub async fn deactivate(
    State(state): State<AppState>,
    actor: Actor,
    Path(domain): Path<String>,
    Query(at): Query<Tenant>,
) -> Result<Json<DomainInfo>, ApiError> {
    switch(&state, &actor, &at, &domain, false).await.map(Json)
}
