//! Policies. A tenant edits its own; the platform's apply to everyone and
//! only a platform administrator edits them. The pipeline notices a change
//! on its next pass.
use crate::{auth::Actor, error::ApiError, openapi::Errors, rbac::Permission, state::AppState};
use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use currawong_policy::{load_pack, Decided, Policy, PolicyStore};
use currawong_quarantine::Role;
use currawong_store::{MessageRow, Trial};
use serde::{Deserialize, Serialize};
use utoipa::{
    openapi::{schema::Schema, ObjectBuilder, RefOr},
    IntoParams, PartialSchema, ToSchema,
};

#[derive(Debug, Default, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Owner {
    /// Whose policies. The caller's own tenant by default; a platform
    /// administrator gets the platform's.
    pub tenant: Option<String>,
}

/// The same fields as a `[[policy]]` entry in a policy pack.
#[derive(Serialize, Deserialize)]
#[serde(transparent)]
pub struct PolicyBody(pub Policy);

impl PartialSchema for PolicyBody {
    fn schema() -> RefOr<Schema> {
        ObjectBuilder::new()
            .description(Some("The fields of a `[[policy]]` entry in a policy pack"))
            .into()
    }
}

impl ToSchema for PolicyBody {
    fn name() -> std::borrow::Cow<'static, str> {
        "Policy".into()
    }
}

fn owner(actor: &Actor, asked: &Owner) -> Result<Option<String>, ApiError> {
    let owner = actor.owner(asked.tenant.as_deref())?;
    // An auditor of the platform may read platform policies.
    if owner.is_none() && !matches!(actor.role, Role::PlatformAdmin | Role::Auditor) {
        return Err(ApiError::Forbidden);
    }
    Ok(owner)
}

/// The policy database, seeded from the pack the first time.
fn open(state: &AppState) -> Result<PolicyStore, ApiError> {
    let cfg = &state.cfg.policy;
    let Some(path) = &cfg.database else {
        return Err(ApiError::Conflict(
            "policies come from the policy pack file. Set policy.database to edit them here".into(),
        ));
    };
    let mut store = PolicyStore::open(path)?;
    if !store.seeded()? {
        store.seed(&load_pack(cfg)?)?;
    }
    Ok(store)
}

/// The policies and groups of a tenant that is no more.
pub fn forget(state: &AppState, tenant: &str) -> Result<(), ApiError> {
    if editable(state) {
        open(state)?.forget(tenant)?;
    }
    Ok(())
}

pub fn editable(state: &AppState) -> bool {
    state.cfg.policy.database.is_some()
}

pub async fn all(state: &AppState, actor: &Actor, asked: &Owner) -> Result<Vec<Policy>, ApiError> {
    let owner = owner(actor, asked)?;
    state
        .run(move |s| {
            if editable(s) {
                return Ok(open(s)?.list(owner.as_deref())?);
            }
            let mut pack = load_pack(&s.cfg.policy)?.policies;
            pack.retain(|policy| policy.tenant_id == owner);
            Ok(pack)
        })
        .await
}

/// Policies of the pack that the database never had, for those who look after
/// the platform. Empty for everyone else, and without a database.
pub async fn unseen(state: &AppState, actor: &Actor) -> Result<Vec<Policy>, ApiError> {
    if !editable(state) || !actor.can(Permission::PlatformRead) {
        return Ok(Vec::new());
    }
    state
        .run(|s| {
            let pack = match load_pack(&s.cfg.policy) {
                Ok(pack) => pack,
                Err(err) => {
                    // Not read any more once the database is there.
                    tracing::warn!(%err, "policy pack not read, so it is not known what is new in it");
                    return Ok(Vec::new());
                }
            };
            Ok(open(s)?.unseen(&pack)?)
        })
        .await
}

/// For each of `policies`, in the same order, the default policy of that name.
/// Only the platform's own have one, and only a database can differ from it. An
/// error when the pack cannot be read, which stops nothing else.
pub async fn defaults(
    state: &AppState,
    policies: &[Policy],
) -> Result<Vec<Option<Policy>>, ApiError> {
    let ours = |policy: &Policy| policy.tenant_id.is_none();
    if !editable(state) || !policies.iter().any(ours) {
        return Ok(vec![None; policies.len()]);
    }
    let ids: Vec<Option<String>> = policies
        .iter()
        .map(|policy| ours(policy).then(|| policy.id.clone()))
        .collect();
    state
        .run(move |s| {
            let pack = load_pack(&s.cfg.policy).map_err(|err| {
                tracing::warn!(%err, "policy pack not read, so policies are not compared with it");
                ApiError::Conflict(
                    "the policy pack cannot be read, so policies are not compared with it: the \
                     gateway's log says why"
                        .into(),
                )
            })?;
            let find = |id: Option<String>| {
                let mut all = pack.policies.iter().filter(|p| p.tenant_id.is_none());
                all.find(|policy| Some(&policy.id) == id.as_ref()).cloned()
            };
            Ok(ids.into_iter().map(find).collect())
        })
        .await
}

/// Add a policy of [`unseen`], try it, or do not offer it again.
pub async fn settle(
    state: &AppState,
    actor: &Actor,
    id: &str,
    decision: Decided,
) -> Result<(), ApiError> {
    let gone = || {
        ApiError::Conflict(format!(
            "{id} is not waiting for a decision: it was added or left out already"
        ))
    };
    let unseen = unseen(state, actor).await?;
    let policy = unseen.into_iter().find(|policy| policy.id == id);
    let policy = policy.ok_or_else(gone)?;
    let details = serde_json::to_value(&policy).map_err(ApiError::internal)?;
    let settled = state.run(move |s| {
        let pack = load_pack(&s.cfg.policy)?;
        Ok(open(s)?.settle(&pack, &policy.id, decision)?)
    });
    let work = async {
        match settled.await? {
            true => Ok(()),
            false => Err(gone()),
        }
    };
    let action = match decision {
        Decided::Add => "policy.add",
        Decided::Try => "policy.try",
        Decided::LeaveOut => "policy.dismiss",
    };
    state.audited(actor, None, action, id, details, work).await
}

/// What can never be true in each of `policies`, in the same order. Groups are
/// looked up in each policy's own namespace. Nothing when the policies cannot
/// be loaded as a whole, which the pipeline reports.
pub async fn warnings(
    state: &AppState,
    policies: Vec<Policy>,
) -> Result<Vec<Vec<String>>, ApiError> {
    state
        .run(move |s| {
            let set = if editable(s) {
                open(s)?.load()
            } else {
                load_pack(&s.cfg.policy)
            };
            Ok(match set {
                Ok(set) => policies.iter().map(|p| set.policy_warnings(p)).collect(),
                Err(err) => {
                    tracing::warn!(%err, "policies not checked");
                    vec![Vec::new(); policies.len()]
                }
            })
        })
        .await
}

pub async fn one(
    state: &AppState,
    actor: &Actor,
    asked: &Owner,
    id: &str,
) -> Result<Policy, ApiError> {
    let policies = all(state, actor, asked).await?;
    policies
        .into_iter()
        .find(|policy| policy.id == id)
        .ok_or(ApiError::NotFound)
}

/// The policy that a verdict's reason names.
pub struct Named {
    /// `None` for the platform's.
    pub owner: Option<String>,
    /// The caller can look at it.
    pub open: bool,
}

/// For each tenant and reason, in the same order, the policy it names as the
/// policies are now. `None` when it is not one, when the caller may not look at
/// policies at all, and when the tenant and the platform both have one of that
/// name, because the reason does not say which it was.
pub async fn named(
    state: &AppState,
    actor: &Actor,
    reasons: Vec<(Option<String>, String)>,
) -> Result<Vec<Option<Named>>, ApiError> {
    if !actor.can(Permission::PoliciesRead) {
        return Ok(reasons.iter().map(|_| None).collect());
    }
    let actor = actor.clone();
    state
        .run(move |s| {
            let set = if editable(s) {
                open(s)?.load()
            } else {
                load_pack(&s.cfg.policy)
            };
            let policies = set.map(|set| set.policies).unwrap_or_else(|err| {
                tracing::warn!(%err, "policies not read, so none is linked to a verdict");
                Vec::new()
            });
            let find = |(tenant, reason): (Option<String>, String)| {
                let mut found = policies.iter().filter(|policy| {
                    policy.id == reason
                        && (policy.tenant_id.is_none() || policy.tenant_id == tenant)
                });
                let (Some(policy), None) = (found.next(), found.next()) else {
                    return None;
                };
                let whose = policy.tenant_id.clone();
                let asked = Owner {
                    tenant: whose.clone(),
                };
                Some(Named {
                    open: owner(&actor, &asked).is_ok_and(|seen| seen == whose),
                    owner: whose,
                })
            };
            Ok(reasons.into_iter().map(find).collect())
        })
        .await
}

pub async fn save(
    state: &AppState,
    actor: &Actor,
    asked: &Owner,
    mut policy: Policy,
) -> Result<(), ApiError> {
    let owner = owner(actor, asked)?;
    // Said by whose policy it is. Naming another tenant is a mistake.
    match &policy.tenant_id {
        None => policy.tenant_id = owner.clone(),
        same if *same == owner => {}
        Some(other) => {
            return Err(ApiError::Invalid(format!(
                "tenant_id is {other}, but this is a policy of {}",
                owner.as_deref().unwrap_or("the platform")
            )))
        }
    }
    // Checked before the audit row, which should record real changes.
    policy.validate()?;
    let details = serde_json::to_value(&policy).map_err(ApiError::internal)?;
    let target = policy.id.clone();
    let tenant = owner.clone();
    let work = state.run(move |s| Ok(open(s)?.upsert(owner.as_deref(), &policy)?));
    let tenant = tenant.as_deref();
    state
        .audited(actor, tenant, "policy.update", &target, details, work)
        .await
}

/// What a policy in a dry run would have acted on.
#[derive(Debug, Serialize, ToSchema)]
pub struct TrialResult {
    /// It is on, and in a dry run.
    pub running: bool,
    /// Unix seconds: when the gateway began to try the policy as it is now.
    /// Absent for the moment until it has read it.
    pub since: Option<i64>,
    /// One for each recipient of a message. Not counted is mail that another
    /// policy or a built-in protection had decided about already.
    pub matches: i64,
    /// The latest of them, as far as they are in the message log and yours to
    /// see. Their verdict is what happened without this policy.
    pub examples: Vec<MessageRow>,
}

fn trial(policy: &Policy) -> Option<Trial> {
    (policy.dry_run && policy.enabled).then(|| Trial {
        owner: policy.tenant_id.clone(),
        policy: policy.id.clone(),
        version: policy.version(),
    })
}

pub async fn trial_of(
    state: &AppState,
    actor: &Actor,
    policy: &Policy,
    limit: usize,
) -> Result<TrialResult, ApiError> {
    let Some(trial) = trial(policy) else {
        return Ok(TrialResult {
            running: false,
            since: None,
            matches: 0,
            examples: Vec::new(),
        });
    };
    let scope = actor.scope.clone();
    state
        .run(move |s| {
            let trials = &s.store.trials;
            let count = trials.count(&trial)?;
            Ok(TrialResult {
                running: true,
                since: count.map(|count| count.since),
                matches: count.map_or(0, |count| count.matches),
                examples: trials.examples(&scope, &trial, limit)?,
            })
        })
        .await
}

/// How often each of `policies` that is in a dry run would have acted, in the
/// same order.
pub async fn trial_counts(
    state: &AppState,
    policies: &[Policy],
) -> Result<Vec<Option<i64>>, ApiError> {
    let tried: Vec<Option<Trial>> = policies.iter().map(trial).collect();
    state
        .run(move |s| {
            let matches = |trial: Trial| -> Result<i64, ApiError> {
                Ok(s.store
                    .trials
                    .count(&trial)?
                    .map_or(0, |count| count.matches))
            };
            tried
                .into_iter()
                .map(|trial| trial.map(matches).transpose())
                .collect()
        })
        .await
}

pub async fn erase(
    state: &AppState,
    actor: &Actor,
    asked: &Owner,
    id: String,
) -> Result<(), ApiError> {
    let policy = one(state, actor, asked, &id).await?;
    let owner = owner(actor, asked)?;
    let details = serde_json::to_value(&policy).map_err(ApiError::internal)?;
    state
        .audit(actor, owner.as_deref(), "policy.delete", &id, details)
        .await?;
    state
        .run(move |s| {
            if open(s)?.delete(owner.as_deref(), &id)? {
                Ok(())
            } else {
                Err(ApiError::NotFound)
            }
        })
        .await
}

/// List policies
#[utoipa::path(get, path = "/api/v1/policies", tag = "policies", params(Owner),
    responses((status = 200, description = "In evaluation order", body = Vec<PolicyBody>), Errors))]
pub async fn list(
    State(state): State<AppState>,
    actor: Actor,
    Query(asked): Query<Owner>,
) -> Result<Json<Vec<PolicyBody>>, ApiError> {
    let policies = all(&state, &actor, &asked).await?;
    Ok(Json(policies.into_iter().map(PolicyBody).collect()))
}

/// One policy
#[utoipa::path(get, path = "/api/v1/policies/{id}", tag = "policies",
    params(("id" = String, Path, description = "Policy id"), Owner),
    responses((status = 200, description = "The policy", body = PolicyBody), Errors))]
pub async fn get(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Query(asked): Query<Owner>,
) -> Result<Json<PolicyBody>, ApiError> {
    one(&state, &actor, &asked, &id)
        .await
        .map(|policy| Json(PolicyBody(policy)))
}

/// Create or replace a policy
#[utoipa::path(put, path = "/api/v1/policies/{id}", tag = "policies",
    params(("id" = String, Path, description = "Policy id"), Owner), request_body = PolicyBody,
    responses((status = 204, description = "Saved"), Errors))]
pub async fn put(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Query(asked): Query<Owner>,
    Json(PolicyBody(policy)): Json<PolicyBody>,
) -> Result<StatusCode, ApiError> {
    if policy.id != id {
        return Err(ApiError::Invalid(
            "the id in the body is not the id in the address".into(),
        ));
    }
    save(&state, &actor, &asked, policy).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Delete a policy
#[utoipa::path(delete, path = "/api/v1/policies/{id}", tag = "policies",
    params(("id" = String, Path, description = "Policy id"), Owner),
    responses((status = 204, description = "Deleted"), Errors))]
pub async fn delete(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Query(asked): Query<Owner>,
) -> Result<StatusCode, ApiError> {
    erase(&state, &actor, &asked, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// What a policy would have done
///
/// For a policy with `dry_run`: how often it would have acted, and on which
/// messages last. Starts again when the policy is changed.
#[utoipa::path(get, path = "/api/v1/policies/{id}/trial", tag = "policies",
    params(("id" = String, Path, description = "Policy id"), Owner),
    responses((status = 200, description = "Up to 100 examples", body = TrialResult), Errors))]
pub async fn get_trial(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Query(asked): Query<Owner>,
) -> Result<Json<TrialResult>, ApiError> {
    let policy = one(&state, &actor, &asked, &id).await?;
    trial_of(&state, &actor, &policy, 100).await.map(Json)
}

#[derive(Serialize, ToSchema)]
pub struct DefaultPolicy {
    /// The policy here does the same.
    pub same: bool,
    pub policy: PolicyBody,
}

/// The default of a policy
///
/// The platform's policy of this name as the policy pack has it now, to compare
/// with your own. Not found when the pack has none, for a tenant's policy, and
/// without a policy database.
#[utoipa::path(get, path = "/api/v1/policies/{id}/default", tag = "policies",
    params(("id" = String, Path, description = "Policy id"), Owner),
    responses((status = 200, description = "The default", body = DefaultPolicy), Errors))]
pub async fn get_default(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Query(asked): Query<Owner>,
) -> Result<Json<DefaultPolicy>, ApiError> {
    let policy = one(&state, &actor, &asked, &id).await?;
    let found = defaults(&state, std::slice::from_ref(&policy)).await?;
    let default = found.into_iter().flatten().next();
    let default = default.ok_or(ApiError::NotFound)?;
    Ok(Json(DefaultPolicy {
        same: default == policy,
        policy: PolicyBody(default),
    }))
}

/// Export policies and groups as a TOML pack
#[utoipa::path(get, path = "/api/v1/policy-pack", tag = "policies", params(Owner),
    responses((status = 200, description = "The pack", body = String,
        content_type = "application/toml"), Errors))]
pub async fn export(
    State(state): State<AppState>,
    actor: Actor,
    Query(asked): Query<Owner>,
) -> Result<Response, ApiError> {
    let owner = owner(&actor, &asked)?;
    let pack = state
        .run(move |s| Ok(open(s)?.export_toml(owner.as_deref())?))
        .await?;
    Ok(([(header::CONTENT_TYPE, "application/toml")], pack).into_response())
}

/// Replace policies and groups from a TOML pack
#[utoipa::path(put, path = "/api/v1/policy-pack", tag = "policies", params(Owner),
    request_body(content = String, content_type = "application/toml"),
    responses((status = 204, description = "Imported"), Errors))]
pub async fn import(
    State(state): State<AppState>,
    actor: Actor,
    Query(asked): Query<Owner>,
    pack: String,
) -> Result<StatusCode, ApiError> {
    let owner = owner(&actor, &asked)?;
    // A tenant's pack may leave out whose policies they are.
    let mut parsed: currawong_policy::PolicySet =
        toml::from_str(&pack).map_err(|err| ApiError::Invalid(err.to_string()))?;
    for policy in &mut parsed.policies {
        if policy.tenant_id.is_none() {
            policy.tenant_id = owner.clone();
        }
    }
    parsed.validate()?;
    let ids: Vec<&str> = parsed.policies.iter().map(|p| p.id.as_str()).collect();
    let details = serde_json::json!({ "policies": ids });
    let tenant = owner.clone();
    let work = state.run(move |s| Ok(open(s)?.import(owner.as_deref(), &parsed)?));
    let tenant = tenant.as_deref();
    state
        .audited(&actor, tenant, "policy.import", "pack", details, work)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Default policies without a decision
///
/// A policy database is filled from the policy pack once. Policies that the
/// pack has and the database never had are listed here until they are added or
/// left out. For platform administrators.
#[utoipa::path(get, path = "/api/v1/policy-pack/new", tag = "policies",
    responses((status = 200, description = "In evaluation order", body = Vec<PolicyBody>), Errors))]
pub async fn list_new(
    State(state): State<AppState>,
    actor: Actor,
) -> Result<Json<Vec<PolicyBody>>, ApiError> {
    let policies = unseen(&state, &actor).await?;
    Ok(Json(policies.into_iter().map(PolicyBody).collect()))
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(default)]
pub struct AddAs {
    /// Add it as a dry run, which explains what it would do and does nothing.
    pub dry_run: bool,
}

/// Add a default policy
#[utoipa::path(post, path = "/api/v1/policy-pack/new/{id}", tag = "policies",
    params(("id" = String, Path, description = "Policy id"), AddAs),
    responses((status = 204, description = "Added"), Errors))]
pub async fn add_new(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    Query(add): Query<AddAs>,
) -> Result<StatusCode, ApiError> {
    let decision = if add.dry_run {
        Decided::Try
    } else {
        Decided::Add
    };
    settle(&state, &actor, &id, decision).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Leave out a default policy
#[utoipa::path(delete, path = "/api/v1/policy-pack/new/{id}", tag = "policies",
    params(("id" = String, Path, description = "Policy id")),
    responses((status = 204, description = "Not listed again"), Errors))]
pub async fn dismiss_new(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    settle(&state, &actor, &id, Decided::LeaveOut).await?;
    Ok(StatusCode::NO_CONTENT)
}
