//! A tenant's mailbox platforms and recipient directory. The platforms are in
//! the configuration file; their secrets are entered here and sealed. A
//! secret can be replaced and never read back.
use super::{domains, tenants};
use crate::{auth::Actor, error::ApiError, openapi::Errors, state::AppState};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use currawong_integrations::{
    credentials::{ews_secret, google_secret, m365_secret},
    directory_sync::SyncStatus,
};
use currawong_store::{import_recipients, ImportReport, Scope, StoreError};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use utoipa::ToSchema;
use zeroize::Zeroizing;

/// Larger than any client secret or service account key.
const MAX_SECRET: usize = 16 * 1024;

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Platform {
    /// `m365`, `google_workspace` or `exchange_ews`.
    pub id: String,
    /// The account or application it signs in as.
    pub account: String,
    /// `entered`, `missing`, or `file` when the configuration names a file.
    pub secret: String,
    /// Reads the recipient directory on a schedule.
    pub syncs: bool,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Source {
    /// `csv` for an imported file, else the platform.
    pub name: String,
    pub addresses: u64,
    /// Unix seconds.
    pub updated_at: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Mailboxes {
    pub platforms: Vec<Platform>,
    /// Where the known recipient addresses came from.
    pub recipients: Vec<Source>,
    pub syncs: Vec<SyncStatus>,
    /// Mail to unknown addresses is refused (`recipients.validate`).
    pub validated: bool,
}

/// Id, sealed name, account, file and whether it syncs, for each platform.
type Entry = (&'static str, String, String, Option<PathBuf>, bool);

fn configured(state: &AppState, tenant: &str) -> Vec<Entry> {
    let cfg = &state.cfg.mailboxes;
    let m365 = cfg.m365.iter().filter(|c| c.tenant == tenant).map(|c| {
        let (account, file) = (c.client_id.clone(), c.client_secret_file.clone());
        ("m365", m365_secret(tenant), account, file, c.sync_directory)
    });
    let google = cfg.google_workspace.iter().filter(|c| c.tenant == tenant);
    let google = google.map(|c| {
        let (account, file) = (c.admin_user.clone(), c.service_account_key_file.clone());
        (
            "google_workspace",
            google_secret(tenant),
            account,
            file,
            c.sync_directory,
        )
    });
    let ews = cfg.exchange_ews.iter().filter(|c| c.tenant == tenant);
    let ews = ews.map(|c| {
        let (account, file) = (c.username.clone(), c.password_file.clone());
        ("exchange_ews", ews_secret(tenant), account, file, false)
    });
    m365.chain(google).chain(ews).collect()
}

pub async fn look(state: &AppState, actor: &Actor, tenant: &str) -> Result<Mailboxes, ApiError> {
    let tenant = tenants::one(state, actor, tenant).await?.id;
    let entries = configured(state, &tenant);
    state
        .run(move |s| {
            let scope = Scope::tenant(&tenant);
            let platforms = entries
                .into_iter()
                .map(|(id, name, account, file, syncs)| {
                    let secret = match file {
                        Some(_) => "file",
                        None if s.store.secrets.exists(&name)? => "entered",
                        None => "missing",
                    };
                    Ok(Platform {
                        id: id.into(),
                        account,
                        secret: secret.into(),
                        syncs,
                    })
                })
                .collect::<Result<_, ApiError>>()?;
            let recipients = s
                .store
                .recipients
                .sources(&scope)?
                .into_iter()
                .map(|(name, addresses, updated_at)| Source {
                    name,
                    addresses,
                    updated_at,
                })
                .collect();
            Ok(Mailboxes {
                platforms,
                recipients,
                syncs: s.directory.status(&scope)?,
                validated: s.cfg.recipients.validate,
            })
        })
        .await
}

pub async fn seal(
    state: &AppState,
    actor: &Actor,
    tenant: &str,
    platform: &str,
    secret: Zeroizing<String>,
) -> Result<(), ApiError> {
    let tenant = tenants::one(state, actor, tenant).await?.id;
    let (id, name, _, file, _) = configured(state, &tenant)
        .into_iter()
        .find(|(id, ..)| *id == platform)
        .ok_or(ApiError::NotFound)?;
    if file.is_some() {
        return Err(ApiError::Conflict(
            "the configuration names a file for this secret: replace that file instead".into(),
        ));
    }
    let secret = Zeroizing::new(secret.trim().to_string());
    if secret.is_empty() || secret.len() > MAX_SECRET {
        return Err(ApiError::Invalid("enter the secret".into()));
    }
    if id == "google_workspace" {
        let key: Option<serde_json::Value> = serde_json::from_str(&secret).ok();
        let whole = key.is_some_and(|key| {
            ["client_email", "private_key"]
                .iter()
                .all(|field| key[field].as_str().is_some_and(|text| !text.is_empty()))
        });
        if !whole {
            return Err(ApiError::Invalid(
                "paste the whole JSON key file of the service account".into(),
            ));
        }
    }
    state
        .audit(
            actor,
            Some(&tenant),
            "mailbox.secret",
            id,
            serde_json::Value::Null,
        )
        .await?;
    state
        .run(move |s| Ok(s.store.secrets.put(&name, secret.as_bytes())?))
        .await
}

/// Read the platform's directory now. Returns the addresses stored.
pub async fn sync(state: &AppState, actor: &Actor, tenant: &str) -> Result<usize, ApiError> {
    let tenant = tenants::one(state, actor, tenant).await?.id;
    if !configured(state, &tenant).iter().any(|entry| entry.4) {
        return Err(ApiError::Conflict(
            "no mailbox platform that syncs is configured for this tenant".into(),
        ));
    }
    state
        .audit(
            actor,
            Some(&tenant),
            "directory.sync",
            &tenant,
            serde_json::Value::Null,
        )
        .await?;
    state
        .directory
        .sync_now(&tenant)
        .await
        .map_err(|err| ApiError::Conflict(format!("the directory was not read: {err}")))
}

/// Replace the tenant's imported recipients.
pub async fn import(
    state: &AppState,
    actor: &Actor,
    tenant: &str,
    file: Bytes,
) -> Result<ImportReport, ApiError> {
    let tenant = tenants::one(state, actor, tenant).await?.id;
    // Before a domain is active too: the list has to be there first.
    let owned: Vec<String> = domains::all(state, Scope::tenant(&tenant))
        .await?
        .into_iter()
        .filter(|info| info.source == "file" || info.verified_at.is_some())
        .map(|info| info.domain)
        .collect();
    if owned.is_empty() {
        return Err(ApiError::Conflict(
            "prove that the tenant owns a domain first".into(),
        ));
    }
    let report = {
        let tenant = tenant.clone();
        state
            .run(move |s| {
                import_recipients(&s.store.recipients, &tenant, &owned, &file).map_err(|err| {
                    match err {
                        StoreError::Other(text) => ApiError::Invalid(text),
                        err => err.into(),
                    }
                })
            })
            .await?
    };
    state
        .audit(
            actor,
            Some(&tenant),
            "recipients.import",
            &tenant,
            serde_json::json!({ "addresses": report.addresses }),
        )
        .await?;
    Ok(report)
}

/// A tenant's mailbox platforms and recipients
#[utoipa::path(get, path = "/api/v1/tenants/{id}/mailboxes", tag = "tenants",
    params(("id" = String, Path, description = "Tenant id")),
    responses((status = 200, description = "Secrets are never shown", body = Mailboxes), Errors))]
pub async fn get(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<Mailboxes>, ApiError> {
    look(&state, &actor, &id).await.map(Json)
}

#[derive(Deserialize, ToSchema)]
pub struct SecretBody {
    /// The client secret, service account key or password.
    pub secret: String,
}

/// Enter a mailbox platform's secret
///
/// Sealed in the state database. It can be replaced and never read back.
#[utoipa::path(put, path = "/api/v1/tenants/{id}/mailboxes/{platform}/secret", tag = "tenants",
    params(("id" = String, Path, description = "Tenant id"),
        ("platform" = String, Path, description = "`m365`, `google_workspace` or `exchange_ews`")),
    request_body = SecretBody,
    responses((status = 204, description = "Saved"), Errors))]
pub async fn put_secret(
    State(state): State<AppState>,
    actor: Actor,
    Path((id, platform)): Path<(String, String)>,
    Json(body): Json<SecretBody>,
) -> Result<StatusCode, ApiError> {
    seal(&state, &actor, &id, &platform, Zeroizing::new(body.secret)).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema)]
pub struct Synced {
    pub addresses: usize,
}

/// Read a tenant's directory now
#[utoipa::path(post, path = "/api/v1/tenants/{id}/mailboxes/sync", tag = "tenants",
    params(("id" = String, Path, description = "Tenant id")),
    responses((status = 200, description = "Read and stored", body = Synced), Errors))]
pub async fn sync_now(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<Synced>, ApiError> {
    let addresses = sync(&state, &actor, &id).await?;
    Ok(Json(Synced { addresses }))
}

/// Import a tenant's recipients
///
/// A CSV file of up to 10 MB, such as an Exchange `Get-Recipient` export.
/// Replaces the previous import. Addresses outside the tenant's domains are
/// left out and counted.
#[utoipa::path(put, path = "/api/v1/tenants/{id}/recipients", tag = "tenants",
    params(("id" = String, Path, description = "Tenant id")),
    request_body(content = String, content_type = "text/csv"),
    responses((status = 200, description = "What was stored", body = ImportReport), Errors))]
pub async fn put_recipients(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<ImportReport>, ApiError> {
    import(&state, &actor, &id, body).await.map(Json)
}
