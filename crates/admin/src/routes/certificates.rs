//! The S/MIME certificates that a tenant's mail to people outside is encrypted
//! with. Whoever holds the key of a certificate can read that mail, so one
//! that was issued to somebody else needs a second word.
use crate::{
    auth::{
        users::{normalise_email, valid_email},
        Actor,
    },
    error::ApiError,
    openapi::Errors,
    state::AppState,
    tenant::TenantScope,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use currawong_dlp::encrypt::smime::Upload;
use currawong_store::{certificates::EXPIRES_SOON, CertificateRow, NewCertificate, Scope};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// A certificate, or a chain of them, is a few kilobytes.
pub const MAX_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Certificate {
    #[serde(flatten)]
    pub row: CertificateRow,
    /// `good`, `soon` (it expires within 30 days) or `expired`: mail is not
    /// encrypted with it any more.
    pub state: &'static str,
}

fn shown(row: CertificateRow) -> Certificate {
    let left = row.expires_at - time::OffsetDateTime::now_utc().unix_timestamp();
    Certificate {
        state: match left {
            i64::MIN..0 => "expired",
            0..=EXPIRES_SOON => "soon",
            _ => "good",
        },
        row,
    }
}

#[derive(Deserialize, ToSchema)]
pub struct AddCertificate {
    /// Left out for the caller's own tenant.
    pub tenant_id: Option<String>,
    /// The recipient whose mail is encrypted with it.
    pub address: String,
    /// PEM. Of a chain, the recipient's own certificate is used.
    pub certificate: String,
    /// Use it though it was issued to another address, or to none.
    #[serde(default)]
    pub other_name: bool,
}

pub async fn all(state: &AppState, scope: Scope) -> Result<Vec<Certificate>, ApiError> {
    let rows = state
        .run(move |s| Ok(s.store.certificates.list(&scope)?))
        .await?;
    Ok(rows.into_iter().map(shown).collect())
}

/// A certificate that was read and not stored yet.
pub struct Checked {
    pub tenant_id: String,
    pub address: String,
    pub upload: Upload,
}

impl Checked {
    /// Why it may be the wrong one.
    pub fn doubt(&self) -> Option<String> {
        let (names, address) = (&self.upload.names, &self.address);
        let whose = match names.is_empty() {
            true => "names no email address".into(),
            false if names.contains(address) => return None,
            false => format!("was issued to {}", names.join(", ")),
        };
        Some(format!(
            "This certificate {whose}. Whoever has its key could read mail to {address}, and \
             {address} might not."
        ))
    }
}

/// As [`valid_email`], with the apostrophe that some people's names have.
fn valid_address(address: &str) -> bool {
    valid_email(&address.replace('\'', ""))
}

pub async fn check(
    state: &AppState,
    actor: &Actor,
    tenant: Option<&str>,
    address: &str,
    file: &[u8],
) -> Result<Checked, ApiError> {
    let tenant_id = actor.target(tenant)?;
    {
        let id = tenant_id.clone();
        state.run(move |s| Ok(s.store.tenants.get(&id)?)).await?;
    }
    let address = normalise_email(address);
    if !valid_address(&address) {
        return Err(ApiError::Invalid(format!(
            "{address:?} is not an email address"
        )));
    }
    if file.len() > MAX_BYTES {
        return Err(ApiError::Invalid(
            "this file is too large to be a certificate".into(),
        ));
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let upload = Upload::read(&address, file, now.max(0) as u64).map_err(ApiError::Invalid)?;
    Ok(Checked {
        tenant_id,
        address,
        upload,
    })
}

/// In place of the one the tenant has for that address, if any.
pub async fn add(
    state: &AppState,
    actor: &Actor,
    checked: Checked,
) -> Result<Certificate, ApiError> {
    let Checked {
        tenant_id,
        address,
        upload,
    } = checked;
    let details = serde_json::json!({
        "fingerprint": upload.fingerprint,
        "issued_to": upload.names.join(", "),
    });
    let new = NewCertificate {
        tenant_id: tenant_id.clone(),
        address: address.clone(),
        pem: upload.pem,
        names: upload.names,
        issuer: upload.issuer,
        fingerprint: upload.fingerprint,
        expires_at: i64::try_from(upload.expires_at).unwrap_or(i64::MAX),
        added_by: actor.email.clone(),
    };
    let work = state.run(move |s| Ok(s.store.certificates.put(&new)?));
    state
        .audited(
            actor,
            Some(&tenant_id),
            "smime.add",
            &address,
            details,
            work,
        )
        .await
        .map(shown)
}

pub async fn erase(state: &AppState, actor: &Actor, id: i64) -> Result<(), ApiError> {
    let scope = actor.scope.clone();
    let found = state
        .run(move |s| {
            let found = s.store.certificates.get(&scope, id)?;
            found.ok_or(ApiError::NotFound)
        })
        .await?;
    let details = serde_json::json!({ "fingerprint": found.fingerprint });
    let work = state.run(move |s| Ok(s.store.certificates.remove(id)?));
    let (tenant, address) = (Some(found.tenant_id.as_str()), &found.address);
    state
        .audited(actor, tenant, "smime.remove", address, details, work)
        .await
}

/// List S/MIME certificates
///
/// Those that were added here. Files in the gateway's own directory
/// (`encrypt.smime_certs_dir`) are not listed.
#[utoipa::path(get, path = "/api/v1/certificates", tag = "certificates",
    params(("tenant" = Option<String>, Query, description = "Only this tenant")),
    responses((status = 200, description = "By address", body = Vec<Certificate>), Errors))]
pub async fn list(
    State(state): State<AppState>,
    TenantScope(scope): TenantScope,
) -> Result<Json<Vec<Certificate>>, ApiError> {
    all(&state, scope).await.map(Json)
}

/// Add an S/MIME certificate
///
/// Mail that a policy encrypts for this address uses it from now on. It takes
/// the place of the one the tenant had for the address. Compare its fingerprint
/// with the recipient's before you add it: whoever has its key can read the mail.
#[utoipa::path(post, path = "/api/v1/certificates", tag = "certificates", request_body = AddCertificate,
    responses((status = 201, description = "Added", body = Certificate), Errors))]
pub async fn create(
    State(state): State<AppState>,
    actor: Actor,
    Json(new): Json<AddCertificate>,
) -> Result<(StatusCode, Json<Certificate>), ApiError> {
    let (tenant, file) = (new.tenant_id.as_deref(), new.certificate.as_bytes());
    let checked = check(&state, &actor, tenant, &new.address, file).await?;
    if let Some(doubt) = checked.doubt().filter(|_| !new.other_name) {
        return Err(ApiError::Invalid(format!(
            "{doubt} Set other_name if their organisation told you to use it"
        )));
    }
    let made = add(&state, &actor, checked).await?;
    Ok((StatusCode::CREATED, Json(made)))
}

/// Remove an S/MIME certificate
#[utoipa::path(delete, path = "/api/v1/certificates/{id}", tag = "certificates",
    params(("id" = i64, Path, description = "Its id")),
    responses((status = 204, description = "Removed"), Errors))]
pub async fn delete(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<i64>,
) -> Result<StatusCode, ApiError> {
    erase(&state, &actor, id).await?;
    Ok(StatusCode::NO_CONTENT)
}
