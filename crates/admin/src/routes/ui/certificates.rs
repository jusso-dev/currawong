//! The page for the S/MIME certificates of recipients.
use super::{
    access::At, answered, back_to, fixable, names, page, tenant_choices, text, when, Ctx, For,
    Names, Page, When,
};
use crate::{
    auth::Actor,
    error::ApiError,
    rbac::Permission,
    routes::certificates::{self, Certificate, Checked},
    state::AppState,
};
use askama::Template;
use axum::{
    extract::{Multipart, Path, Query, State},
    Form,
};
use currawong_store::{Scope, Tenant};
use serde::Deserialize;

struct CertificateLine {
    one: Certificate,
    /// Its tenant's name.
    tenant: String,
    expires: When,
    /// Said when it was not issued to the recipient.
    issued_to: Option<String>,
    /// The fingerprint in pieces, so that a line can break between them.
    print: Vec<String>,
}

#[derive(Template)]
#[template(path = "ui/certificates.html")]
struct CertificatesPage {
    ctx: Ctx,
    rows: Vec<CertificateLine>,
    tenants: Vec<Tenant>,
    can_write: bool,
    /// Mail without a certificate can go through the portal.
    portal: bool,
    /// The gateway may have certificates of its own.
    shared: bool,
    /// What it means to remove one.
    removal: &'static str,
    search: At,
    /// What was typed, and what was wrong with it.
    typed: Typed,
    error: Option<String>,
}

/// What was in the file, before it is used for anything.
#[derive(Template)]
#[template(path = "ui/certificate.html")]
struct CheckPage {
    ctx: Ctx,
    checked: Checked,
    tenant: String,
    expires: When,
    print: Vec<String>,
    doubt: Option<String>,
    /// The one it takes the place of.
    old: Option<CertificateLine>,
    error: Option<String>,
}

#[derive(Default)]
struct Typed {
    tenant_id: String,
    address: String,
    file: Vec<u8>,
}

fn issued_to(one: &Certificate) -> Option<String> {
    let row = &one.row;
    match row.names.is_empty() {
        true => Some("The certificate names no email address".into()),
        false => (!row.names.contains(&row.address))
            .then(|| format!("Issued to {}", row.names.join(", "))),
    }
}

fn line(one: Certificate, names: &Names) -> CertificateLine {
    CertificateLine {
        tenant: names.of(&one.row.tenant_id),
        expires: when(one.row.expires_at),
        issued_to: issued_to(&one),
        print: pieces(&one.row.fingerprint),
        one,
    }
}

fn pieces(fingerprint: &str) -> Vec<String> {
    let bytes: Vec<&str> = fingerprint.split_inclusive(':').collect();
    bytes.chunks(8).map(|some| some.concat()).collect()
}

pub async fn list(State(state): State<AppState>, actor: Actor, Query(at): Query<At>) -> Page {
    show(&state, &actor, at, Typed::default(), None).await
}

async fn show(
    state: &AppState,
    actor: &Actor,
    at: At,
    mut typed: Typed,
    error: Option<String>,
) -> Page {
    let scope = actor
        .narrow(text(&Some(at.tenant.clone())).as_deref())
        .on(actor)?;
    if typed.tenant_id.is_empty() {
        typed.tenant_id = at.tenant.clone();
    }
    let rows = certificates::all(state, scope).await.on(actor)?;
    let names = names(state, actor).await.on(actor)?;
    let shared = state.cfg.encrypt.smime_certs_dir.is_some();
    Ok(page(&CertificatesPage {
        ctx: Ctx::new(actor, "S/MIME certificates", "/policies").done(at.done.as_deref()),
        rows: rows.into_iter().map(|one| line(one, &names)).collect(),
        tenants: tenant_choices(state, actor).await.on(actor)?,
        can_write: actor.can(Permission::TenantSettings),
        portal: state.cfg.encrypt.portal.enabled,
        shared,
        removal: match shared {
            true => "Mail to them is then encrypted with the gateway's own certificate for them, if it has one.",
            false => "Mail to them can no longer be sent as S/MIME.",
        },
        search: at,
        typed,
        error,
    }))
}

async fn read(mut form: Multipart) -> Result<Typed, ApiError> {
    let bad = |_| ApiError::Invalid("the form could not be read".into());
    let mut typed = Typed::default();
    while let Some(field) = form.next_field().await.map_err(bad)? {
        match field.name().unwrap_or_default() {
            "tenant_id" => typed.tenant_id = field.text().await.map_err(bad)?,
            "address" => typed.address = field.text().await.map_err(bad)?,
            "file" => typed.file = field.bytes().await.map_err(bad)?.to_vec(),
            _ => {}
        }
    }
    Ok(typed)
}

/// Reads the file and shows what is in it. Nothing is stored yet.
pub async fn upload(State(state): State<AppState>, actor: Actor, form: Multipart) -> Page {
    let typed = read(form).await.on(&actor)?;
    let tenant = text(&Some(typed.tenant_id.clone()));
    let (tenant, address) = (tenant.as_deref(), typed.address.as_str());
    match certificates::check(&state, &actor, tenant, address, &typed.file).await {
        Ok(checked) => confirm(&state, &actor, checked, None).await,
        Err(err) => {
            let Some(error) = fixable(&err) else {
                return Err(err).on(&actor);
            };
            let page = show(&state, &actor, At::default(), typed, Some(error)).await?;
            Ok(answered(page, &err))
        }
    }
}

async fn confirm(state: &AppState, actor: &Actor, checked: Checked, error: Option<String>) -> Page {
    let names = names(state, actor).await.on(actor)?;
    let scope = Scope::tenant(&checked.tenant_id);
    let known = certificates::all(state, scope).await.on(actor)?;
    let old = known
        .into_iter()
        .find(|one| one.row.address == checked.address);
    Ok(page(&CheckPage {
        ctx: Ctx::new(actor, "Check the certificate", "/policies"),
        tenant: names.of(&checked.tenant_id),
        expires: when(i64::try_from(checked.upload.expires_at).unwrap_or(i64::MAX)),
        print: pieces(&checked.upload.fingerprint),
        doubt: checked.doubt(),
        old: old.map(|one| line(one, &names)),
        checked,
        error,
    }))
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct AddForm {
    tenant_id: String,
    address: String,
    certificate: String,
    other_name: Option<String>,
}

pub async fn add(State(state): State<AppState>, actor: Actor, Form(form): Form<AddForm>) -> Page {
    let tenant = text(&Some(form.tenant_id));
    let (tenant, file) = (tenant.as_deref(), form.certificate.as_bytes());
    let checked = certificates::check(&state, &actor, tenant, &form.address, file)
        .await
        .on(&actor)?;
    if checked.doubt().is_some() && form.other_name.is_none() {
        let error = "Tick the box if their organisation told you to use this certificate.";
        let page = confirm(&state, &actor, checked, Some(error.into())).await?;
        return Ok(answered(page, &ApiError::Invalid(String::new())));
    }
    certificates::add(&state, &actor, checked)
        .await
        .on(&actor)?;
    Ok(back_to("/certificates", "added"))
}

pub async fn remove(State(state): State<AppState>, actor: Actor, Path(id): Path<i64>) -> Page {
    certificates::erase(&state, &actor, id).await.on(&actor)?;
    Ok(back_to("/certificates", "removed"))
}
