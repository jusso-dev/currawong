//! The page for the logins that mail servers and devices send mail with.
use super::{
    access::{At, SecretPage},
    answered, back_to, fixable, names, page, segment, tenant_choices, text, Ctx, For, Page,
};
use crate::{
    auth::Actor,
    rbac::Permission,
    routes::smtp_logins::{self, SmtpLogin},
    state::AppState,
};
use askama::Template;
use axum::{
    extract::{Path, Query, State},
    Form,
};
use currawong_core::config::{Config, ListenerMode, ListenerRole};
use currawong_store::Tenant;
use serde::Deserialize;

struct LoginLine {
    login: SmtpLogin,
    /// Its tenant's name.
    tenant: String,
    path: String,
}

#[derive(Template)]
#[template(path = "ui/smtp_logins.html")]
struct LoginsPage {
    ctx: Ctx,
    rows: Vec<LoginLine>,
    tenants: Vec<Tenant>,
    can_write: bool,
    /// Where a login is used. `None` when there is no port for it.
    connect: Option<String>,
    /// What was typed, and what was wrong with it.
    typed: LoginForm,
    error: Option<String>,
}

/// The server and its ports, as somebody types them into a device. A listener
/// without TLS takes no passwords.
fn connection(cfg: &Config) -> Option<String> {
    let ports: Vec<String> = cfg
        .listeners
        .iter()
        .filter(|one| one.role == ListenerRole::Submission)
        .filter_map(|one| {
            let port = one.bind.rsplit(':').next()?;
            match one.mode {
                ListenerMode::Starttls => Some(format!("port {port} with STARTTLS")),
                ListenerMode::Implicit => Some(format!("port {port} with TLS")),
                ListenerMode::Plain => None,
            }
        })
        .collect();
    (!ports.is_empty()).then(|| format!("{}, {}", cfg.gateway.hostname, ports.join(" or ")))
}

pub async fn logins(State(state): State<AppState>, actor: Actor, Query(at): Query<At>) -> Page {
    show_logins(&state, &actor, at, LoginForm::default(), None).await
}

async fn show_logins(
    state: &AppState,
    actor: &Actor,
    at: At,
    typed: LoginForm,
    error: Option<String>,
) -> Page {
    let scope = actor.narrow(text(&Some(at.tenant)).as_deref()).on(actor)?;
    let rows = smtp_logins::all(state, scope).await.on(actor)?;
    let names = names(state, actor).await.on(actor)?;
    Ok(page(&LoginsPage {
        ctx: Ctx::new(actor, "SMTP logins", "/users").done(at.done.as_deref()),
        rows: rows
            .into_iter()
            .map(|login| LoginLine {
                tenant: names.of(&login.tenant_id),
                path: format!("/smtp-logins/{}", segment(&login.username)),
                login,
            })
            .collect(),
        tenants: tenant_choices(state, actor).await.on(actor)?,
        can_write: actor.can(Permission::UsersWrite),
        connect: connection(&state.cfg),
        typed,
        error,
    }))
}

#[derive(Default, Clone, Deserialize)]
#[serde(default)]
pub struct LoginForm {
    tenant_id: String,
    username: String,
    /// Separated by commas or spaces.
    send_as: String,
    any_sender: Option<String>,
}

pub async fn add(State(state): State<AppState>, actor: Actor, Form(form): Form<LoginForm>) -> Page {
    let split = |c: char| c == ',' || c == ';' || c.is_whitespace();
    let new = smtp_logins::CreateSmtpLogin {
        tenant_id: text(&Some(form.tenant_id.clone())),
        username: form.username.clone(),
        send_as: form
            .send_as
            .split(split)
            .filter(|address| !address.is_empty())
            .map(str::to_string)
            .collect(),
        any_sender: form.any_sender.is_some(),
    };
    match smtp_logins::add(&state, &actor, new).await {
        Ok(made) => Ok(password_page(&state, &actor, "SMTP login added", made)),
        Err(err) => {
            let Some(error) = fixable(&err) else {
                return Err(err).on(&actor);
            };
            let page = show_logins(&state, &actor, At::default(), form, Some(error)).await?;
            Ok(answered(page, &err))
        }
    }
}

pub async fn reset(
    State(state): State<AppState>,
    actor: Actor,
    Path(username): Path<String>,
) -> Page {
    let made = smtp_logins::new_password(&state, &actor, username)
        .await
        .on(&actor)?;
    Ok(password_page(&state, &actor, "New password", made))
}

fn password_page(
    state: &AppState,
    actor: &Actor,
    title: &str,
    made: smtp_logins::SmtpLoginWithPassword,
) -> axum::response::Response {
    page(&SecretPage {
        ctx: Ctx::new(actor, title, "/users"),
        what: "Password",
        who: made.login.username,
        secret: made.password,
        advice: format!(
            "Enter it with the user name on the server or device.{}",
            connection(&state.cfg)
                .map(|server| format!(" The mail server is {server}."))
                .unwrap_or_default()
        ),
        back: "/smtp-logins".into(),
    })
}

pub async fn remove(
    State(state): State<AppState>,
    actor: Actor,
    Path(username): Path<String>,
) -> Page {
    smtp_logins::erase(&state, &actor, username)
        .await
        .on(&actor)?;
    Ok(back_to("/smtp-logins", "removed"))
}
