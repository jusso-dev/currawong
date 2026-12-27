//! `currawongd smtp-login`: the logins that mail servers, devices and
//! applications use to send mail out through ports 587 and 465.
use crate::admin::publish_tenants;
use currawong_admin::{
    auth::users::{normalise_email, valid_email},
    routes::users::one_time_password,
};
use currawong_core::config::{Config, ListenerRole};
use currawong_smtp::relay::{Relay, RelayLogin, Senders};
use currawong_store::{AuditEntry, State};

#[derive(clap::Subcommand)]
pub enum SmtpLoginCommand {
    /// Create a login and print its password.
    Add {
        #[arg(long)]
        tenant: String,
        /// An email address, or a plain name with --send-as or --any-sender.
        #[arg(long)]
        username: String,
        /// Another address it may send as. Can be given more than once.
        #[arg(long)]
        send_as: Vec<String>,
        /// It may send as any address in the tenant's domains. For a mail
        /// server that sends for everyone.
        #[arg(long, conflicts_with = "send_as")]
        any_sender: bool,
    },
    /// Print a new password. The old one stops working.
    Reset {
        #[arg(long)]
        username: String,
    },
    /// Remove a login.
    Remove {
        #[arg(long)]
        username: String,
    },
    /// Print every login and the addresses it may send as.
    List {
        #[arg(long)]
        tenant: Option<String>,
    },
}

/// The daemon may be running. It reads a login each time one is used, so
/// changes here count at once.
pub fn run(cfg: &Config, command: SmtpLoginCommand) -> Result<String, String> {
    let state = State::open(&cfg.state).map_err(|err| err.to_string())?;
    publish_tenants(cfg, &state)?;
    let relay =
        Relay::open(&cfg.relay.database, &cfg.relay.tenants)?.with_live(cfg.overlay.clone());
    let note = |action: &str, login: &RelayLogin| {
        let tenant = Some(login.tenant_id.as_str());
        let entry = AuditEntry::new("command line", tenant, action, &login.username);
        state
            .audit
            .append(&entry)
            .map(|_| ())
            .map_err(|err| err.to_string())
    };
    let existing = |username: &str| {
        relay
            .find_login(username.trim())?
            .ok_or_else(|| format!("{username} is not a login: see smtp-login list"))
    };
    match command {
        SmtpLoginCommand::Add {
            tenant,
            username,
            send_as,
            any_sender,
        } => {
            state
                .tenants
                .get(&tenant)
                .map_err(|err| format!("{tenant}: {err}"))?;
            let login = RelayLogin {
                senders: if any_sender {
                    Senders::Domains
                } else {
                    Senders::Listed(send_as.iter().map(|one| normalise_email(one)).collect())
                },
                username: checked_username(&username)?,
                tenant_id: tenant,
            };
            check_senders(&relay, &login)?;
            let password = one_time_password();
            if !relay.add_login(&login, &password)? {
                return Err(format!(
                    "{} is already a login: use reset, or remove it first",
                    login.username
                ));
            }
            note("smtp_login.create", &login)?;
            Ok(tell(cfg, &existing(&login.username)?, &password))
        }
        SmtpLoginCommand::Reset { username } => {
            let login = existing(&username)?;
            let password = one_time_password();
            note("smtp_login.reset", &login)?;
            relay.set_password(&login.username, &password)?;
            Ok(tell(cfg, &login, &password))
        }
        SmtpLoginCommand::Remove { username } => {
            let login = existing(&username)?;
            note("smtp_login.remove", &login)?;
            relay.remove_login(&login.username)?;
            Ok(format!("{} is removed\n", login.username))
        }
        SmtpLoginCommand::List { tenant } => {
            let mut logins = relay.logins()?;
            logins.retain(|login| tenant.as_ref().is_none_or(|id| *id == login.tenant_id));
            if logins.is_empty() {
                return Ok("no logins\n".into());
            }
            Ok(logins
                .iter()
                .map(|l| format!("{}\t{}\t{}\n", l.tenant_id, l.username, may_send_as(l)))
                .collect())
        }
    }
}

fn checked_username(username: &str) -> Result<String, String> {
    let username = username.trim();
    if username.contains('@') {
        let address = normalise_email(username);
        return if valid_email(&address) {
            Ok(address)
        } else {
            Err(format!("{username:?} is not an email address"))
        };
    }
    let ok = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    if username.is_empty() || username.len() > 64 || !username.chars().all(ok) {
        return Err(
            "a user name is an email address, or up to 64 letters, digits, dots, hyphens and \
             underscores"
                .into(),
        );
    }
    Ok(username.into())
}

/// The gateway refuses mail from a domain the tenant does not own, so a login
/// that could only ever be refused is a mistake to point out now.
fn check_senders(relay: &Relay, login: &RelayLogin) -> Result<(), String> {
    let Senders::Listed(listed) = &login.senders else {
        return Ok(());
    };
    let own = login.username.contains('@').then_some(&login.username);
    if listed.is_empty() && own.is_none() {
        return Err(format!(
            "say what {} may send as: --send-as with an address, or --any-sender for a mail server",
            login.username
        ));
    }
    for address in listed.iter().chain(own) {
        if !valid_email(address) {
            return Err(format!("{address:?} is not an email address"));
        }
        let domain = address.rsplit('@').next().unwrap_or_default();
        if !relay.owns_domain(&login.tenant_id, domain) {
            return Err(format!(
                "{} cannot send from {domain}: add the domain to the tenant and verify it first",
                login.tenant_id
            ));
        }
    }
    Ok(())
}

fn may_send_as(login: &RelayLogin) -> String {
    match &login.senders {
        Senders::Listed(addresses) => addresses.join(", "),
        _ => "any address in the tenant's domains".into(),
    }
}

fn tell(cfg: &Config, login: &RelayLogin, password: &str) -> String {
    let mut out = format!(
        "{}\npassword: {password}\n\nThe password is not shown again. This login may send as: {}.\n",
        login.username,
        may_send_as(login)
    );
    let submission = |role: &ListenerRole| *role == ListenerRole::Submission;
    if !cfg.listeners.iter().any(|one| submission(&one.role)) {
        out.push_str(
            "No listener has role = \"submission\" yet, so there is no port 587 or 465 to use it \
             on.\n",
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use currawong_core::config::TenantConfig;
    use currawong_smtp::relay::Login;
    use std::sync::Arc;

    fn config(dir: &std::path::Path) -> Config {
        let mut cfg = Config::default();
        cfg.state.database = dir.join("state.sqlite");
        cfg.state.key_path = dir.join("state.key");
        cfg.relay.database = dir.join("relay.sqlite");
        for (id, domain) in [("acme", "acme.test"), ("globex", "globex.test")] {
            cfg.relay.tenants.push(TenantConfig {
                id: id.into(),
                domains: vec![domain.into()],
                ..TenantConfig::default()
            });
        }
        cfg
    }

    fn add(cfg: &Config, username: &str, send_as: &[&str], any: bool) -> Result<String, String> {
        run(
            cfg,
            SmtpLoginCommand::Add {
                tenant: "acme".into(),
                username: username.into(),
                send_as: send_as.iter().map(|one| one.to_string()).collect(),
                any_sender: any,
            },
        )
    }

    fn password(out: &str) -> String {
        let line = out.lines().find_map(|line| line.strip_prefix("password: "));
        line.expect("a password").to_string()
    }

    /// What the daemon, with the database open all along, makes of a login.
    async fn sign_in(relay: &Arc<Relay>, username: &str, password: &str) -> Option<Senders> {
        let ip = "192.0.2.1".parse().unwrap();
        match relay.login(ip, username.into(), password.into()).await {
            Login::Accepted(context) => {
                assert_eq!(context.tenant_id, "acme");
                Some(context.senders)
            }
            Login::Rejected => None,
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_login_works_until_it_is_reset_or_removed() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = config(dir.path());
        let daemon = Arc::new(Relay::open(&cfg.relay.database, &cfg.relay.tenants).unwrap());

        let out = add(&cfg, "Scanner@Acme.test", &["Office@acme.test"], false).unwrap();
        assert!(!out.contains("No listener"), "{out}");
        let first = password(&out);
        let listed = Senders::Listed(vec!["scanner@acme.test".into(), "office@acme.test".into()]);
        assert_eq!(
            sign_in(&daemon, "scanner@acme.test", &first).await,
            Some(listed)
        );
        cfg.listeners.clear();
        let out = add(&cfg, "exchange", &[], true).unwrap();
        assert!(out.contains("No listener has role"), "{out}");
        let server = password(&out);
        assert_eq!(
            sign_in(&daemon, "exchange", &server).await,
            Some(Senders::Domains)
        );

        let reset = SmtpLoginCommand::Reset {
            username: "SCANNER@acme.test".into(),
        };
        let second = password(&run(&cfg, reset).unwrap());
        assert_eq!(sign_in(&daemon, "scanner@acme.test", &first).await, None);
        assert!(sign_in(&daemon, "scanner@acme.test", &second)
            .await
            .is_some());

        let list = |tenant: Option<&str>| {
            let tenant = tenant.map(str::to_string);
            run(&cfg, SmtpLoginCommand::List { tenant }).unwrap()
        };
        assert_eq!(
            list(None),
            "acme\texchange\tany address in the tenant's domains\n\
             acme\tscanner@acme.test\tscanner@acme.test, office@acme.test\n"
        );
        assert_eq!(list(Some("globex")), "no logins\n");

        let remove = || SmtpLoginCommand::Remove {
            username: "scanner@acme.test".into(),
        };
        run(&cfg, remove()).unwrap();
        assert_eq!(sign_in(&daemon, "scanner@acme.test", &second).await, None);
        assert!(run(&cfg, remove()).is_err());
        // Nothing is left for the next login of that name to inherit.
        let again = add(&cfg, "scanner@acme.test", &[], false).unwrap();
        assert!(!again.contains("office@acme.test"), "{again}");
        let state = State::open(&cfg.state).unwrap();
        assert_eq!(state.audit.verify_chain().unwrap(), 5);
    }

    #[test]
    fn a_login_that_could_not_send_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path());
        add(&cfg, "printer", &["print@acme.test"], false).unwrap();
        for (username, send_as, why) in [
            ("scanner", &[][..], "say what scanner may send as"),
            ("ada@globex.test", &[], "acme cannot send from globex.test"),
            (
                "scanner",
                &["a@outside.test"],
                "cannot send from outside.test",
            ),
            ("scanner", &["*"], "not an email address"),
            ("ada@acme", &[], "not an email address"),
            ("two words", &["a@acme.test"], "a user name is"),
            ("", &["a@acme.test"], "a user name is"),
            ("PRINTER", &["a@acme.test"], "already a login"),
        ] {
            let err = add(&cfg, username, send_as, false).unwrap_err();
            assert!(err.contains(why), "{username:?} {send_as:?}: {err}");
        }
        let unknown = SmtpLoginCommand::Add {
            tenant: "missing".into(),
            username: "x".into(),
            send_as: Vec::new(),
            any_sender: true,
        };
        assert!(run(&cfg, unknown).unwrap_err().starts_with("missing: "));
    }
}
