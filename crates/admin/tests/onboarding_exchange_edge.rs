//! Golden file tests for the Exchange Edge Transport onboarding scripts.
//! Regenerate after an intended template change with
//! `UPDATE_GOLDEN=1 cargo test -p currawong-admin --test onboarding_exchange_edge`
//! and review the diff. `tests/powershell.rs` runs the golden files.
use currawong_admin::onboarding::edge::{render_scripts, EdgeOnboarding, EdgeScripts};
use currawong_core::config::{Config, DomainRoute, ExchangeVersion};
use std::path::PathBuf;

/// The issue's example values.
fn tenant() -> EdgeOnboarding {
    EdgeOnboarding {
        version: ExchangeVersion::Ex2019,
        gateway_fqdn: "gw.currawong.example".into(),
        gateway_ips: vec![
            "203.0.113.10".parse().unwrap(),
            "203.0.113.11".parse().unwrap(),
        ],
        domains: vec!["agency.example".into()],
        edge_servers: vec!["EDGE01".into(), "EDGE02".into()],
        site: "Default-First-Site-Name".into(),
        max_message_bytes: 50 * 1024 * 1024,
    }
}

fn files(scripts: &EdgeScripts) -> [(&'static str, &str); 5] {
    [
        ("receive.ps1", &scripts.receive),
        ("send.ps1", &scripts.send),
        ("rollback_edge.ps1", &scripts.rollback_edge),
        ("rollback_mailbox.ps1", &scripts.rollback_mailbox),
        ("dns.txt", &scripts.dns),
    ]
}

#[test]
fn onboarding_exchange_edge_matches_golden() {
    let scripts = render_scripts(&tenant()).unwrap();
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/edge");
    for (name, text) in files(&scripts) {
        for marker in ["{{", "{%", "%}", "<", ">", "TODO", "CHANGEME"] {
            assert!(!text.contains(marker), "{name} contains {marker:?}");
        }
        let path = dir.join(name);
        if std::env::var_os("UPDATE_GOLDEN").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, text).unwrap();
        }
        let want = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        assert_eq!(text, want, "{name} differs from its golden file");
    }
    // The issue's cmdlets, with the tenant's values.
    assert!(scripts.receive.contains("New-ReceiveConnector -Name \"Currawong Inbound\" -Usage Custom -Bindings \"0.0.0.0:25\",\"[::]:25\" -RemoteIPRanges 203.0.113.10,203.0.113.11 -PermissionGroups AnonymousUsers,Partners -AuthMechanism Tls -RequireTLS $true"));
    assert!(scripts
        .send
        .contains("$name = \"EdgeSync - Default-First-Site-Name to Internet\""));
    assert!(scripts.send.contains(
        "-SmartHosts gw.currawong.example -SmartHostAuthMechanism None -DNSRoutingEnabled $false"
    ));
    // The change belongs on the Mailbox side, and the script says why.
    assert!(scripts
        .send
        .contains("WARNING: run this in the Exchange Management Shell on a Mailbox server"));
    assert!(scripts.send.contains("overwritten"));
}

#[test]
fn onboarding_exchange_edge_refuses_values_that_could_inject_powershell() {
    for (change, needle) in [
        (
            (|t: &mut EdgeOnboarding| t.site = "Site\" to Internet\"; calc #".into())
                as fn(&mut EdgeOnboarding),
            "site",
        ),
        (|t| t.site = "$(calc)".into(), "site"),
        (|t| t.site = String::new(), "site"),
        (
            |t| t.edge_servers = vec!["EDGE01; calc".into()],
            "server name",
        ),
        (|t| t.edge_servers = Vec::new(), "Edge Transport server"),
        (|t| t.gateway_ips.clear(), "gateway address"),
        (|t| t.gateway_fqdn = "gw".into(), "gateway host name"),
    ] {
        let mut t = tenant();
        change(&mut t);
        let err = render_scripts(&t).unwrap_err().to_string();
        assert!(err.contains(needle), "{needle}: {err}");
    }
}

#[test]
fn onboarding_exchange_edge_defaults_come_from_config() {
    let mut cfg = Config::default();
    cfg.gateway.hostname = "gw.currawong.example".into();
    let route = |edge: &str| -> DomainRoute {
        serde_json::from_value(serde_json::json!({
            "domain": "agency.example",
            "mailbox_platform": "exchange_onprem",
            "exchange_version": "se",
            "mailbox_hosts": ["exch01.agency.example"],
            "tls_cert_name": "mail.agency.example",
            "exchange_edge": serde_json::from_str::<serde_json::Value>(edge).unwrap(),
        }))
        .unwrap()
    };
    cfg.domains.routes = vec![route(
        r#"{"edge_hosts": ["edge01.dmz.example", "edge02.dmz.example:2525", "192.0.2.5"]}"#,
    )];
    let mut wizard = EdgeOnboarding::from_config(&cfg, "Agency.example.").unwrap();
    assert_eq!(wizard.version, ExchangeVersion::Se);
    assert_eq!(wizard.edge_servers, ["EDGE01", "EDGE02"]);
    assert_eq!(wizard.domains, ["agency.example"]);
    assert_eq!(wizard.site, "Default-First-Site-Name");
    wizard.gateway_ips = vec!["203.0.113.10".parse().unwrap()];
    render_scripts(&wizard).unwrap();
    cfg.domains.routes = vec![route("null")];
    assert!(EdgeOnboarding::from_config(&cfg, "agency.example").is_err());
}
