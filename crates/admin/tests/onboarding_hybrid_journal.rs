//! Golden file tests for the hybrid (#48) and journal (#50) scripts.
//! Regenerate after an intended template change with
//! `UPDATE_GOLDEN=1 cargo test -p currawong-admin --test onboarding_hybrid_journal`,
//! review the diff, and run `pwsh scripts/check-powershell.ps1`.
use currawong_admin::onboarding::{
    hybrid::{self, HybridOnboarding, Topology},
    journal::{self, JournalOnboarding, JournalSource},
};
use currawong_core::config::{Config, DomainRoute, ExchangeVersion, MailboxPlatform, TenantConfig};
use std::path::PathBuf;

fn check_golden(fixture: &str, files: &[(&str, &str)]) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(fixture);
    for (name, text) in files {
        for marker in ["{{", "{%", "%}", "TODO", "CHANGEME"] {
            assert!(
                !text.contains(marker),
                "{name} contains {marker:?}:\n{text}"
            );
        }
        assert!(text.ends_with('\n') && !text.ends_with("\n\n"), "{name}");
        let path = dir.join(name);
        if std::env::var_os("UPDATE_GOLDEN").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, text).unwrap();
            continue;
        }
        let want = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        assert_eq!(*text, want, "{fixture}/{name} differs from its golden file");
    }
}

fn organisation(topology: Topology) -> HybridOnboarding {
    HybridOnboarding {
        topology,
        gateway_fqdn: "gw.currawong.example".into(),
        gateway_ips: vec![
            "203.0.113.10".parse().unwrap(),
            "203.0.113.11".parse().unwrap(),
        ],
        domains: vec!["agency.example".into()],
        routing_domain: "agency.mail.onmicrosoft.com".into(),
        enhanced_filtering: false,
    }
}

fn check_hybrid(fixture: &str, t: &HybridOnboarding) -> hybrid::HybridScripts {
    let scripts = hybrid::render_scripts(t).unwrap();
    let mut files = vec![
        ("exchange_online.ps1", scripts.exchange_online.as_str()),
        ("exchange_onprem.ps1", scripts.exchange_onprem.as_str()),
    ];
    if let Some(rollback) = &scripts.rollback {
        files.push(("rollback.ps1", rollback));
    }
    check_golden(&format!("hybrid/{fixture}"), &files);
    scripts
}

#[test]
fn onboarding_hybrid_online_first_matches_golden() {
    let scripts = check_hybrid(
        "b_online_first",
        &organisation(Topology::ExchangeOnlineFirst),
    );
    let online = &scripts.exchange_online;
    // The issue's cmdlets, with the real way to enable customisation.
    assert!(online.contains("New-InboundConnector -Name \"From Currawong\" -ConnectorType Partner -SenderDomains * -RestrictDomainsToIPAddresses $true -SenderIPAddresses 203.0.113.10,203.0.113.11 -RequireTls $true"));
    assert!(online.contains(
        "if ((Get-OrganizationConfig).IsDehydrated) {\n    Enable-OrganizationCustomization\n}"
    ));
    assert!(!online.contains("Enable-OrganizationCustomizationIfNeeded"));
    assert!(
        online.contains("Set-HostedConnectionFilterPolicy Default -IPAllowList @{Add=$missing}")
    );
    // Enhanced Filtering is explained, and not turned on unasked.
    assert!(online.contains("\n#   Set-InboundConnector \"From Currawong\" -EFSkipIPs"));
    assert!(!online.contains("\nSet-InboundConnector \"From Currawong\" -EFSkipIPs"));
    assert!(scripts
        .rollback
        .unwrap()
        .contains("Remove-InboundConnector \"From Currawong\""));

    let mut other = organisation(Topology::ExchangeOnlineFirst);
    other.enhanced_filtering = true;
    other.gateway_fqdn = "MX.gateway.health.example.".into();
    other.gateway_ips = vec!["198.51.100.20".parse().unwrap()];
    other.domains = vec!["health.example".into(), "Clinic.health.example".into()];
    other.routing_domain = "healthau.mail.onmicrosoft.com".into();
    let scripts = check_hybrid("b_enhanced_filtering", &other);
    assert!(scripts
        .exchange_online
        .contains("\nSet-InboundConnector \"From Currawong\" -EFSkipIPs 198.51.100.20"));
    // Nothing from the example values leaks into another organisation.
    for text in [&scripts.exchange_online, &scripts.exchange_onprem] {
        for example in ["agency", "203.0.113", "gw.currawong.example"] {
            assert!(!text.contains(example), "{example}: {text}");
        }
    }
}

#[test]
fn onboarding_hybrid_checks_for_the_other_topologies_match_golden() {
    let first = check_hybrid("a_onprem_first", &organisation(Topology::OnPremisesFirst));
    let central = check_hybrid(
        "c_centralised",
        &organisation(Topology::CentralisedTransport),
    );
    assert!(central
        .exchange_online
        .contains("if (-not $connector.RouteAllMessagesViaOnPremises)"));
    for scripts in [first, central] {
        // Checks only, so there is nothing to roll back.
        assert!(scripts.rollback.is_none());
        for text in [&scripts.exchange_online, &scripts.exchange_onprem] {
            for verb in ["New-", "Set-", "Remove-", "Enable-"] {
                assert!(!text.contains(verb), "{verb}: {text}");
            }
        }
    }
}

#[test]
fn onboarding_hybrid_refuses_values_that_would_break_or_inject() {
    type Edit = fn(&mut HybridOnboarding);
    let cases: [(Edit, &str); 9] = [
        (|t| t.gateway_ips.clear(), "at least one"),
        (
            |t| t.gateway_ips = vec!["10.0.0.5".parse().unwrap()],
            "not public",
        ),
        (
            |t| t.gateway_ips = vec!["127.0.0.1".parse().unwrap()],
            "not public",
        ),
        (
            |t| t.gateway_ips = vec!["2001:db8::1".parse().unwrap()],
            "IPv6",
        ),
        (
            |t| t.gateway_ips = vec!["203.0.113.10".parse().unwrap(); 2],
            "twice",
        ),
        (
            |t| t.gateway_fqdn = "gw.example\"; calc; \"".into(),
            "gateway host name",
        ),
        (
            |t| t.domains = vec!["agency.example$(calc)".into()],
            "domain",
        ),
        (|t| t.domains.clear(), "at least one domain"),
        (
            |t| t.routing_domain = "agency.onmicrosoft.com".into(),
            "routing domain",
        ),
    ];
    for (edit, needle) in cases {
        let mut t = organisation(Topology::ExchangeOnlineFirst);
        edit(&mut t);
        let err = hybrid::render_scripts(&t).unwrap_err().to_string();
        assert!(err.contains(needle), "{needle}: {err}");
    }
}

fn exchange_route(online: &str) -> DomainRoute {
    DomainRoute {
        domain: "agency.example".into(),
        next_hop: online.into(),
        platform: Some(MailboxPlatform::ExchangeOnPrem {
            version: ExchangeVersion::Ex2019,
            mailbox_hosts: vec![
                "exch01.agency.example".into(),
                "exch02.agency.example".into(),
            ],
            tls_cert_name: "mail.agency.example".into(),
            ca_file: None,
            client_cert: None,
            client_key: None,
            exchange_edge: None,
            tls_pins: Vec::new(),
        }),
    }
}

#[test]
fn onboarding_hybrid_defaults_come_from_the_route() {
    let mut cfg = Config::default();
    cfg.gateway.hostname = "gw.currawong.example".into();
    assert!(HybridOnboarding::from_config(&cfg, "agency.example").is_err());
    for (online, want) in [
        ("", Topology::OnPremisesFirst),
        (
            "agency-example.mail.protection.outlook.com",
            Topology::ExchangeOnlineFirst,
        ),
    ] {
        cfg.domains.routes = vec![exchange_route(online)];
        let mut wizard = HybridOnboarding::from_config(&cfg, "Agency.example").unwrap();
        assert_eq!(wizard.topology, want);
        // The admin has values of their own to enter first.
        assert!(hybrid::render_scripts(&wizard).is_err());
        wizard.gateway_ips = vec!["203.0.113.10".parse().unwrap()];
        wizard.routing_domain = "agency.mail.onmicrosoft.com".into();
        hybrid::render_scripts(&wizard).unwrap();
    }
}

fn trial(source: JournalSource) -> JournalOnboarding {
    JournalOnboarding {
        gateway_fqdn: "gw.currawong.example".into(),
        journal_address: "journal-acme@ingest.currawong.example".into(),
        ndr_address: "admin@acme.example".into(),
        source,
        servers: vec!["EXCH01".into(), "EXCH02".into()],
        max_message_bytes: 50 * 1024 * 1024,
    }
}

fn check_journal(fixture: &str, t: &JournalOnboarding) -> journal::JournalScripts {
    let scripts = journal::render_scripts(t).unwrap();
    check_golden(
        &format!("journal/{fixture}"),
        &[
            ("journal.ps1", &scripts.journal),
            ("rollback.ps1", &scripts.rollback),
        ],
    );
    scripts
}

#[test]
fn onboarding_journal_rule_matches_golden() {
    let scripts = check_journal("rule", &trial(JournalSource::Rule));
    let text = &scripts.journal;
    // The issue's cmdlets, with the tenant's values.
    for cmdlet in [
        "New-MailContact -Name \"Currawong Journal\" -ExternalEmailAddress journal-acme@ingest.currawong.example",
        "New-JournalRule -Name \"Currawong Monitor\" -JournalEmailAddress \"Currawong Journal\" -Scope Global -Enabled $true",
        "Set-TransportConfig -JournalingReportNdrTo admin@acme.example",
        "-AddressSpaces \"SMTP:ingest.currawong.example;1\"",
        "-SmartHosts gw.currawong.example",
        "-RequireTLS $true",
        "-DNSRoutingEnabled $false",
    ] {
        assert!(text.contains(cmdlet), "{cmdlet}");
    }
    // Copies start only once there is a way for them to leave.
    assert!(text.find("New-SendConnector").unwrap() < text.find("New-JournalRule").unwrap());
    let undo = &scripts.rollback;
    assert!(undo.find("Remove-JournalRule").unwrap() < undo.find("Remove-SendConnector").unwrap());
}

#[test]
fn onboarding_journal_databases_match_golden() {
    let names = vec!["DB01".into(), "Mailbox Database 0412".into()];
    let scripts = check_journal("databases", &trial(JournalSource::Databases(names)));
    assert!(scripts
        .journal
        .contains("Set-MailboxDatabase \"Mailbox Database 0412\" -JournalRecipient"));
    assert!(!scripts.journal.contains("New-JournalRule"));
    // An archive someone already journals to is not taken over.
    assert!(scripts.journal.contains("already journals to"));
}

#[test]
fn onboarding_journal_refuses_values_that_would_break_or_inject() {
    type Edit = fn(&mut JournalOnboarding);
    let cases: [(Edit, &str); 9] = [
        (|t| t.journal_address = "journal".into(), "journal address"),
        (
            |t| t.journal_address = "j$(calc)@x.example".into(),
            "journal address",
        ),
        (|t| t.ndr_address.clear(), "undeliverable"),
        (
            |t| t.ndr_address = "x@ingest.currawong.example".into(),
            "mailbox of your own",
        ),
        (
            |t| t.gateway_fqdn = "gw`n.example".into(),
            "gateway host name",
        ),
        (|t| t.servers.clear(), "Mailbox server"),
        (|t| t.servers = vec!["EXCH01;calc".into()], "EXCH01;calc"),
        (
            |t| t.source = JournalSource::Databases(vec![]),
            "mailbox database",
        ),
        (
            |t| t.source = JournalSource::Databases(vec!["DB\"; calc; \"".into()]),
            "mailbox database",
        ),
    ];
    for (edit, needle) in cases {
        let mut t = trial(JournalSource::Rule);
        edit(&mut t);
        let err = journal::render_scripts(&t).unwrap_err().to_string();
        assert!(err.contains(needle), "{needle}: {err}");
    }
}

#[test]
fn onboarding_journal_defaults_come_from_the_tenant() {
    let mut cfg = Config::default();
    cfg.gateway.hostname = "gw.currawong.example".into();
    cfg.domains.routes = vec![exchange_route("")];
    cfg.relay.tenants = vec![TenantConfig {
        id: "agency".into(),
        domains: vec!["agency.example".into(), "other.example".into()],
        ..TenantConfig::default()
    }];
    assert!(JournalOnboarding::from_config(&cfg, "agency").is_err());
    cfg.relay.tenants[0].journal_address = Some("journal-agency@ingest.currawong.example".into());
    let mut wizard = JournalOnboarding::from_config(&cfg, "agency").unwrap();
    assert_eq!(wizard.servers, ["EXCH01", "EXCH02"]);
    assert!(journal::render_scripts(&wizard).is_err());
    wizard.ndr_address = "admin@agency.example".into();
    journal::render_scripts(&wizard).unwrap();
    assert!(JournalOnboarding::from_config(&cfg, "nobody").is_err());
}
