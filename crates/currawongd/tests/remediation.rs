//! `--check-config` for `[mailboxes]`.
use currawongd::check_config;

const BASE: &str = r#"
[spool]
dir = "/var/spool/currawong"
[scanner.clamd]
required = false
[[listeners]]
name = "in"
bind = "127.0.0.1:2525"
mode = "plain"
role = "inbound"
[[relay.tenants]]
id = "agency"
domains = ["agency.example"]
trusted_cidrs = []
"#;

fn check(mailboxes: &str) -> Result<(), String> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("currawong.toml");
    let relay = "[relay]\ndatabase = \"/var/lib/currawong/relay.sqlite\"\n";
    std::fs::write(&path, format!("{BASE}{relay}{mailboxes}")).unwrap();
    check_config(&path).map(|_| ())
}

const M365: &str = "[[mailboxes.m365]]\ntenant = \"agency\"\n\
    directory_id = \"agency.example\"\nclient_id = \"app\"\n";

#[test]
fn check_config_names_the_residency_override_to_add() {
    let err = check(M365).unwrap_err();
    assert!(
        err.contains("[[residency.overrides]]\nurl = \"https://login.microsoftonline.com\""),
        "{err}"
    );
    let approved: String = [
        "https://login.microsoftonline.com",
        "https://graph.microsoft.com",
    ]
    .iter()
    .map(|url| {
        format!(
            "[[residency.overrides]]\nurl = \"{url}\"\nreason = \"remediation\"\n\
                 approved_by = \"ciso\"\n"
        )
    })
    .collect();
    check(&format!("{M365}{approved}")).unwrap();
    let err = check(&format!(
        "{M365}client_secret_file = \"/nonexistent/secret\"\n{approved}"
    ))
    .unwrap_err();
    assert!(err.contains("/nonexistent/secret"), "{err}");
}

#[test]
fn check_config_accepts_ews_only_on_premises_and_only_in_a_build_that_has_it() {
    let ews = |host: &str| {
        format!(
            "[[mailboxes.exchange_ews]]\ntenant = \"agency\"\n\
             url = \"https://{host}/EWS/Exchange.asmx\"\nusername = \"svc@agency.example\"\n"
        )
    };
    let err = check(&ews("outlook.office365.com")).unwrap_err();
    assert!(err.contains("is Exchange Online"), "{err}");
    let result = check(&ews("10.0.0.5"));
    if cfg!(feature = "ews") {
        result.unwrap();
    } else {
        assert!(result.unwrap_err().contains("no EWS support"));
    }
}
