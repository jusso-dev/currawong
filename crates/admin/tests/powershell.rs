//! Every golden PowerShell file goes through PowerShell itself: its parser,
//! then a run against stand-ins that declare only each cmdlet's documented
//! parameters. No Exchange server is involved. Skipped, with a message, where
//! `pwsh` is not installed.
use currawong_admin::onboarding::{
    bypass::{check_bypass, BYPASS_COMMAND},
    exchange::RECIPIENT_EXPORT_COMMAND,
};
use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn tests_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests")
}

/// `None` when PowerShell is not installed.
fn pwsh(home: &Path, args: &[&str]) -> Option<Output> {
    let run = Command::new("pwsh")
        .args(["-NoProfile", "-NonInteractive"])
        .args(args)
        .current_dir(home)
        // Where the scripts keep their backups.
        .env("USERPROFILE", home)
        .env("COMPUTERNAME", "EDGE01")
        .env("POWERSHELL_TELEMETRY_OPTOUT", "1")
        .output();
    match run {
        Ok(output) => Some(output),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipped: pwsh is not installed");
            None
        }
        Err(err) => panic!("pwsh: {err}"),
    }
}

fn apply_and_roll_back(apply: &[&str], rollback: &[&str]) {
    let home = tempfile::tempdir().unwrap();
    let paths = |names: &[&str]| {
        let golden = tests_dir().join("golden");
        let paths: Vec<String> = names
            .iter()
            .map(|name| golden.join(name).display().to_string())
            .collect();
        paths.join(",")
    };
    let check = tests_dir().join("powershell/check.ps1");
    let (apply, rollback) = (paths(apply), paths(rollback));
    let args = [
        "-File",
        check.to_str().unwrap(),
        "-Apply",
        &apply,
        "-Rollback",
        &rollback,
    ];
    let Some(output) = pwsh(home.path(), &args) else {
        return;
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && text.trim_end().ends_with("ok"),
        "{text}\n{errors}"
    );
    assert!(!text.contains("WARNING"), "{text}");
    // The backups are used up.
    let left: Vec<_> = std::fs::read_dir(home.path())
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.ends_with(".xml"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn exchange_removal_scripts_run_and_roll_back() {
    apply_and_roll_back(
        &["exchange/removal/grant.ps1"],
        &["exchange/removal/rollback.ps1"],
    );
}

#[test]
fn exchange_partner_scripts_run_and_roll_back() {
    apply_and_roll_back(
        &[
            "exchange/partner/receive.ps1",
            "exchange/partner/send.ps1",
            "exchange/partner/transport.ps1",
        ],
        &["exchange/partner/rollback.ps1"],
    );
}

#[test]
fn exchange_anonymous_scripts_run_and_roll_back() {
    apply_and_roll_back(
        &[
            "exchange/anonymous_auth_lockdown/receive.ps1",
            "exchange/anonymous_auth_lockdown/send.ps1",
            "exchange/anonymous_auth_lockdown/transport.ps1",
        ],
        &["exchange/anonymous_auth_lockdown/rollback.ps1"],
    );
}

#[test]
fn edge_scripts_run_and_roll_back() {
    apply_and_roll_back(
        &["edge/receive.ps1", "edge/send.ps1"],
        &["edge/rollback_edge.ps1", "edge/rollback_mailbox.ps1"],
    );
}

/// The two commands the wizard shows, through to the code that reads their
/// output.
#[test]
fn pasted_commands_produce_what_the_parsers_read() {
    let home = tempfile::tempdir().unwrap();
    let stubs = tests_dir().join("powershell/stubs.ps1");
    // How PowerShell writes an apostrophe inside single quotes.
    let stubs = stubs.display().to_string().replace('\'', "''");
    let run = |command: &str| {
        let script = format!("$ErrorActionPreference = 'Stop'; . '{stubs}'; {command}");
        let output = pwsh(home.path(), &["-Command", &script])?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Some(String::from_utf8(output.stdout).unwrap())
    };
    let Some(pasted) = run(BYPASS_COMMAND) else {
        return;
    };
    let report = check_bypass(&pasted, &["203.0.113.10".parse().unwrap()], &[]);
    let found: Vec<_> = report
        .bypassing
        .iter()
        .map(|s| (s.address.to_string(), s.messages))
        .collect();
    assert_eq!(
        found,
        [
            ("192.0.2.77".to_string(), 2),
            ("2001:db8:1234:5678:9abc:def0:1234:5678".to_string(), 1)
        ]
    );
    assert!(report.unreadable.is_empty(), "{report:?}");

    run(RECIPIENT_EXPORT_COMMAND);
    let file = std::fs::read(home.path().join("currawong-recipients.csv")).unwrap();
    let (found, report) =
        currawong_store::import::parse(&["agency.example".into()], &file).unwrap();
    assert_eq!((found.len(), report.mailboxes), (2, 1));
    assert_eq!(found[0].name, "Zoë \"Zed\" Smith; Ops");
}

#[test]
fn the_guide_shows_the_commands_the_wizard_does() {
    let guide = tests_dir().join("../../../docs/integrations/exchange-onprem.md");
    let guide = std::fs::read_to_string(guide).unwrap();
    for command in [BYPASS_COMMAND, RECIPIENT_EXPORT_COMMAND] {
        assert!(guide.contains(command), "{command}");
    }
}
