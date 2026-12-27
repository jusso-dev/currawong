//! `currawongd residency`: for auditors, so it needs no configuration.
use currawong_core::residency::{verify_report, verifying_key_from_hex, SignedReport};
use std::path::{Path, PathBuf};

#[derive(clap::Subcommand)]
pub enum ResidencyCommand {
    /// Check that a report is the one this key signed, and say what is in it.
    Verify {
        /// A residency-report-….json file.
        #[arg(long)]
        report: PathBuf,
        /// The gateway's public key: residency-signing.pub, as you were given
        /// it when the gateway was set up and not from beside the report.
        #[arg(long)]
        key: PathBuf,
    },
}

pub fn run(command: ResidencyCommand) -> Result<String, String> {
    let ResidencyCommand::Verify { report, key } = command;
    let read = |path: &Path| {
        std::fs::read_to_string(path).map_err(|err| format!("{}: {err}", path.display()))
    };
    let key = verifying_key_from_hex(&read(&key)?)
        .map_err(|_| format!("{} is not a public key", key.display()))?;
    let text = read(&report)?;
    let bad = |err: serde_json::Error| format!("{} is not a report: {err}", report.display());
    let signed: SignedReport = serde_json::from_str(&text).map_err(bad)?;
    // The signature covers the fields this version knows. Anything else in
    // the file was not signed, and a reader could take it for part of it.
    let given: serde_json::Value = serde_json::from_str(&text).map_err(bad)?;
    if serde_json::to_value(&signed).map_err(bad)? != given {
        return Err("NOT VALID: the file has entries that the signature does not cover".into());
    }
    verify_report(&signed, &key)
        .map_err(|_| "NOT VALID: the report was changed, or signed with another key".to_string())?;
    let found = &signed.report;
    let mut out = format!(
        "valid: signed by this key\ngenerated: {}\nmode: {}\n",
        found.generated_at, found.mode
    );
    if let Some(approval) = &found.off_approval {
        out.push_str(&format!(
            "residency checks are OFF, approved by {}: {}\n",
            approval.approved_by, approval.reason
        ));
    }
    out.push_str(&format!(
        "destinations for message content: {}\noverrides configured: {}, used: {}\n",
        found.endpoints.len(),
        found.configured_overrides.len(),
        found.overrides.len()
    ));
    Ok(out)
}
