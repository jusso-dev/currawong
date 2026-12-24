//! The PowerShell that lets the Exchange service account remove delivered
//! mail: a management scope, and the ApplicationImpersonation role inside it.
use super::exchange::OnboardingError;
use askama::Template;
use currawong_core::config::ExchangeVersion;

#[derive(Template)]
#[template(path = "onboarding/exchange/impersonation.ps1.j2", escape = "none")]
struct Impersonation<'a> {
    version: &'static str,
    account: &'a str,
    filter: &'static str,
}

/// Mailboxes that receive mail for people. System, arbitration and discovery
/// mailboxes stay out of reach.
const FILTER: &str = "RecipientTypeDetails -eq 'UserMailbox' -or RecipientTypeDetails -eq 'SharedMailbox' -or RecipientTypeDetails -eq 'RoomMailbox' -or RecipientTypeDetails -eq 'EquipmentMailbox'";

/// `account` is the service account's sAMAccountName, such as `svc-currawong`.
pub fn render_impersonation(
    version: ExchangeVersion,
    account: &str,
) -> Result<String, OnboardingError> {
    let safe = (1..=20).contains(&account.len())
        && account.starts_with(|c: char| c.is_ascii_alphanumeric())
        && account
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    if !safe {
        return Err(OnboardingError::Invalid(format!(
            "service account {account:?} must be up to 20 letters, digits, hyphens, dots or \
             underscores"
        )));
    }
    Impersonation {
        version: version.label(),
        account,
        filter: FILTER,
    }
    .render()
    .map(|text| format!("{}\n", text.trim_end()))
    .map_err(|err| OnboardingError::Render(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_role_is_assigned_inside_the_scope() {
        let script = render_impersonation(ExchangeVersion::Se, "svc-currawong").unwrap();
        assert!(script.contains(
            "New-ManagementRoleAssignment -Name \"Currawong Impersonation\" \
             -Role ApplicationImpersonation -User \"svc-currawong\" \
             -CustomRecipientWriteScope \"Currawong Remediation\""
        ));
        assert!(script.contains("RecipientTypeDetails -eq 'UserMailbox'"));
        assert!(script.contains("Subscription Edition"));
        for marker in ["{{", "{%", "svc-svc"] {
            assert!(!script.contains(marker), "{marker}");
        }
    }

    #[test]
    fn an_account_name_cannot_inject_powershell() {
        for account in ["", "svc\"; Remove-Mailbox x", "$(calc)", "a b", "-User"] {
            assert!(render_impersonation(ExchangeVersion::Ex2019, account).is_err());
        }
    }
}
