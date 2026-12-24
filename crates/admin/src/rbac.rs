//! Who may do what. Every route names the one permission it needs in the
//! route table (`routes::table`), and tests walk that table for each role.
use currawong_quarantine::Role;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Permission {
    /// The signed-in person's own profile, password and API tokens.
    OwnAccount,
    MessagesRead,
    /// Remove delivered copies from mailboxes.
    MessagesRemove,
    QuarantineRead,
    /// Release or delete held mail. The quarantine store applies its own
    /// rules on top: end users act only on their own spam, for example.
    QuarantineAct,
    PoliciesRead,
    PoliciesWrite,
    DomainsRead,
    DomainsWrite,
    UsersRead,
    UsersWrite,
    TenantsRead,
    /// Change a tenant's own settings, such as branding.
    TenantSettings,
    /// Create, suspend and remove customers.
    TenantsWrite,
    ReportsRead,
    AuditRead,
    /// Gateway-wide: the effective configuration, health and the audit chain.
    PlatformRead,
    PlatformWrite,
}

impl Permission {
    /// Changes something other than the caller's own account.
    pub fn writes(self) -> bool {
        matches!(
            self,
            Self::MessagesRemove
                | Self::QuarantineAct
                | Self::PoliciesWrite
                | Self::DomainsWrite
                | Self::UsersWrite
                | Self::TenantSettings
                | Self::TenantsWrite
                | Self::PlatformWrite
        )
    }
}

pub fn allows(role: Role, permission: Permission) -> bool {
    use Permission::*;
    if permission == OwnAccount {
        return true;
    }
    match role {
        Role::PlatformAdmin => true,
        Role::MspAdmin => !matches!(permission, PlatformRead | PlatformWrite),
        Role::TenantAdmin => !matches!(permission, PlatformRead | PlatformWrite | TenantsWrite),
        Role::Auditor => !permission.writes() && permission != PlatformRead,
        Role::EndUser => matches!(permission, QuarantineRead | QuarantineAct),
    }
}

/// Roles in words, for the UI.
pub fn label(role: Role) -> &'static str {
    match role {
        Role::PlatformAdmin => "Platform administrator",
        Role::MspAdmin => "MSP administrator",
        Role::TenantAdmin => "Tenant administrator",
        Role::Auditor => "Auditor (read only)",
        Role::EndUser => "End user",
    }
}

pub fn parse_role(text: &str) -> Option<Role> {
    [
        Role::PlatformAdmin,
        Role::MspAdmin,
        Role::TenantAdmin,
        Role::Auditor,
        Role::EndUser,
    ]
    .into_iter()
    .find(|role| role.as_str() == text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auditors_change_nothing_and_end_users_see_only_quarantine() {
        use Permission::*;
        let all = [
            OwnAccount,
            MessagesRead,
            MessagesRemove,
            QuarantineRead,
            QuarantineAct,
            PoliciesRead,
            PoliciesWrite,
            DomainsRead,
            DomainsWrite,
            UsersRead,
            UsersWrite,
            TenantsRead,
            TenantSettings,
            TenantsWrite,
            ReportsRead,
            AuditRead,
            PlatformRead,
            PlatformWrite,
        ];
        for permission in all {
            assert!(allows(Role::PlatformAdmin, permission));
            assert!(
                !(permission.writes() && allows(Role::Auditor, permission)),
                "{permission:?}"
            );
        }
        let end_user: Vec<_> = all
            .into_iter()
            .filter(|p| allows(Role::EndUser, *p))
            .collect();
        assert_eq!(end_user, [OwnAccount, QuarantineRead, QuarantineAct]);
        assert!(!allows(Role::TenantAdmin, TenantsWrite));
        assert!(!allows(Role::MspAdmin, PlatformRead));
    }
}
