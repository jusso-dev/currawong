# Currawong removal of delivered mail for Exchange Server 2019.
# Lets the account svc-currawong read, change and send as every mailbox in this
# scope, over Exchange Web Services. Run in the Exchange Management Shell.
# Safe to run again, also with another account, which then takes over.
$filter = "RecipientTypeDetails -eq 'UserMailbox' -or RecipientTypeDetails -eq 'SharedMailbox' -or RecipientTypeDetails -eq 'RoomMailbox' -or RecipientTypeDetails -eq 'EquipmentMailbox'"
if (Get-User "svc-currawong" -ErrorAction SilentlyContinue) {
    if (Get-ManagementScope "Currawong Remediation" -ErrorAction SilentlyContinue) {
        Set-ManagementScope "Currawong Remediation" -RecipientRestrictionFilter $filter
    } else {
        New-ManagementScope -Name "Currawong Remediation" -RecipientRestrictionFilter $filter
    }
    if (Get-ManagementRoleAssignment "Currawong Impersonation" -ErrorAction SilentlyContinue) {
        Remove-ManagementRoleAssignment "Currawong Impersonation" -Confirm:$false
    }
    New-ManagementRoleAssignment -Name "Currawong Impersonation" -Role ApplicationImpersonation -User "svc-currawong" -CustomRecipientWriteScope "Currawong Remediation"
} else {
    Write-Warning "Exchange cannot find the account svc-currawong, so nothing was changed. Check the name. If it is in another domain of the forest, run Set-ADServerSettings -ViewEntireForest `$true and then this again."
}
