# Currawong monitor mode rollback. Run in the Exchange Management Shell. It
# stops the journal copies first, then removes what the setup script made.
# Mail delivery is not affected.
$contact = "$((Get-MailContact "Currawong Journal" -ErrorAction SilentlyContinue).Identity)"
$current = (Get-MailboxDatabase "DB01").JournalRecipient
if ($current -and "$current" -eq $contact) {
    Set-MailboxDatabase "DB01" -JournalRecipient $null
}
$current = (Get-MailboxDatabase "Mailbox Database 0412").JournalRecipient
if ($current -and "$current" -eq $contact) {
    Set-MailboxDatabase "Mailbox Database 0412" -JournalRecipient $null
}
if (Get-SendConnector "Currawong Journal" -ErrorAction SilentlyContinue) {
    Remove-SendConnector "Currawong Journal" -Confirm:$false
}
if (Get-RemoteDomain "Currawong Journal" -ErrorAction SilentlyContinue) {
    Remove-RemoteDomain "Currawong Journal" -Confirm:$false
}
if (Get-MailContact "Currawong Journal" -ErrorAction SilentlyContinue) {
    Remove-MailContact "Currawong Journal" -Confirm:$false
}
# Only if the setup script set it, and nobody has changed it since.
$saved = Join-Path $env:USERPROFILE "currawong-journal-ndr.xml"
if (Test-Path $saved) {
    if ("$((Get-TransportConfig).JournalingReportNdrTo)" -eq (Import-Clixml -Path $saved)) {
        Set-TransportConfig -JournalingReportNdrTo "<>"
    }
    Remove-Item -Path $saved
}
