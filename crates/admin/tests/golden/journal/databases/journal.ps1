# Currawong monitor mode: send a journal copy of mail to Currawong.
# Run in the Exchange Management Shell; it is safe to run again. The MX and
# the way mail is delivered do not change. Currawong scans each copy, records
# what it would have done, and never delivers or answers it.
#
# A journal copy is the whole message with every recipient, Bcc included.
# This uses standard journaling, set on each mailbox database.
$ErrorActionPreference = "Stop"

# Where the copies go.
if (-not (Get-MailContact "Currawong Journal" -ErrorAction SilentlyContinue)) {
    New-MailContact -Name "Currawong Journal" -ExternalEmailAddress journal-acme@ingest.currawong.example
}
Set-MailContact "Currawong Journal" -HiddenFromAddressListsEnabled $true
# Plain MIME, not Outlook rich text, which only Exchange can read.
if (-not (Get-RemoteDomain "Currawong Journal" -ErrorAction SilentlyContinue)) {
    New-RemoteDomain -Name "Currawong Journal" -DomainName ingest.currawong.example
}
Set-RemoteDomain "Currawong Journal" -TNEFEnabled $false -AutoReplyEnabled $false

# Only over TLS, and only to a host with a certificate for gw.currawong.example.
if (-not (Get-SendConnector "Currawong Journal" -ErrorAction SilentlyContinue)) {
    New-SendConnector -Name "Currawong Journal" -Usage Custom -AddressSpaces "SMTP:ingest.currawong.example;1" -IsScopedConnector $false -SourceTransportServers EXCH01,EXCH02 -SmartHosts gw.currawong.example -SmartHostAuthMechanism None -DNSRoutingEnabled $false -RequireTLS $true -TlsAuthLevel DomainValidation -TlsDomain gw.currawong.example -Port 25 -MaxMessageSize 50MB
}

# Copies that cannot be delivered go to this mailbox. It is one setting for
# the whole organisation, so an address already there is left alone.
$saved = Join-Path $env:USERPROFILE "currawong-journal-ndr.xml"
$ndr = "$((Get-TransportConfig).JournalingReportNdrTo)"
if ($ndr -eq "" -or $ndr -eq "<>") {
    "admin@acme.example" | Export-Clixml -Path $saved
    Set-TransportConfig -JournalingReportNdrTo admin@acme.example
} elseif ($ndr -ne "admin@acme.example") {
    Write-Warning "JournalingReportNdrTo is already $ndr and was not changed."
}

# Last, so that nothing is journalled before it has somewhere to go.
$contact = "$((Get-MailContact "Currawong Journal").Identity)"
$current = (Get-MailboxDatabase "DB01").JournalRecipient
if (-not $current) {
    Set-MailboxDatabase "DB01" -JournalRecipient "Currawong Journal"
} elseif ("$current" -ne $contact) {
    Write-Warning "DB01 already journals to $current and was not changed. A database has one journal recipient."
}
$current = (Get-MailboxDatabase "Mailbox Database 0412").JournalRecipient
if (-not $current) {
    Set-MailboxDatabase "Mailbox Database 0412" -JournalRecipient "Currawong Journal"
} elseif ("$current" -ne $contact) {
    Write-Warning "Mailbox Database 0412 already journals to $current and was not changed. A database has one journal recipient."
}
