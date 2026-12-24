# Currawong inbound connector for Exchange Online (hybrid topology B).
# Run in Exchange Online PowerShell (Connect-ExchangeOnline) as an Exchange
# administrator. It is safe to run again.
$ErrorActionPreference = "Stop"
# An organisation that has never been customised refuses the changes below.
# Enabling it can take a while to apply; if the next step fails, wait and run
# this script again.
if ((Get-OrganizationConfig).IsDehydrated) {
    Enable-OrganizationCustomization
}
# WARNING: with this connector Exchange Online takes mail from the internet
# only from 203.0.113.10,203.0.113.11, over TLS. A service that sends straight
# to Exchange Online is refused unless it has its own connector. Mail from
# your on-premises servers uses the hybrid connector and is not affected.
if (-not (Get-InboundConnector | Where-Object { $_.Name -eq "From Currawong" })) {
    New-InboundConnector -Name "From Currawong" -ConnectorType Partner -SenderDomains * -RestrictDomainsToIPAddresses $true -SenderIPAddresses 203.0.113.10,203.0.113.11 -RequireTls $true
}
Set-InboundConnector "From Currawong" -SenderIPAddresses 203.0.113.10,203.0.113.11 -RequireTls $true
# Currawong has already filtered this mail, so its addresses skip the
# connection filter. What is added is saved for the rollback script.
$saved = Join-Path $HOME "currawong-exchange-online-allowed.xml"
$allowed = @((Get-HostedConnectionFilterPolicy Default).IPAllowList | ForEach-Object { "$_" })
$missing = @("203.0.113.10","203.0.113.11" | Where-Object { $allowed -notcontains $_ })
if ($missing.Count -gt 0) {
    $added = @()
    if (Test-Path $saved) { $added = @(Import-Clixml -Path $saved) }
    Set-HostedConnectionFilterPolicy Default -IPAllowList @{Add=$missing}
    $added + $missing | Export-Clixml -Path $saved
}
# Exchange Online now sees Currawong as the sending host of all this mail, so
# its own SPF and spoof checks mean little. To have it look past Currawong to
# the real sender, turn on Enhanced Filtering for Connectors:
#   Set-InboundConnector "From Currawong" -EFSkipIPs 203.0.113.10,203.0.113.11
