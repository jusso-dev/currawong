# Runs setup-connectors.ps1 against stand-ins for the Exchange Online cmdlets.
# Offline: pwsh -NoProfile -File scripts/m365/test-connectors.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:connectors = @{ Inbound = @{}; Outbound = @{} }
$script:changes = 0

function Save-Connector([string]$Kind, [string]$Name, [hashtable]$Values, [bool]$New) {
    $all = $script:connectors[$Kind]
    if ($New -eq $all.ContainsKey($Name)) { throw "$Kind $Name exists: $($all.ContainsKey($Name))" }
    if ($New) { $all[$Name] = @{ Name = $Name } }
    foreach ($key in $Values.Keys) { $all[$Name][$key] = $Values[$key] }
    $script:changes++
}
function Read-Connector([string]$Kind, [string]$Identity) {
    foreach ($item in $script:connectors[$Kind].Values) {
        if (-not $Identity -or $item.Name -eq $Identity) { [pscustomobject]$item }
    }
}
function Get-InboundConnector([string]$Identity) { Read-Connector Inbound $Identity }
function Get-OutboundConnector([string]$Identity) { Read-Connector Outbound $Identity }
function New-InboundConnector {
    param($Name, $ConnectorType, $SenderDomains, $SenderIPAddresses, $RequireTls, $Enabled, $RestrictDomainsToIPAddresses)
    Save-Connector Inbound $Name $PSBoundParameters $true
}
function Set-InboundConnector {
    param($Identity, $SenderDomains, $SenderIPAddresses, $RequireTls, $Enabled, $RestrictDomainsToIPAddresses, $EFSkipLastIP, $EFSkipIPs, $EFUsers)
    Save-Connector Inbound $Identity $PSBoundParameters $false
}
function New-OutboundConnector {
    param($Name, $ConnectorType, $RecipientDomains, $UseMXRecord, $SmartHosts, $TlsSettings, $TlsDomain, $Enabled)
    Save-Connector Outbound $Name $PSBoundParameters $true
}
function Set-OutboundConnector {
    param($Identity, $RecipientDomains, $UseMXRecord, $SmartHosts, $TlsSettings, $TlsDomain, $Enabled)
    Save-Connector Outbound $Identity $PSBoundParameters $false
}
function Remove-InboundConnector { param($Identity, [bool]$Confirm) $script:connectors.Inbound.Remove($Identity); $script:changes++ }
function Remove-OutboundConnector { param($Identity, [bool]$Confirm) $script:connectors.Outbound.Remove($Identity); $script:changes++ }

function Assert([bool]$Condition, [string]$What) {
    if (-not $Condition) { throw "FAILED: $What" }
    Write-Output "ok: $What"
}

$setup = Join-Path $PSScriptRoot 'setup-connectors.ps1'
$gateway = @{ GatewayHost = 'gw.agency.example'; GatewayAddress = '203.0.113.10', '203.0.113.11' }
$script:connectors.Inbound['Other'] = @{ Name = 'Other' }

. $setup @gateway -WhatIf | Out-Null
Assert ($script:changes -eq 0) '-WhatIf changes nothing'

. $setup @gateway -TestUser 'sam@agency.example' | Out-Null
$in = $script:connectors.Inbound['Currawong Inbound']
$out = $script:connectors.Outbound['Currawong Outbound']
Assert ($in.RequireTls -and $in.ConnectorType -eq 'Partner') 'inbound needs TLS'
Assert (($in.EFSkipIPs -join ',') -eq '203.0.113.10,203.0.113.11' -and $in.EFSkipLastIP -eq $false) 'enhanced filtering skips the gateway'
Assert (($in.EFUsers -join ',') -eq 'sam@agency.example') 'enhanced filtering can start with one user'
Assert (-not $in.ContainsKey('RestrictDomainsToIPAddresses')) 'mail is not locked down unless asked'
Assert ($out.Enabled -eq $false) 'outbound starts disabled'
Assert ($out.TlsSettings -eq 'DomainValidation' -and $out.TlsDomain -eq 'gw.agency.example') 'outbound checks the certificate'

. $setup @gateway -LockDown -EnableOutbound | Out-Null
. $setup @gateway | Out-Null
Assert ($script:connectors.Inbound.Count -eq 2 -and $script:connectors.Outbound.Count -eq 1) 'running again makes no duplicates'
Assert ($in.RestrictDomainsToIPAddresses -and $out.Enabled) 'running again keeps the lock-down and outbound on'
Assert ($null -eq $in.EFUsers) 'enhanced filtering then covers everyone'

foreach ($bad in '10.0.0.5', '203.0.113.0/8', '2001:db8::1', '203.0.113.300', '203.0.113.10; whoami') {
    $refused = $false
    try { . $setup -GatewayHost 'gw.agency.example' -GatewayAddress $bad | Out-Null } catch { $refused = $true }
    Assert $refused "refuses the address '$bad'"
}

. $setup -Rollback | Out-Null
. $setup -Rollback | Out-Null
Assert ($script:connectors.Outbound.Count -eq 0 -and ($script:connectors.Inbound.Keys -join '') -eq 'Other') 'rollback removes only its own connectors, twice over'
