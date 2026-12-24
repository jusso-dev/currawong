<#
.SYNOPSIS
Sets up the Exchange Online connectors that put Currawong in front of Microsoft 365.

.DESCRIPTION
Creates or updates two connectors:

  Currawong Inbound   Accepts mail from the gateway's addresses over TLS, with
                      enhanced filtering (-EFSkipIPs), so Exchange Online
                      Protection judges the original sender and not the gateway.
  Currawong Outbound  Sends mail for the internet to the gateway over TLS, with
                      its certificate checked. Created DISABLED: read "Outbound
                      mail" in docs/integrations/m365.md before you turn it on.

Safe to run again: existing connectors are updated, and -LockDown and
-EnableOutbound are only ever turned on by this script, never quietly off.
-Rollback removes both connectors and nothing else. -WhatIf shows the changes.

Needs the ExchangeOnlineManagement module and an Exchange administrator:
    Connect-ExchangeOnline

.PARAMETER GatewayHost
The gateway's public host name, which its TLS certificate must carry.

.PARAMETER GatewayAddress
The IPv4 addresses the gateway delivers from. Single addresses or /24 to /32.

.PARAMETER TestUser
Apply enhanced filtering to these recipients only, to try it out. Run again
without it to apply it to everyone.

.PARAMETER LockDown
Refuse mail that does not come through the gateway. Use this only once the MX
records point at the gateway and mail has been flowing through it.

.PARAMETER EnableOutbound
Turn on the outbound connector.

.PARAMETER Rollback
Remove both connectors. Point the MX records back at Microsoft 365 first.

.EXAMPLE
./setup-connectors.ps1 -GatewayHost gw.agency.example -GatewayAddress 203.0.113.10 -WhatIf

.EXAMPLE
./setup-connectors.ps1 -GatewayHost gw.agency.example -GatewayAddress 203.0.113.10 -LockDown

.EXAMPLE
./setup-connectors.ps1 -Rollback
#>
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Setup')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Setup')]
    [ValidatePattern('^(?=.{4,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$')]
    [string]$GatewayHost,

    [Parameter(Mandatory, ParameterSetName = 'Setup')]
    [ValidateNotNullOrEmpty()]
    [string[]]$GatewayAddress,

    [Parameter(ParameterSetName = 'Setup')]
    [string[]]$TestUser,

    [Parameter(ParameterSetName = 'Setup')]
    [switch]$LockDown,

    [Parameter(ParameterSetName = 'Setup')]
    [switch]$EnableOutbound,

    [Parameter(Mandatory, ParameterSetName = 'Rollback')]
    [switch]$Rollback
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$InboundName = 'Currawong Inbound'
$OutboundName = 'Currawong Outbound'

function Test-GatewayAddress([string]$Text) {
    # Connectors take IPv4 only, and ranges no wider than /24.
    $address, $prefix = $Text -split '/', 2
    $parsed = $null
    if ($address -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or
        -not [System.Net.IPAddress]::TryParse($address, [ref]$parsed)) {
        return $false
    }
    $first = [int]($address -split '\.')[0]
    if ($first -in 0, 10, 127 -or $first -ge 224) {
        return $false
    }
    return $null -eq $prefix -or ($prefix -match '^\d{2}$' -and [int]$prefix -in 24..32)
}

function Find-Connector([scriptblock]$List, [string]$Name) {
    # Listing and matching, so a failed call is an error and not "not found".
    @(& $List | Where-Object { $_.Name -eq $Name }) | Select-Object -First 1
}

if (-not (Get-Command Get-InboundConnector -ErrorAction SilentlyContinue)) {
    throw 'Run Connect-ExchangeOnline first, as an Exchange administrator.'
}

$inbound = Find-Connector { Get-InboundConnector } $InboundName
$outbound = Find-Connector { Get-OutboundConnector } $OutboundName

if ($Rollback) {
    # Outbound first: mail goes straight out again while inbound still works.
    if ($outbound -and $PSCmdlet.ShouldProcess($OutboundName, 'Remove outbound connector')) {
        Remove-OutboundConnector -Identity $OutboundName -Confirm:$false
    }
    if ($inbound -and $PSCmdlet.ShouldProcess($InboundName, 'Remove inbound connector')) {
        Remove-InboundConnector -Identity $InboundName -Confirm:$false
    }
    Write-Output 'Currawong connectors removed. No other connector was changed.'
    return
}

foreach ($entry in $GatewayAddress) {
    if (-not (Test-GatewayAddress $entry)) {
        throw "'$entry' is not a public IPv4 address or a /24 to /32 range."
    }
}

$inboundSettings = @{
    SenderDomains     = '*'
    SenderIPAddresses = $GatewayAddress
    RequireTls        = $true
    Enabled           = $true
}
if ($LockDown) {
    $inboundSettings.RestrictDomainsToIPAddresses = $true
}
if ($inbound) {
    if ($PSCmdlet.ShouldProcess($InboundName, 'Update inbound connector')) {
        Set-InboundConnector -Identity $InboundName @inboundSettings
    }
} elseif ($PSCmdlet.ShouldProcess($InboundName, 'Create inbound connector')) {
    New-InboundConnector -Name $InboundName -ConnectorType Partner @inboundSettings | Out-Null
}

# Enhanced filtering: skip the gateway's own addresses to find the real sender.
if ($PSCmdlet.ShouldProcess($InboundName, 'Set enhanced filtering')) {
    Set-InboundConnector -Identity $InboundName -EFSkipLastIP $false -EFSkipIPs $GatewayAddress -EFUsers $TestUser
}

$outboundSettings = @{
    RecipientDomains = '*'
    UseMXRecord      = $false
    SmartHosts       = $GatewayHost
    TlsSettings      = 'DomainValidation'
    TlsDomain        = $GatewayHost
}
if ($EnableOutbound) {
    $outboundSettings.Enabled = $true
}
if ($outbound) {
    if ($PSCmdlet.ShouldProcess($OutboundName, 'Update outbound connector')) {
        Set-OutboundConnector -Identity $OutboundName @outboundSettings
    }
} else {
    if (-not $EnableOutbound) {
        $outboundSettings.Enabled = $false
    }
    if ($PSCmdlet.ShouldProcess($OutboundName, 'Create outbound connector')) {
        New-OutboundConnector -Name $OutboundName -ConnectorType Partner @outboundSettings | Out-Null
    }
}

if (-not $WhatIfPreference) {
    Get-InboundConnector -Identity $InboundName |
        Format-List Name, Enabled, SenderIPAddresses, RequireTls, RestrictDomainsToIPAddresses, EFSkipIPs, EFUsers
    Get-OutboundConnector -Identity $OutboundName |
        Format-List Name, Enabled, SmartHosts, TlsSettings, TlsDomain
}
