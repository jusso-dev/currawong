# Stand-ins for the Exchange Management Shell cmdlets the onboarding scripts
# use. Each declares only parameters Microsoft documents for that cmdlet, so a
# misspelt or misplaced parameter fails, and keeps connectors in memory, so a
# rollback can be compared with the starting state. This is not Exchange: it
# does not show that a server accepts the values.

$global:Receive = @{}
$global:Send = @{}
$global:Transport = [pscustomobject]@{
    MaxReceiveSize = '10 MB (10,485,760 bytes)'
    MaxSendSize = '10 MB (10,485,760 bytes)'
    TLSReceiveDomainSecureList = @('partner.example')
    TLSSendDomainSecureList = @()
}
$global:Synchronised = 0

function Set-Values($object, $bound) {
    foreach ($key in $bound.Keys) {
        if ($key -in 'Identity', 'Confirm', 'ErrorAction') { continue }
        $value = $bound[$key]
        if ($value -is [hashtable]) {
            $list = @($object.$key)
            if ($value['Add']) { $list += $value['Add'] }
            if ($value['Remove']) { $list = @($list | Where-Object { $_ -ne $value['Remove'] }) }
            $value = $list
        }
        if ($object.PSObject.Properties[$key]) { $object.$key = $value }
        else { $object | Add-Member -NotePropertyName $key -NotePropertyValue $value }
    }
}

function Find($table, $identity, $kind) {
    if (-not $table.ContainsKey($identity)) { throw "$kind $identity was not found" }
    $table[$identity]
}

function Get-ReceiveConnector {
    [CmdletBinding()]
    param([Parameter(Position = 0)][string]$Identity, [string]$Server)
    if ($global:Receive.ContainsKey($Identity)) { $global:Receive[$Identity] }
    else { Write-Error "$Identity was not found" }
}

function New-ReceiveConnector {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [string]$Server = $env:COMPUTERNAME,
        [ValidateSet('HubTransport', 'FrontendTransport')][string]$TransportRole,
        [ValidateSet('Client', 'Custom', 'Internal', 'Internet', 'Partner')][string]$Usage,
        [string[]]$Bindings,
        [string[]]$RemoteIPRanges,
        [bool]$RequireTLS,
        [ValidateSet('None', 'Tls', 'Integrated', 'BasicAuth', 'BasicAuthRequireTLS', 'ExchangeServer', 'ExternalAuthoritative')][string[]]$AuthMechanism,
        [ValidateSet('None', 'AnonymousUsers', 'ExchangeUsers', 'ExchangeServers', 'ExchangeLegacyServers', 'Partners', 'Custom')][string[]]$PermissionGroups,
        [ValidatePattern('^\d+(B|KB|MB|GB)$')][string]$MaxMessageSize,
        [bool]$DomainSecureEnabled,
        [string]$TlsDomainCapabilities,
        [ValidateSet('None', 'Verbose')][string]$ProtocolLoggingLevel
    )
    $identity = "$Server\$Name"
    if ($global:Receive.ContainsKey($identity)) { throw "$identity already exists" }
    $global:Receive[$identity] = [pscustomobject]@{}
    Set-Values $global:Receive[$identity] $PSBoundParameters
}

function Set-ReceiveConnector {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Identity,
        [string[]]$Bindings,
        [string[]]$RemoteIPRanges,
        [bool]$RequireTLS,
        [string[]]$AuthMechanism,
        [string[]]$PermissionGroups,
        [ValidatePattern('^\d+(B|KB|MB|GB)$')][string]$MaxMessageSize,
        [bool]$DomainSecureEnabled,
        [string]$TlsDomainCapabilities,
        [ValidateSet('None', 'Verbose')][string]$ProtocolLoggingLevel
    )
    Set-Values (Find $global:Receive $Identity 'Receive connector') $PSBoundParameters
}

function Remove-ReceiveConnector {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory, Position = 0)][string]$Identity)
    $null = Find $global:Receive $Identity 'Receive connector'
    $global:Receive.Remove($Identity)
}

function Get-SendConnector {
    [CmdletBinding()]
    param([Parameter(Position = 0)][string]$Identity)
    if ($global:Send.ContainsKey($Identity)) { $global:Send[$Identity] }
    else { Write-Error "$Identity was not found" }
}

# Rules Microsoft documents for the two settings.
function Assert-SendConnector($connector) {
    if ($connector.SmartHosts -and $connector.DNSRoutingEnabled) {
        throw 'DNSRoutingEnabled must be $false when SmartHosts is set'
    }
    if ($connector.DomainSecureEnabled -and -not $connector.DNSRoutingEnabled) {
        throw 'DomainSecureEnabled needs DNSRoutingEnabled'
    }
    if ($connector.TlsAuthLevel -eq 'DomainValidation' -and -not $connector.TlsDomain) {
        throw 'DomainValidation needs TlsDomain'
    }
}

function New-SendConnector {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string[]]$AddressSpaces,
        [ValidateSet('Custom', 'Internal', 'Internet', 'Partner')][string]$Usage,
        [bool]$IsScopedConnector,
        [string[]]$SourceTransportServers,
        [string[]]$SmartHosts,
        [ValidateSet('None', 'BasicAuth', 'BasicAuthRequireTLS', 'ExchangeServer', 'ExternalAuthoritative')][string]$SmartHostAuthMechanism,
        [pscredential]$AuthenticationCredential,
        [bool]$DNSRoutingEnabled,
        [bool]$DomainSecureEnabled,
        [bool]$RequireTLS,
        [ValidateSet('EncryptionOnly', 'CertificateValidation', 'DomainValidation')][string]$TlsAuthLevel,
        [string]$TlsDomain,
        [int]$Port,
        [ValidatePattern('^(\d+(B|KB|MB|GB)|Unlimited)$')][string]$MaxMessageSize
    )
    if ($global:Send.ContainsKey($Name)) { throw "$Name already exists" }
    $connector = [pscustomobject]@{}
    Set-Values $connector $PSBoundParameters
    Assert-SendConnector $connector
    $global:Send[$Name] = $connector
}

function Set-SendConnector {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Identity,
        [string[]]$AddressSpaces,
        [string[]]$SourceTransportServers,
        [string[]]$SmartHosts,
        [ValidateSet('None', 'BasicAuth', 'BasicAuthRequireTLS', 'ExchangeServer', 'ExternalAuthoritative')][string]$SmartHostAuthMechanism,
        [pscredential]$AuthenticationCredential,
        [bool]$DNSRoutingEnabled,
        [bool]$DomainSecureEnabled,
        [bool]$RequireTLS,
        [AllowNull()][AllowEmptyString()][string]$TlsAuthLevel,
        [string]$TlsDomain,
        [int]$Port,
        [ValidatePattern('^(\d+ ?(B|KB|MB|GB)|Unlimited)$')][string]$MaxMessageSize
    )
    $connector = Find $global:Send $Identity 'Send connector'
    Set-Values $connector $PSBoundParameters
    Assert-SendConnector $connector
}

function Remove-SendConnector {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory, Position = 0)][string]$Identity)
    $null = Find $global:Send $Identity 'Send connector'
    $global:Send.Remove($Identity)
}

function Get-TransportConfig {
    [CmdletBinding()]
    param()
    $global:Transport
}

function Set-TransportConfig {
    [CmdletBinding()]
    param(
        [ValidatePattern('^(\d+ ?(B|KB|MB|GB)|Unlimited)$')][string]$MaxReceiveSize,
        [ValidatePattern('^(\d+ ?(B|KB|MB|GB)|Unlimited)$')][string]$MaxSendSize,
        [object]$TLSReceiveDomainSecureList,
        [object]$TLSSendDomainSecureList
    )
    Set-Values $global:Transport $PSBoundParameters
}

function Start-EdgeSynchronization {
    [CmdletBinding()]
    param([string]$Server, [string[]]$TargetServer, [switch]$ForceFullSync, [switch]$ForceUpdateCookie)
    $global:Synchronised++
}

function Get-TransportService {
    [CmdletBinding()]
    param([Parameter(Position = 0)][string]$Identity)
    [pscustomobject]@{ Name = 'EXCH01' }
}

function Get-MessageTrackingLog {
    [CmdletBinding()]
    param(
        [Parameter(ValueFromPipelineByPropertyName)][Alias('Name')][string]$Server,
        [string]$EventId,
        [datetime]$Start,
        [datetime]$End,
        [string]$ResultSize
    )
    process {
        foreach ($row in @(
                @('EXCH01\Default EXCH01', 'SMTP', '192.0.2.77'),
                @('EXCH01\Default EXCH01', 'SMTP', '192.0.2.77'),
                @('EXCH01\Default EXCH01', 'SMTP', '2001:db8:1234:5678:9abc:def0:1234:5678'),
                @('EXCH01\Default EXCH01', 'STOREDRIVER', '192.0.2.88'),
                @('EXCH01\Currawong Inbound', 'SMTP', '203.0.113.10'))) {
            [pscustomobject]@{ ConnectorId = $row[0]; Source = $row[1]; ClientIp = $row[2] }
        }
    }
}

function Get-Recipient {
    [CmdletBinding()]
    param([Parameter(Position = 0)][string]$Identity, [string]$ResultSize, [string]$Filter)
    [pscustomobject]@{
        PrimarySmtpAddress = 'zoe@agency.example'
        DisplayName = 'Zoë "Zed" Smith; Ops'
        EmailAddresses = @('SMTP:zoe@agency.example', 'smtp:z.smith@agency.example', 'X500:/o=Agency/cn=zoe')
    }
}

function Get-Credential {
    [CmdletBinding()]
    param()
    [pscredential]::new('relay', (ConvertTo-SecureString 'x' -AsPlainText -Force))
}

$global:Scopes = @{}
$global:Roles = @{}

function Get-User {
    [CmdletBinding()]
    param([Parameter(Position = 0)][string]$Identity)
    if ($Identity -like 'svc-*') { [pscustomobject]@{ SamAccountName = $Identity } }
    else { Write-Error "$Identity was not found" }
}

function Get-ManagementScope {
    [CmdletBinding()]
    param([Parameter(Position = 0)][string]$Identity)
    if ($global:Scopes.ContainsKey($Identity)) { $global:Scopes[$Identity] }
    else { Write-Error "$Identity was not found" }
}

function New-ManagementScope {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name, [string]$RecipientRestrictionFilter)
    if ($global:Scopes.ContainsKey($Name)) { throw "$Name already exists" }
    $global:Scopes[$Name] = [pscustomobject]@{}
    Set-Values $global:Scopes[$Name] $PSBoundParameters
}

function Set-ManagementScope {
    [CmdletBinding()]
    param([Parameter(Mandatory, Position = 0)][string]$Identity, [string]$RecipientRestrictionFilter)
    Set-Values (Find $global:Scopes $Identity 'Management scope') $PSBoundParameters
}

# Exchange keeps a scope that a role assignment still uses.
function Remove-ManagementScope {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory, Position = 0)][string]$Identity)
    $null = Find $global:Scopes $Identity 'Management scope'
    if ($global:Roles.Values.CustomRecipientWriteScope -contains $Identity) { throw "$Identity is in use" }
    $global:Scopes.Remove($Identity)
}

function Get-ManagementRoleAssignment {
    [CmdletBinding()]
    param([Parameter(Position = 0)][string]$Identity)
    if ($global:Roles.ContainsKey($Identity)) { $global:Roles[$Identity] }
    else { Write-Error "$Identity was not found" }
}

function New-ManagementRoleAssignment {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Role,
        [Parameter(Mandatory)][string]$User,
        [string]$CustomRecipientWriteScope
    )
    if ($global:Roles.ContainsKey($Name)) { throw "$Name already exists" }
    $null = Find $global:Scopes $CustomRecipientWriteScope 'Management scope'
    $null = Get-User $User -ErrorAction Stop
    $global:Roles[$Name] = [pscustomobject]@{}
    Set-Values $global:Roles[$Name] $PSBoundParameters
}

function Remove-ManagementRoleAssignment {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory, Position = 0)][string]$Identity)
    $null = Find $global:Roles $Identity 'Role assignment'
    $global:Roles.Remove($Identity)
}
