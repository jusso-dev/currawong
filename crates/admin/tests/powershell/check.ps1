# Parse the scripts in $Apply and $Rollback with PowerShell's own parser, then
# run them against stubs.ps1: apply twice, since each says it is safe to run
# again, then roll back and compare with the starting state.
param([Parameter(Mandatory)][string]$Apply, [Parameter(Mandatory)][string]$Rollback)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'stubs.ps1')

foreach ($name in 'EXCH01', 'EXCH02', 'MBX-SYD01', 'EDGE01') {
    $global:Receive["$name\Default Frontend $name"] = [pscustomobject]@{
        RemoteIPRanges = @('0.0.0.0-255.255.255.255')
    }
}
$global:Send['EdgeSync - Default-First-Site-Name to Internet'] = [pscustomobject]@{
    SmartHosts = @()
    SmartHostAuthMechanism = 'None'
    DNSRoutingEnabled = $true
    DomainSecureEnabled = $true
    RequireTLS = $false
    TlsAuthLevel = $null
    TlsDomain = $null
    Port = 25
    MaxMessageSize = '10 MB (10,485,760 bytes)'
}

# Sizes are compared without the byte count Exchange prints after them, and
# an empty list or name is the same as none.
function State {
    $state = [ordered]@{ Transport = $global:Transport }
    foreach ($table in 'Receive', 'Send', 'Scopes', 'Roles') {
        $all = (Get-Variable -Scope Global $table).Value
        foreach ($key in $all.Keys | Sort-Object) { $state["$table $key"] = $all[$key] }
    }
    ($state | ConvertTo-Json -Depth 5) -replace ' \([\d,]+ bytes\)', '' -replace '""|\[\]', 'null'
}

function Assert-Same([string]$want, [string]$got, [string]$what) {
    if ($want -ne $got) {
        $lines = Compare-Object ($want -split "`n") ($got -split "`n") |
            ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }
        throw "${what}:`n$($lines -join "`n")"
    }
}

function Run([string[]]$paths) {
    foreach ($path in $paths) {
        $errors = $null
        $script = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$errors)
        if ($errors) { throw "${path}: $($errors -join '; ')" }
        # PowerShell takes any prefix that is unique among the parameters it
        # knows, and the stubs know fewer than Exchange does.
        $type = [System.Management.Automation.Language.CommandParameterAst]
        foreach ($parameter in $script.FindAll({ $args[0] -is $type }, $true)) {
            $command = $parameter.Parent.GetCommandName()
            if (-not (Get-Command $command).Parameters.ContainsKey($parameter.ParameterName)) {
                throw "${path}: $command has no parameter -$($parameter.ParameterName)"
            }
        }
        & $path
    }
}

$before = State
Run ($Apply -split ',')
$applied = State
if ($applied -eq $before) { throw 'the scripts changed nothing' }
# Someone loosens the connector; a second run puts it right.
foreach ($name in @($global:Receive.Keys) -like '*\Currawong Inbound') {
    $global:Receive[$name].RequireTLS = $false
    $global:Receive[$name].PermissionGroups = @('AnonymousUsers', 'ExchangeServers')
}
# Or another account had the role.
foreach ($role in $global:Roles.Values) { $role.User = 'svc-before' }
Run ($Apply -split ',')
Assert-Same $applied (State) 'a second run left a difference'
Run ($Rollback -split ',')
Assert-Same $before (State) 'rollback left a difference'
'ok'
