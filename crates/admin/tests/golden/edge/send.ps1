# Currawong outbound path for Exchange Server 2019 with Edge Transport.
# WARNING: run this in the Exchange Management Shell on a Mailbox server, not
# on the Edge. EdgeSync owns this connector and copies it to the subscribed
# Edge servers, so a change made on the Edge itself is overwritten the next
# time it synchronises.
# Outbound mail then goes from the Edge servers to gw.currawong.example over
# TLS, and Exchange checks that Currawong's certificate is valid for that name.
# It is safe to run again: the first run saves the connector's settings for
# the rollback script.
$name = "EdgeSync - Default-First-Site-Name to Internet"
$connector = Get-SendConnector $name -ErrorAction SilentlyContinue
if (-not $connector) {
    throw "$name was not found. List the names with Get-SendConnector, and correct the Active Directory site in the wizard."
}
$backup = Join-Path $env:USERPROFILE "currawong-edgesync-Default-First-Site-Name.xml"
if (-not (Test-Path $backup)) {
    [pscustomobject]@{
        SmartHosts = @($connector.SmartHosts | ForEach-Object { $_.ToString() })
        SmartHostAuthMechanism = "$($connector.SmartHostAuthMechanism)"
        DNSRoutingEnabled = [bool]$connector.DNSRoutingEnabled
        DomainSecureEnabled = [bool]$connector.DomainSecureEnabled
        RequireTLS = [bool]$connector.RequireTLS
        TlsAuthLevel = "$($connector.TlsAuthLevel)"
        TlsDomain = "$($connector.TlsDomain)"
        Port = "$($connector.Port)"
        MaxMessageSize = "$($connector.MaxMessageSize)"
    } | Export-Clixml -Path $backup
}
# Domain secure mail needs DNS routing, so the two are turned off together.
Set-SendConnector $name -SmartHosts gw.currawong.example -SmartHostAuthMechanism None -DNSRoutingEnabled $false -DomainSecureEnabled $false -RequireTLS $true -TlsAuthLevel DomainValidation -TlsDomain gw.currawong.example -Port 25 -MaxMessageSize 50MB
Start-EdgeSynchronization
