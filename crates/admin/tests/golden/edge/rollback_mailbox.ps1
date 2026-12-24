# Currawong rollback for Exchange Server 2019 with Edge Transport, part 2 of 2.
# Run this in the Exchange Management Shell on the Mailbox server, and as the
# account, that ran the send script. It puts the EdgeSync connector's saved
# settings back and copies them to the Edge servers.
$name = "EdgeSync - Default-First-Site-Name to Internet"
$backup = Join-Path $env:USERPROFILE "currawong-edgesync-Default-First-Site-Name.xml"
if (Test-Path $backup) {
    $previous = Import-Clixml -Path $backup
    $settings = @{
        SmartHosts = $null
        SmartHostAuthMechanism = $previous.SmartHostAuthMechanism
        DNSRoutingEnabled = $previous.DNSRoutingEnabled
        DomainSecureEnabled = $previous.DomainSecureEnabled
        RequireTLS = $previous.RequireTLS
        TlsAuthLevel = $null
        TlsDomain = $null
        Port = $previous.Port
        # Saved values read like "10 MB (10,485,760 bytes)"; the part before the bracket is enough.
        MaxMessageSize = $previous.MaxMessageSize -replace '\s*\(.*$', ''
    }
    if ($previous.SmartHosts) { $settings.SmartHosts = $previous.SmartHosts }
    if ($previous.TlsAuthLevel) { $settings.TlsAuthLevel = $previous.TlsAuthLevel }
    if ($previous.TlsDomain) { $settings.TlsDomain = $previous.TlsDomain }
    Set-SendConnector $name @settings
    Start-EdgeSynchronization
    Remove-Item -Path $backup
} else {
    Write-Warning "$backup was not found. If outbound mail still goes to Currawong, set SmartHosts, DNSRoutingEnabled and the TLS settings of $name back by hand."
}
