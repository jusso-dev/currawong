# Currawong inbound Receive connector for Exchange Server 2019 Edge Transport.
# Run in the Exchange Management Shell on each Edge Transport server
# (EDGE01,EDGE02): an Edge server keeps its own Receive connectors, and
# EdgeSync does not copy them. It is safe to run again. Only Currawong
# (203.0.113.10,203.0.113.11) may use the connector, over TLS.
$name = "$env:COMPUTERNAME\Currawong Inbound"
if (-not (Get-ReceiveConnector $name -ErrorAction SilentlyContinue)) {
    New-ReceiveConnector -Name "Currawong Inbound" -Usage Custom -Bindings "0.0.0.0:25","[::]:25" -RemoteIPRanges 203.0.113.10,203.0.113.11 -PermissionGroups AnonymousUsers,Partners -AuthMechanism Tls -RequireTLS $true -MaxMessageSize 50MB
}
Set-ReceiveConnector $name -Bindings "0.0.0.0:25","[::]:25" -RequireTLS $true -AuthMechanism Tls -PermissionGroups AnonymousUsers,Partners -RemoteIPRanges 203.0.113.10,203.0.113.11 -MaxMessageSize 50MB -ProtocolLoggingLevel Verbose
