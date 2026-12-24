# Currawong rollback for Exchange Online (hybrid topology B).
# Point the MX records back at the previous host first. Then run this in
# Exchange Online PowerShell. It removes the connector, and takes off the
# allow list only the addresses the Currawong script put there.
if (Get-InboundConnector | Where-Object { $_.Name -eq "From Currawong" }) {
    Remove-InboundConnector "From Currawong" -Confirm:$false
}
$saved = Join-Path $HOME "currawong-exchange-online-allowed.xml"
if (Test-Path $saved) {
    $added = @(Import-Clixml -Path $saved)
    Set-HostedConnectionFilterPolicy Default -IPAllowList @{Remove=$added}
    Remove-Item -Path $saved
} else {
    Write-Warning "$saved was not found (run rollback as the account that ran the setup). Check the IP allow list of the Default connection filter policy for 203.0.113.10,203.0.113.11 by hand."
}
