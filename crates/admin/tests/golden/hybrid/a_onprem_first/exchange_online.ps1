# Currawong checks for Exchange Online (hybrid topology A).
# Run in Exchange Online PowerShell (Connect-ExchangeOnline). It changes
# nothing: Currawong does not deliver to Exchange Online in this topology, the
# on-premises servers do, over the connectors the Hybrid Configuration Wizard
# made.
$hybrid = @(Get-OutboundConnector | Where-Object { $_.ConnectorType -eq "OnPremises" -and $_.Enabled })
if ($hybrid.Count -eq 0) {
    Write-Warning "No enabled outbound connector to the on-premises servers. Run the Hybrid Configuration Wizard first."
}
foreach ($connector in $hybrid) {
    if ($connector.RouteAllMessagesViaOnPremises) {
        Write-Warning "$($connector.Name): RouteAllMessagesViaOnPremises is on. This is centralised mail transport: use topology C."
    }
    if (@($connector.SmartHosts | ForEach-Object { "$_" }) -contains "gw.currawong.example") {
        Write-Warning "$($connector.Name): the smart host is Currawong. It must be the on-premises servers, or mail will loop."
    }
}
$hybrid | Format-List Name, SmartHosts, RecipientDomains, RouteAllMessagesViaOnPremises
