# Currawong checks for the on-premises half of a hybrid organisation.
# Run in the Exchange Management Shell after the connector scripts. It changes
# nothing and warns about the settings that make mail loop.
$routing = "healthau.mail.onmicrosoft.com"
# Mail for cloud mailboxes is addressed to $routing and must take the hybrid
# Send connector, not Currawong's. Exchange picks the most specific address
# space, so the hybrid connector has to name the domain.
$hybrid = @(Get-SendConnector | Where-Object { @($_.AddressSpaces | ForEach-Object { "$_" }) -match [regex]::Escape($routing) })
if ($hybrid.Count -eq 0) {
    Write-Warning "No Send connector covers $routing, so mail for cloud mailboxes would go to Currawong. Run the Hybrid Configuration Wizard again."
}
foreach ($connector in $hybrid) {
    if (@($connector.SmartHosts | ForEach-Object { "$_" }) -contains "mx.gateway.health.example") {
        Write-Warning "$($connector.Name): the smart host is Currawong. It must be Exchange Online, or mail will loop."
    }
}
# A relay domain hands on mail for people it does not know, to Currawong,
# which hands it back.
foreach ($domain in "health.example","clinic.health.example") {
    $accepted = Get-AcceptedDomain | Where-Object { "$($_.DomainName)" -eq $domain }
    if (-not $accepted) {
        Write-Warning "$domain is not an accepted domain."
    } elseif ("$($accepted.DomainType)" -ne "Authoritative") {
        Write-Warning "$domain is $($accepted.DomainType), not Authoritative. Mail for unknown recipients will go round until Currawong refuses it with 5.4.6."
    }
}
$hybrid | Format-List Name, AddressSpaces, SmartHosts, CloudServicesMailEnabled
