# Currawong rollback for Exchange Server 2019 Edge Transport, part 1 of 2.
# Point the MX records back at the previous host first, or inbound mail will
# queue at senders. Then run this in the Exchange Management Shell on each
# Edge Transport server (EDGE01,EDGE02).
$name = "$env:COMPUTERNAME\Currawong Inbound"
if (Get-ReceiveConnector $name -ErrorAction SilentlyContinue) {
    Remove-ReceiveConnector $name -Confirm:$false
}
