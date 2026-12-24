# Exchange hybrid

Currawong in front of an organisation with mailboxes both on its own Exchange
servers and in Exchange Online. Set up the hybrid itself first, with
Microsoft's Hybrid Configuration Wizard; Currawong does not do that. For the
on-premises connectors see [exchange-onprem.md](exchange-onprem.md).

## Which topology

### A: on-premises first

```
                                           +--> on-premises mailboxes
Internet --MX--> Currawong --> Exchange ---|
                               servers     +--hybrid connector--> Exchange Online
```

Currawong delivers everything to the on-premises servers. They pass mail for
cloud mailboxes on, over the connector the Hybrid Configuration Wizard made.
Use it when most mailboxes are still on-premises, or when Currawong has no
list of which mailbox is where.

### B: each recipient to the right half

```
                              +--> Exchange servers --> on-premises mailboxes
Internet --MX--> Currawong ---|
                              +--"From Currawong" connector--> Exchange Online --> cloud mailboxes
```

Currawong looks each recipient up in the recipient directory and delivers to
the half that holds the mailbox. A recipient whose location is not known goes
to the on-premises servers, which route it as in A. The two halves still reach
each other over the hybrid connectors.

### C: centralised mail transport

```
Exchange Online --hybrid connector--> Exchange servers --"Currawong Outbound"--> Currawong --> Internet
Internet --MX--> Currawong --> as A or B
```

Exchange Online sends its outbound mail through the on-premises servers, so
that it leaves the way on-premises mail does: DLP scanned, DKIM signed and
delivered by Currawong.

- The hybrid outbound connector in Exchange Online must stay
  `RouteAllMessagesViaOnPremises $true`. With it off, cloud mailboxes send
  straight to the internet and Currawong does not see that mail.
- The on-premises Send connector from
  [exchange-onprem.md](exchange-onprem.md) ("Currawong Outbound", address
  space `*`) carries the internet-bound mail.
- Currawong never sends mail for the hybrid domain back to Exchange Online
  when that is where it came from. It goes to the on-premises servers instead.

## Configure the route

```toml
[domains]
accept = ["agency.example"]

[[domains.routes]]
domain = "agency.example"
mailbox_platform = "exchange_onprem"
exchange_version = "2019"
mailbox_hosts = ["exch01.agency.example", "exch02.agency.example"]
tls_cert_name = "mail.agency.example"
# Topology B. Leave it out for A.
exchange_online = "agency-example.mail.protection.outlook.com"

[[relay.tenants]]
id = "agency"
domains = ["agency.example"]
# The on-premises servers. Never add Exchange Online's own address ranges:
# every Microsoft 365 customer sends from them.
trusted_cidrs = ["192.0.2.25/32", "192.0.2.26/32"]
```

`exchange_online` is the organisation's MX host name in Microsoft 365. It must
be a host name, because delivery there requires TLS with a certificate that is
valid for it. Without that, mail is deferred and retried, never sent in the
clear.

Where a mailbox is comes from the recipient directory: `location` is
`on_prem`, `cloud` or `auto`. `auto`, an unknown address, a directory entry
that belongs to another tenant and a directory that cannot be read all mean
on-premises.

## Mail that comes back

Exchange can hand a message back to Currawong, for example when a domain is an
internal relay domain and the recipient is not found.

**Not scanned twice.** Mail delivered into the tenant's own domains carries a
header such as:

```
X-Currawong-Scan: gw.currawong.example;01JBX...;1792195200;5f1c...
```

When the message comes back with a stamp that holds, it is relayed on its
first verdict and `currawong_scan_skipped_total` goes up. Since that is a way
past the scanner, all of this has to be true, and otherwise the stamp is
removed and the message is scanned like any other:

- The HMAC verifies. It covers the whole body, exactly, and the From, Sender,
  Reply-To, To, Cc, Subject, Date, Message-ID and MIME header fields. The key
  is derived per tenant from `state.key_path`. Exchange adds trace and `X-MS-*`
  fields and may refold others, which does not matter. A disclaimer or another
  transport rule that changes the body does: the message is scanned again.
- It comes from an address in the tenant's `trusted_cidrs`.
- It is less than 24 hours old. Relaying does not renew it.
- Every recipient is in the tenant's domains, and the message log says the
  first pass delivered it to that same address. If Exchange has pointed it at
  someone else (an alias, a forward, a person outside), it is scanned again.
  So outbound DLP, policy and DKIM signing are never skipped.
- The verdict still stands. If it has changed since, or the copy has been
  removed from the mailbox, the message is scanned again.

Stamps are not put on mail that leaves the organisation, on mail for a tenant
in monitor mode, on mail whose policy requires TLS or DANE, or on S/MIME and
portal copies.

**Loops are cut.** Currawong refuses a message on its fourth pass, or with
more than 50 `Received` fields, with `554 5.4.6 Routing loop detected`. It
logs the loop, exports a `routing_loop` event and counts it in
`currawong_routing_loops_total`. Exchange then sends the non-delivery report.

**Senders outside the organisation.** Normally a trusted server may only send
as the tenant's own domains. The servers of a tenant with an `exchange_online`
route may also pass on mail from other senders, but only to that tenant's own
domains. Such mail is inbound mail. If it has no valid stamp it is scanned,
and SPF is checked against the host the on-premises servers took it from, read
from their `Received` fields.

Known limits:

- The Authentication-Results field from the first pass is removed when the
  message comes back, as any copy under our name is, and is not added again to
  a message relayed on its stamp.
- If delivery of a message relayed on its stamp fails for good, the sender is
  not told: this pass has no SPF or DMARC result to show the sender is real.
  The failure is in the message log.
- Gateways with separate state databases do not honour each other's stamps.
  The message is scanned again.

## PowerShell

`currawong_admin::onboarding::hybrid::render_scripts` renders these from the
organisation's values and refuses values that are not plain names or public
IPv4 addresses.

| Script | Run in | What it does |
| --- | --- | --- |
| `exchange_online.ps1`, topology B | Exchange Online PowerShell | Creates the "From Currawong" inbound connector (Partner, TLS required, limited to Currawong's addresses) and adds those addresses to the IP allow list of the Default connection filter policy. Enables organisation customisation first if the organisation has never been customised. |
| `exchange_online.ps1`, A and C | Exchange Online PowerShell | Checks only. Warns when the hybrid connector is missing, is routed at Currawong, or has `RouteAllMessagesViaOnPremises` the wrong way round for the topology. |
| `exchange_onprem.ps1` | Exchange Management Shell | Checks only. Warns when no Send connector covers the hybrid routing domain, when that connector points at Currawong, and when a domain is not `Authoritative`. |
| `rollback.ps1`, topology B | Exchange Online PowerShell | Removes the connector, and from the allow list only the addresses the setup script added. |

**Warning for B:** the connector covers all sender domains, so Exchange Online
then refuses mail from the internet that does not come through Currawong. A
service that sends straight to Exchange Online needs its own connector first.

**Enhanced Filtering for Connectors.** Behind Currawong, Exchange Online sees
Currawong as the sending host of all inbound mail, so its own SPF and spoof
checks mean little. `Set-InboundConnector "From Currawong" -EFSkipIPs <Currawong
addresses>` makes it look past Currawong to the real sender. The script
explains it, and runs it when the wizard option is ticked.

## Not verified

The scripts are checked against golden files and parsed by PowerShell. They
have not been run against Exchange Online or a lab hybrid. See
`docs/VALIDATION.md`.
