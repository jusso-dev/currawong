# Exchange Server on-premises

Currawong can sit in front of an on-premises Exchange organisation running
Exchange Server 2016, Exchange Server 2019 or Exchange Server Subscription
Edition (SE). Currawong becomes the MX. It relays inbound mail to Exchange
through a dedicated Receive connector, and Exchange sends outbound mail
through a Send connector that uses Currawong as its smart host. If you keep
Edge Transport servers in the DMZ, see [Edge Transport](#edge-transport).

Exchange 2013 and earlier are out of support and are not covered.

For an organisation that also has mailboxes in Exchange Online, see
[exchange-hybrid.md](exchange-hybrid.md). To try Currawong without changing
the MX, see [exchange-journaling.md](exchange-journaling.md).

| Version | Supported | Notes |
| --- | --- | --- |
| Exchange Server 2016 | Yes | Cumulative Update 23 or later recommended. |
| Exchange Server 2019 | Yes | |
| Exchange Server SE | Yes | SE uses the same cmdlets and connector model as 2019. The scripts are identical apart from the version named in their comments. |

```
Internet --25--> Currawong --25, TLS required--> Exchange Mailbox servers ("Currawong Inbound" Receive connector)
Exchange ("Currawong Outbound" Send connector) --25 or 587, TLS required--> Currawong --> Internet
```

## 1. Configure the domain in Currawong

Add the domain to `domains.accept` and give it an `exchange_onprem` route.
New messages are spread over the listed Mailbox servers in turn. If a server
refuses the connection or fails the session (including a failed TLS
handshake), the next one is tried, and every server is tried before a message
is deferred. A server that fails is tried last for the next minute, so an
outage does not slow every message. A host whose name does not resolve is
skipped with a warning in the log. TLS is always required on this route, and the Exchange
certificate must be valid for `tls_cert_name`. The domain is matched without
regard to case or a trailing dot, the same way for the hosts and for the TLS
rule. Host entries and `tls_cert_name` are checked when the configuration
loads, and the route's PEM files are parsed at startup and by
`--check-config` (an unreadable or empty CA file, a bad certificate or key,
or a key that does not match its certificate is an error), so a mistake
stops startup rather than deferring mail.

```toml
[domains]
accept = ["agency.example"]

[[domains.routes]]
domain = "agency.example"
mailbox_platform = "exchange_onprem"
exchange_version = "2019"            # "2016", "2019" or "se"
mailbox_hosts = ["exch01.agency.example", "exch02.agency.example"]
tls_cert_name = "mail.agency.example"
# ca_file = "/etc/currawong/agency-ca.pem"   # internal CA, see Certificates
# tls_pins = ["spki-sha256:..."]             # or pin it, see Certificates
# client_cert = "/etc/currawong/exchange-client.pem"  # opt in: domain secure
# client_key = "/etc/currawong/exchange-client.key"

# Outbound: Currawong treats mail from the Exchange servers' source addresses
# as outbound relay for this tenant (the trusted relay CIDRs).
[[relay.tenants]]
id = "agency"
domains = ["agency.example"]
trusted_cidrs = ["192.0.2.25/32", "192.0.2.26/32"]
```

Mail relayed from those addresses to outside domains is outbound mail: it is
DLP scanned, DKIM signed with the tenant's active key, and delivered by
Currawong. Mail from any other address that is not for an accepted domain is
refused as relaying.

The envelope sender of outbound mail has to be in one of the tenant's domains,
or empty, as it is for bounces and automatic replies. Exchange may redirect a
mailbox to an outside address and keep the original sender. That is refused
with `550 5.7.1 sender domain is not owned by this tenant`, and the gateway's
log says so. Otherwise a compromised server inside could send as anybody.

If the tenant prefers SMTP AUTH (the Send connector authenticates on 587),
create a login for it instead of listing the addresses, and tick "Exchange
signs in to send outbound mail" in the wizard:

```bash
sudo -u currawong currawongd --config /etc/currawong/currawong.toml \
  smtp-login add --tenant agency --username exchange --any-sender
```

The Send connector script asks for that name and password. See
[smtp-logins.md](../smtp-logins.md).

`mailbox_platform = "m365"` and `"google_workspace"` are accepted as labels
only; those routes still deliver to their `next_hop` like a plain smart host.

## 2. Run the onboarding wizard

In the admin UI, open **Domains**, choose the domain, save its mail server, then follow
**Get the connector scripts**.

The wizard renders PowerShell from the tenant's real values: Currawong's host
name and addresses, the domains, the Exchange Mailbox server names and
`limits.max_message_bytes`. It refuses values that are not plain host names,
server names or addresses, so a setting cannot inject PowerShell. It also
refuses duplicate servers or addresses, loopback, multicast or unspecified
gateway addresses, a size above Exchange's 2 GB limit, and lock-down ranges
that cover every address or have host bits set. Each script is run in the
Exchange Management Shell, and each is safe to run again: connectors are only
created if missing, and the first run's backups are kept.

| Script | Run | What it does |
| --- | --- | --- |
| `receive.ps1` | Once; it covers every Mailbox server | Creates "Currawong Inbound" on each server with `-RequireTLS $true`, `-RemoteIPRanges` limited to Currawong's addresses and a message size limit equal to Currawong's. Domain secure: `-Usage Partner`, `-PermissionGroups Partners`, `-AuthMechanism Tls`, `-DomainSecureEnabled $true`. Otherwise: `-Usage Custom -PermissionGroups AnonymousUsers`. |
| `send.ps1` | Once | Creates "Currawong Outbound" with `-SmartHosts` set to Currawong, `-RequireTLS $true`, `-TlsAuthLevel DomainValidation` and `-TlsDomain` set to Currawong's host name, on port 25 (or 587 with `BasicAuthRequireTLS` and `Get-Credential` for SMTP AUTH). |
| `transport.ps1` | Once | On its first run, saves the current `MaxReceiveSize` and `MaxSendSize`, and whether Currawong was already on the domain secure lists, to `currawong-transport-backup.xml` in the admin's profile. Sets both sizes to Currawong's limit and, when domain secure, adds Currawong to `TLSReceiveDomainSecureList` and `TLSSendDomainSecureList` if missing. |
| `rollback.ps1` | Only to back out | Removes both connectors, restores the saved sizes, takes Currawong off the domain secure lists only if the transport script added it, and restores Default Frontend's saved ranges if it was locked down (warning if that backup is missing, for example when run from another account). It deletes the backups it used. |

The Receive connector is domain secure (Partner, mutual TLS) only when the
route sets `client_cert` and `client_key`. This is opt in: the gateway's
`tls.cert` is never used as the client certificate, because a public-CA server
certificate often lacks the client authentication usage Exchange requires.
Currawong presents the route's certificate whenever Exchange asks for one.
Without it the wizard renders the anonymous connector, since a Partner
connector would refuse every delivery:

- **Anonymous Receive connector.** `-Usage Custom -PermissionGroups
  AnonymousUsers` with `-RequireTLS $true`. The remote IP restriction is then
  the key control: keep `-RemoteIPRanges` to Currawong's addresses only.

Option:

- **Lock down Default Frontend** (off unless ticked). Restricts each server's
  `Default Frontend <server>` connector to the internal ranges you enter, so
  internet mail cannot bypass Currawong. Warning: anything outside those
  ranges, including an old MX or another gateway, is refused. List every
  internal sender (applications, devices, other Exchange servers) first. The
  first run saves each connector's current ranges to
  `currawong-frontend-<server>.xml`; the rollback script puts them back.

## 3. Verify and activate

**Check the servers** on the domain's page runs these checks at any time, and activating the
domain runs them again: one failing server stops the activation.

The verify step connects to every server mail for the domain would go to,
exactly as delivery does, and marks the domain active only when all of them
pass. It never sends a message. The same check runs from the command line:

```
currawongd --config /etc/currawong/currawong.toml exchange verify agency.example
```

Each problem has its own message:

| Result | Usual cause |
| --- | --- |
| Could not look up or connect to the server | DNS, a firewall, or the server is down. |
| Connected, but no greeting | `RemoteIPRanges` does not list Currawong's address. |
| STARTTLS not offered | No certificate is assigned to the SMTP service. |
| Certificate expired, for another name, not trusted, or not the pinned one | See [Certificates](#certificates). The message quotes the names on the certificate, or the pin to use. |
| Sender refused | The connector's `PermissionGroups`. |
| `postmaster@` the domain refused | The domain is not an accepted domain in Exchange, or no mailbox has the postmaster address, which every mail domain must have. |

To compare the connectors with what the scripts set:

```powershell
Get-ReceiveConnector "EXCH01\Currawong Inbound" | fl RemoteIPRanges,RequireTLS,PermissionGroups,MaxMessageSize
Get-SendConnector "Currawong Outbound" | fl SmartHosts,RequireTLS,TlsAuthLevel,TlsDomain,Port
Get-TransportConfig | fl MaxReceiveSize,MaxSendSize,TLSReceiveDomainSecureList,TLSSendDomainSecureList
```

Then send a test message in each direction and check the Exchange protocol
log (`-ProtocolLoggingLevel Verbose` is set on the Receive connector) shows
TLS.

### Is any mail going around Currawong?

A day after the MX change, run this in the Exchange Management Shell and paste
the output into the wizard:

```powershell
Get-TransportService | Get-MessageTrackingLog -EventId RECEIVE -Start (Get-Date).AddHours(-24) -ResultSize Unlimited | Where-Object { $_.ConnectorId -notlike '*Currawong*' -and $_.Source -eq 'SMTP' } | Group-Object ClientIp | Select-Object Count,Name | ConvertTo-Csv -NoTypeInformation
```

It lists who delivered to Exchange over SMTP other than through a Currawong
connector. The wizard sorts the addresses into internet hosts that bypass
Currawong, your own private and trusted ranges, and Currawong itself using
the wrong connector. The table that `group ClientIp` prints on its own is read
too, but it cuts long IPv6 addresses short; those lines are shown back to you
and not guessed at. To close a bypass, lock down Default Frontend (above) or
block port 25 from the internet at the firewall.

Check on a server you know that `ClientIp` shows the original sender: if mail
passes through the Front End Transport service first, it may show an Exchange
server's own address.

## 4. Publish DNS

Do this last, once the domain is active: Currawong refuses mail for a domain that is
not. It does not change customer DNS. The wizard shows the records:

```
agency.example. IN MX 10 gw.currawong.example.
agency.example. IN TXT "v=spf1 ip4:203.0.113.10 ip4:203.0.113.11 -all"
```

If the domain already has an SPF record, add Currawong's `ip4:`/`ip6:`
mechanisms to it before its `all` term rather than publishing a second one.

## Health checks

Currawong runs the check above against every Exchange server every five
minutes, unless `exchange.health.enabled` is `false`. **Health** in the admin UI
shows the results. With an Edge route it checks the Edge servers, since those are the
ones it delivers to.

- **Metrics.** `currawong_exchange_probe_ok{host}` is 1 or 0, and
  `currawong_exchange_cert_expiry_days{host}` counts down (negative once
  expired). `currawong_exchange_last_flow_age_seconds{tenant,direction}` is the
  time since mail last flowed.
- **Events.** `exchange_health_changed` is sent to the SIEM when a server starts
  or stops failing, and when its certificate comes within 30 and then 7 days of
  expiry. Nothing is sent while the state stays the same.
- **Mail flow.** When a tenant that has had mail gets none for
  `flow_window_mins` (default 120) of business hours, one event is sent, with
  the host `inbound-flow` or `outbound-flow`, and another when mail returns.
  Business hours are 8 am to 6 pm, Monday to Friday, on the clock in Sydney
  including daylight saving. Public holidays count as working days, so expect
  an alert on them, or raise the window. Set it to 0 to turn this off for
  low-volume sites. A tenant with no mail in the message log yet is not judged.
- **`/readyz`.** A failing server adds `degraded: exchange` to the body and
  `/readyz` still answers 200. One customer's Exchange outage must not take a
  gateway that serves others out of a load balancer, and mail for the failing
  server is held and retried regardless. For a gateway with a single customer,
  `fail_readiness = true` makes it answer 503. The body never names the server:
  the log and metrics do.

## Recipient validation

Without a recipient list, Currawong accepts mail for any address in the domain
and Exchange bounces the unknown ones later. There are two ways to refuse
them at `RCPT TO`. Use the first if you can.

**Import a list.** Run this in the Exchange Management Shell and upload the
file in the wizard:

```powershell
Get-Recipient -ResultSize Unlimited | Select-Object PrimarySmtpAddress,DisplayName,@{Name='EmailAddresses';Expression={$_.EmailAddresses -join ';'}} | Export-Csv -Path currawong-recipients.csv -NoTypeInformation -Encoding UTF8
```

A plain list with one address per line works too, with or without `SMTP:` and
`smtp:` prefixes, in UTF-8 or UTF-16. Each import replaces the last one; a file
with no usable address changes nothing. Addresses in domains the tenant does
not own are left out and counted. Then set `recipients.validate = true`. The
list is a snapshot: import it again when people join, or their mail is refused.

**Ask Exchange (callout).** For domains with no list:

```toml
[exchange.callout]
domains = ["agency.example"]
```

For an address it has not seen, Currawong opens a TLS session to the next hop
under the same rules as delivery, sends `MAIL FROM:<>` and `RCPT TO`, and
hangs up. Only a `550 5.1.1` or `550 5.1.10` answer refuses the address. Any
other answer, a timeout or a server that is down accepts it, so trouble at
Exchange never refuses mail.

- An address that exists is remembered for an hour, and one that does not for
  10 minutes. The second is shorter because a stale refusal bounces mail to a
  mailbox created since, where a stale acceptance only means a later bounce.
- Someone guessing addresses does not reach Exchange at their own speed: at
  most 60 probes a minute and 4 at once go to one domain's servers. Beyond
  that, addresses are accepted unchecked. After every server fails, none is
  asked for a minute.
- **Mailbox servers usually accept every recipient** at `RCPT TO` and check
  only after the message is sent. Currawong tests for this with a made-up
  address and, when it is accepted, logs a warning and gives no opinion for an
  hour. Callout is therefore mostly useful with Edge Transport and recipient
  filtering turned on. Check it there with
  `Get-RecipientFilterConfig | fl Enabled,RecipientValidationEnabled`.
- Exchange delays each refusal by 5 seconds (`TarpitInterval`). The connector
  accepts only Currawong, so
  `Set-ReceiveConnector "Currawong Inbound" -TarpitInterval 00:00:00` is safe
  there and speeds this up.

## Edge Transport

```
Internet --25--> Currawong --25, TLS required--> Edge Transport --EdgeSync connectors--> Mailbox servers
Mailbox servers --> Edge Transport --25, TLS required--> Currawong --> Internet
```

Currawong can sit in front of the Edge servers for inbound mail (preferred),
carry their outbound mail, or both. EdgeSync stays as it is.

```toml
[[domains.routes]]
domain = "agency.example"
mailbox_platform = "exchange_onprem"
exchange_version = "2019"
tls_cert_name = "mail.agency.example"     # the name on the Edge certificate
exchange_edge = { edge_hosts = ["edge01.agency.example", "edge02.agency.example"] }
```

`edge_hosts` replaces `mailbox_hosts` as the next hop, with the same turns,
failover, TLS and pin rules. `mailbox_hosts` may be left out: Currawong neither
delivers to the Mailbox servers nor checks them, as they are behind the Edge.
For outbound mail, put the Edge servers' addresses in the tenant's
`trusted_cidrs`.

| Script | Run | What it does |
| --- | --- | --- |
| `receive.ps1` | On each Edge server | Creates "Currawong Inbound", TLS required, limited to Currawong's addresses. EdgeSync does not copy Receive connectors, so every Edge server needs it. |
| `send.ps1` | On one Mailbox server | Points the EdgeSync Send connector (`EdgeSync - <site> to Internet`) at Currawong over TLS, saves its previous settings first, and starts a synchronisation. |
| `rollback_edge.ps1` | On each Edge server | Removes the Receive connector. |
| `rollback_mailbox.ps1` | On the Mailbox server that ran `send.ps1` | Puts the Send connector's saved settings back and synchronises. |

> **Make the outbound change on the Mailbox side.** EdgeSync owns that Send
> connector and overwrites the copy on the Edge server, so a change made on the
> Edge itself is lost at the next synchronisation.

- The site name is part of the connector's name. The wizard starts with
  `Default-First-Site-Name`; correct it if `Get-SendConnector` shows another.
- `send.ps1` turns `DomainSecureEnabled` off on that connector, because Exchange
  allows it only with DNS routing.
- The Edge servers' own anti-spam agents now see all mail coming from Currawong.
  Add Currawong's addresses with
  `Set-TransportConfig -InternalSMTPServers @{Add="203.0.113.10"}` on a Mailbox
  server, so connection filtering and Sender ID look past them.
- If the organisation's size limits are below Currawong's, run `transport.ps1`
  from the Mailbox scripts as well.

Recipient validation works without access to Active Directory: import a list,
or use callout, which suits an Edge with recipient filtering.

## Certificates

Both directions require TLS and check names, so both sides need certificates
the other trusts.

- **Exchange's certificate, checked by Currawong.** Currawong delivers only
  over STARTTLS and checks that the certificate presented by each Mailbox
  server is valid for `tls_cert_name` and chains to a trusted root. Public CA
  certificates work with the built-in WebPKI roots. For an internal enterprise
  CA, put that CA's certificate (PEM) in `ca_file`; it is trusted in addition
  to the WebPKI roots, for this route only. For a self-signed certificate, or
  when you have no CA file, pin the certificate (below). TLS verification
  cannot be turned off. If a Mailbox server
  does not offer STARTTLS, or its certificate does not verify, the message is
  deferred with the reason and retried, never sent in plaintext. The CA file
  and client certificate are re-read only when one of the files changes, so a
  renewed certificate is picked up without a restart.
- **Pinning.** `tls_pins` lists the certificates to accept, in place of a chain
  to a trusted authority. Nothing else is relaxed: TLS is still required, the
  certificate must still name `tls_cert_name`, and it must be in date. A route
  takes `ca_file` or `tls_pins`, not both. Read the current values with:

  ```
  $ currawongd --config /etc/currawong/currawong.toml exchange pin exch01.agency.example
  exch01.agency.example presents a certificate for mail.agency.example, valid until 2028-02-01.
  Check it with the Exchange administrator before you pin it.
  public key (kept if a renewal reuses the key):
    spki-sha256:5f0c...
  this certificate only:
    cert-sha256:91ab...
  ```

  This reads whatever answers at that address, so confirm the value from the
  server's side the first time, for example with `openssl x509 -noout
  -fingerprint -sha256` on the exported certificate (that is the `cert-sha256`
  value; the colons may stay). To rotate, list the new pin beside the old one,
  restart Currawong, renew the certificate, then drop the old pin. If each
  server has its own certificate, list a pin for each.
- **Currawong's certificate, checked by Exchange.** The Send connector uses
  `-TlsAuthLevel DomainValidation -TlsDomain <Currawong host name>`, so
  Exchange must trust the certificate configured in `tls.cert`. For a domain
  secure Receive connector, Exchange also checks the client certificate
  Currawong presents (the route's `client_cert`): it must name Currawong's
  host name, allow client authentication (the TLS Web Client Authentication
  extended key usage, or none), and chain to a CA the Exchange servers trust.
  Use a public CA, or add your CA to the Exchange servers' Trusted Root
  Certification Authorities.

## Rollback

1. Point the MX records back at the previous host and wait for the old TTL.
2. Run `rollback.ps1` in the Exchange Management Shell, or the two Edge
   rollback scripts.
3. With Edge servers, run `Test-EdgeSynchronization` on the Mailbox server until
   it shows every Edge server up to date. One that is not may still send through
   Currawong.
4. If you added Currawong's addresses to `InternalSMTPServers`, remove them:
   `Set-TransportConfig -InternalSMTPServers @{Remove="203.0.113.10"}`.
5. Remove the `exchange_onprem` route and the tenant's trusted CIDRs from
   Currawong.

## Not verified

Nothing here has been run against a real Exchange server. The scripts are
compared with golden files, parsed by PowerShell, and run against stand-ins for
the Exchange cmdlets that accept only documented parameters. Try them in a lab
first. See `docs/VALIDATION.md`.
