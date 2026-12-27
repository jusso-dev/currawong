# Exchange Server: removing delivered mail

For mailboxes on Exchange Server 2016, 2019 or Subscription Edition, Currawong
removes delivered mail through Exchange Web Services (EWS). What it does and
how it reports are described under [Microsoft 365](m365.md#4-how-removal-works).

## EWS is for on-premises mailboxes only

Microsoft started switching EWS off in Exchange Online on 1 October 2026 and
removes it for good on **1 April 2027**. EWS on Exchange Server is not affected
and stays supported.

Currawong uses EWS for on-premises mailboxes and nothing else. An endpoint on
`outlook.office365.com`, or any other Exchange Online host, stops the daemon
with an error. Cloud mailboxes always go through [Microsoft Graph](m365.md).

Sources, checked on 24 December 2026:
[Deprecation of EWS in Exchange Online](https://learn.microsoft.com/en-us/exchange/clients-and-mobile-in-exchange-online/deprecation-of-ews-exchange-online).

EWS support is a build feature, `ews`. The container image, the Debian package
and the appliance have it. A plain `cargo build` does not contain it, and
refuses a configuration that asks for it.

## 1. Service account

Create an ordinary domain account, for example `svc-currawong`, with a long
random password and no mailbox. It needs one role, over the mailboxes that
people use. The admin UI makes the script for that: open the domain, choose
**Get the connector scripts**, and enter the name under **Account that removes
delivered mail**. The script can be run again, and there is another to undo it.
By hand:

```powershell
New-ManagementScope -Name "Currawong Remediation" -RecipientRestrictionFilter "RecipientTypeDetails -eq 'UserMailbox' -or RecipientTypeDetails -eq 'SharedMailbox' -or RecipientTypeDetails -eq 'RoomMailbox' -or RecipientTypeDetails -eq 'EquipmentMailbox'"
New-ManagementRoleAssignment -Name "Currawong Impersonation" -Role ApplicationImpersonation -User "svc-currawong" -CustomRecipientWriteScope "Currawong Remediation"
```

`ApplicationImpersonation` lets the account act as every mailbox in the scope.
Narrow the filter if some mailboxes must stay out of reach. Removals there are
then recorded as `failed`.

## 2. Authentication

**Basic over TLS is the only method.** It is off by default on the EWS virtual
directory. Turn it on for the server Currawong talks to:

```powershell
Set-WebServicesVirtualDirectory -Identity "EXCH01\EWS (Default Web Site)" -BasicAuthentication $true
```

Limit who can reach that server's `/EWS` path to the gateway's address if you
can. If Extended Protection is required on the directory, test it first.

**NTLM is not supported.** Of the pure-Rust implementations, `sspi` is
maintained but depends on the `rsa` crate, which this project excludes
(RUSTSEC-2023-0071), and `ntlmclient` has had no release since November 2024.
NTLM also signs in a connection and not a request, which a pooled HTTP client
does not guarantee.

## 3. Configure Currawong

```toml
[[mailboxes.exchange_ews]]
tenant = "agency"                        # the relay.tenants id
url = "https://mail.agency.example/EWS/Exchange.asmx"
username = "AGENCY\\svc-currawong"
password_file = "/etc/currawong/ews-agency.secret"
ca_file = "/etc/currawong/agency-ca.pem"  # for an internal CA

[residency]
allowed_names = ["localhost", "mail.agency.example"]
```

Without `password_file` the password comes from the sealed store, under
`exchange_ews/<tenant>/password`. The certificate is always checked. The host
must be in `residency.allowed_names` and resolve to an address in
`residency.allowed_cidrs`, or be an address in those ranges.

## 4. Hybrid

Give the tenant both a `[[mailboxes.exchange_ews]]` and a `[[mailboxes.m365]]`
section. The recipient directory's `location` decides, per recipient:

| Location | Platform |
| --- | --- |
| `cloud` | Microsoft Graph. If Graph fails, the job waits and retries. It never goes to EWS |
| `on_prem` | EWS only |
| `auto` (not known) | EWS first, as mail delivery does. Only when Exchange Server answers that it has no such mailbox is Graph asked |

With only one of the two configured, `auto` uses that one.

Directory sync marks accounts created in the cloud as `cloud`. Graph does not
say where the mailbox of an account synced from Active Directory is, so in a
hybrid tenant those stay `auto`. Set the location with a CSV import to skip the
extra question.

Entra only knows the on-premises accounts that are synced to it. Before you turn
on `recipients.validate` in a hybrid tenant, import the addresses of any
mailbox, group or contact that is not synced, or mail to it is refused.

EWS has no directory listing. For an organisation with no cloud side, import
recipients from a CSV.

## What is searched

Every folder under the top of the mailbox, at any depth, by
`PidTagInternetMessageId`. Archive mailboxes, public folders and items already
in Recoverable Items are not searched. If one folder cannot be searched the job
is retried, and never reported as `not_found`.

Not run against an Exchange Server yet. See `docs/VALIDATION.md`. Test on a lab
server before production.
