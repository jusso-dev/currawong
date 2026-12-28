# Admin UI and API

`currawongd` can serve a web UI and a REST API for message tracking, quarantine, policies, domains, users, tenants, health, reports and the audit log. It is off until you turn it on.

## Turn it on

```toml
[admin]
enabled = true
listen = "10.0.0.5:8443"                         # 127.0.0.1:8443 by default
base_url = "https://admin.example.com.au:8443"   # exactly what people type
```

It serves HTTPS with the gateway's own certificate (`tls.cert`, or ACME), so the name in `base_url` has to be on that certificate. Keep it off the internet: let only your management network or VPN reach the port.

Behind a TLS proxy on the same host, set `tls = false`, keep `listen` on loopback and list the proxy in `trusted_proxies` so that sign-in limits count the real client:

```toml
[admin]
enabled = true
tls = false
listen = "127.0.0.1:8443"
base_url = "https://admin.example.com.au"
trusted_proxies = ["127.0.0.1/32"]
```

Then make the first account, as the user the daemon runs as:

```bash
sudo -u currawong currawongd --config /etc/currawong/currawong.toml \
  admin create-user --email you@example.com.au --name "Your Name"
```

It prints a one-time password. At the first sign-in you scan a QR code with an authenticator app, then choose your own password. If the last administrator is locked out, `admin reset-user --email …` does the same again.

## Single sign-on

```toml
[[admin.oidc]]
id = "entra"
name = "Microsoft"
issuer = "https://login.microsoftonline.com/<your directory id>/v2.0"
client_id = "<application id>"
client_secret_file = "/etc/currawong/entra.secret"
trust_email = true
```

Register `<base_url>/login/sso/entra/callback` as the redirect address with the provider. For Google, the issuer is `https://accounts.google.com` and `trust_email` stays `false`.

- Accounts are never created by signing in. Add the person first; their first sign-in links the account by address, and after that only the provider's own id for them counts.
- `trust_email = true` accepts an address the provider does not mark as verified. Entra ID never marks them. Use it only for a directory your own organisation controls. The shared Microsoft issuers (`common`, `organizations`, `consumers`) are refused.
- A person who signs in this way is not asked for an authenticator code by Currawong. Require one at the provider.

## Roles

| Role | Can do |
| --- | --- |
| Platform administrator | Everything, on every tenant and on the gateway itself |
| MSP administrator | Everything for their own customers, and adding customers |
| Tenant administrator | Everything within one tenant |
| Auditor | Read everything in their tenant, or the whole platform; change nothing |
| End user | Their own quarantined mail, in the queues of `quarantine.user_release_queues` |

Nobody can give out a role they do not hold. Something in a tenant you cannot see is reported as not found.

## Tenants and domains

Tenants in the configuration file (`relay.tenants`) appear in the UI and stay under the file's control. Others are added in the UI and take effect at once, without a restart. A managed service provider (MSP) is a tenant that other tenants belong to.

A domain added in the UI receives nothing until three things are done:

1. **Prove it.** Publish the TXT record shown, `_currawong.<domain>` with the value `currawong-verify=…`.
2. **Say where mail goes.** Microsoft 365, Google Workspace, Exchange Server or another SMTP server. For Exchange and Microsoft 365, the page renders the connector scripts. Set `gateway.addresses` to fill in the gateway's addresses.
3. **Activate it.** Exchange servers are probed first, and one that would not take mail stops the activation. Then change the MX record.

**Check the DNS records** on a domain's page looks up its MX, SPF, DKIM and DMARC records and says what is wrong and what to publish instead. SPF is checked for each address in `gateway.addresses`. The API has the same at `/api/v1/domains/{domain}/records`. It only looks when asked, and changes nothing.

**DKIM signing.** If your mail platform does not sign your mail, let the gateway do it: check the DNS records, choose **Make a signing key**, publish the record shown, then choose **Sign with this key**, which first checks that DNS has it. To change a key, make a new one the same way, and keep the old record until the day the page names. When a domain is removed, or its tenant deleted, its keys sign no more. On the command line it is `currawongd dkim`. `dkim.sign_outbound` has to be on, as it is by default.

An active domain can be moved to new mail servers without an outage: the new Exchange servers are checked first, and if one fails nothing changes. A mail server set by anyone other than a platform administrator may only have public addresses, so a tenant cannot aim deliveries inside your network.

Suspending a tenant refuses its mail and locks its people out. If it is an MSP, that includes its customers.

Deleting a tenant removes its recipients, policies and mailbox secrets at once. Its messages, held mail and audit log stay until their own retention ends, and its id is never given to another tenant.

## Default policies you do not have

A policy database (`policy.database`) is filled from the policy pack once, and an update does not change it: your policies are yours. Policies that the pack has and your database never had are listed on the **Policies** page for platform administrators, and the overview says so. **Try it first** adds one as a dry run, which does nothing. **Add** makes it act at once. **Leave out** takes it off the list for good. The API has them at `/api/v1/policy-pack/new`.

The list goes by name. A database made before this was recorded also lists default policies that you deleted or renamed: leave those out once. A default policy that you have and that is not the same as in the pack is marked on the **Policies** page. Either somebody changed it, or an update changed the pack. A policy that only differs in being on, off or in a dry run is not marked there. The page of a policy shows everything that is different, and can put the default in the editor for you to save, which leaves the policy on, off or in a dry run as it was. The API has the default at `/api/v1/policies/{id}/default`. With a pack file of your own (`policy.pack`), the list and the defaults come from that file.

## Which policy decided

The page of a message, and that of a held message, say why it was held or refused, with the name of the policy that decided and a link to it. The link opens the policy as it is now, which may have changed since. Tenant administrators see when it was a policy of the platform, which they cannot open. There is no link when the policy is gone, when one of the gateway's own protections decided, or when the tenant and the platform both have a policy of that name.

## Trying a policy

A policy with `dry_run = true` does nothing. Its page shows how often it would have acted since the gateway began to try it, and on which messages last, with the verdict they got without it. The Policies page has the count. Mail that another policy or a built-in protection had decided about already is not counted, because the policy would have changed nothing there. Mail of tenants that are only watched is. Any change to the policy, in the UI or in a pack file, starts the count again. When you like what you see, set `dry_run = false`. The API has the same at `/api/v1/policies/{id}/trial`. The latest 1,000 matches are kept, for as long as the message log.

## Removing delivered mail

**Messages → Remove delivered mail** finds messages by sender, recipient, subject or `Message-ID`, shows what it found, and removes them once you give a reason. Copies still waiting for delivery are held in quarantine instead. The result for each mailbox is on the same page. The mailbox platforms are described in [m365.md](integrations/m365.md), [google-workspace.md](integrations/google-workspace.md) and [exchange-remediation.md](integrations/exchange-remediation.md). Their secrets can be entered on the tenant's page: they are sealed in the state database and never shown again.

## Logins for servers and devices

**Users**, then **SMTP logins**, has the logins that mail servers, scanners and applications send mail out with. They cannot sign in to the UI. See [smtp-logins.md](smtp-logins.md).

## S/MIME certificates of recipients

A policy with the action `encrypt` or `encrypt_smime` sends mail as S/MIME to recipients whose certificate the gateway has. **Policies**, then **S/MIME certificates**, has them, with the date each expires. Tenant administrators add those for their own tenant, and mail uses the certificates of the tenant whose policies decide about it: the sender's for mail to the outside, and the recipient's for mail to a domain on this gateway. The API has the same at `/api/v1/certificates`.

Get the certificate from the recipient, as a `.pem`, `.crt` or `.cer` file with an RSA key of 2048 to 8192 bits. The page shows what is in the file before the certificate is used. Compare the fingerprint with the recipient by phone at that point: whoever has the key can read the mail. A certificate that was issued to another address needs your word that it is meant, and one that is only for signing is refused. The gateway does not check who issued a certificate or whether it was revoked. If the recipient tells you that a key was lost or stolen, remove the certificate or replace it.

The gateway can also have certificates that apply to every tenant, as files in `encrypt.smime_certs_dir`, one `<address>.pem` for each recipient. The page does not list them. They are used for a recipient that the tenant has no certificate for, so when a key was stolen, whoever runs the gateway has to delete the file as well. A tenant's own certificate that has expired is not replaced by the file: the mail goes through the portal or is held, as the policy says.

The **Health** page tells platform administrators when a certificate of either kind expires within 30 days, and looks every hour. Tenant and MSP administrators see on **Overview** when one of their own tenants' does.

## Messages held in the secure portal

The page of a message that went out through the portal shows, for each recipient, whether they have opened it. **Withdraw** takes it back from one recipient or all of them: the copy is deleted, and the link says that the sender's organisation has withdrawn the message. Someone who had already opened it may have kept it. This needs the same permission as removing delivered mail, and the audit log has it as `portal.withdraw`. Messages that an earlier version put in the portal are not shown.

A recipient who types five wrong codes in a row locks the message, and the page tells them to send its link back to the sender. Make sure that it is the recipient who asks, then choose **Unlock** on the message's page. They can then ask for a new code from the same link. The audit log has it as `portal.unlock`.

Without the admin UI, or for a message that an earlier version put in the portal, unlock it on the gateway with the link:

```bash
sudo -u currawong currawongd --config /etc/currawong/currawong.toml \
  portal unlock --link "https://secure.example.com.au/portal/..."
```

## API

The API is under `/api/v1`, and its OpenAPI document is at `/api/v1/openapi.json`. Create a token under **Account** and send it as a bearer token:

```bash
curl -H "Authorization: Bearer $TOKEN" "https://admin.example.com.au:8443/api/v1/messages?recipient=sam@example.com.au"
```

A token can do what its owner can, or only read if you chose that. It stops working when it expires, is revoked, or its owner is disabled. `?tenant=` narrows any list to one tenant.

## Audit log

Every change, release and removal is written to an append-only log before it is made; if it cannot be written, the change is refused, and if the change then fails, that is written too. Sign-ins and failed sign-ins are logged too. Each entry carries a keyed hash of the one before, so an edited, removed or reordered entry is found by **Audit log → Check for tampering**, by `GET /api/v1/audit/verify`, or by:

```bash
sudo -u currawong currawongd --config /etc/currawong/currawong.toml admin verify-audit
```

Someone who holds both the database and `state.key_path` can forge the chain, and restoring a complete older copy is not detected. Export events to a SIEM ([events.md](events.md)) to cover both.

## Protections

- Passwords are hashed with Argon2id, and every password account needs an authenticator app. Ten attempts without success lock the address and the account for 15 minutes, and 20 wrong codes in a day lock the account's second step until the next day or a reset.
- Sessions end after `session_idle_minutes` (30) without use and after `session_max_hours` (12) whatever happens. A changed password, role or authenticator ends them at once. A reset by an administrator also ends the account's API tokens.
- Forms are refused unless they come from the UI's own pages with that session's token. The pages allow no inline script, no outside content and no framing.
- Only hashes of session and API tokens are stored. Tokens work on the API only, not on the pages.
- The listener takes 512 connections, 64 from one address, and closes one that sends nothing for 30 seconds.
- A tenant cannot write as another one. SMTP refuses an envelope sender whose domain is not the tenant's. Mail with another tenant's address in the From header, which is what people see, gets the flag `sender.other_tenant`, and the policy `sender-other-tenant` of the default pack holds it. Mail of theirs that is only forwarded passes DMARC and is left alone. If your policies are in a database (`policy.database`), add that policy yourself: see [Default policies you do not have](#default-policies-you-do-not-have).
- What one tenant can do to the others' mail is limited: half of the delivery places (`delivery.max_per_tenant`), 32 servers in a route, and 500 policies, 2,000 conditions and 50,000 group members.
