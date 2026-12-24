# Google Workspace

Currawong connects to Google Workspace to remove delivered mail when a verdict
changes, and to read the directory for `recipients.validate` and BEC checks.
What it does and how it reports are the same as for
[Microsoft 365](m365.md#4-how-removal-works). This page covers the setup and the
differences.

Endpoints were checked against Google's documentation on 24 December 2026.
Nothing here has been run against a live Workspace.

## 1. Create the service account

1. In a Google Cloud project, turn on the **Gmail API** and the **Admin SDK
   API**.
2. Create a service account with no project roles, and a JSON key for it.
3. In the Google Admin console, open Security, Access and data control, API
   controls, Domain-wide delegation. Add the service account's client ID with
   these scopes:

```
https://www.googleapis.com/auth/gmail.modify
https://www.googleapis.com/auth/admin.directory.user.readonly
https://www.googleapis.com/auth/admin.directory.group.readonly
```

`gmail.modify` can move mail to the trash and cannot delete it for good.
Domain-wide delegation lets the key's holder act as any user, so protect the
key as you would an administrator's password.

## 2. Configure Currawong

```toml
[[mailboxes.google_workspace]]
tenant = "agency"                       # the relay.tenants id
admin_user = "currawong-admin@agency.example"
service_account_key_file = "/etc/currawong/google-agency.json"
vip_group = "executives@agency.example"   # optional
```

`admin_user` is an administrator who may read users and groups. The service
account acts as that person for the directory, and as each recipient for their
own mailbox. Without `service_account_key_file` the key comes from the sealed
store, under `google_workspace/<tenant>/service_account_key`.

Google's APIs are global, so each base URL needs its own residency override:

```toml
[[residency.overrides]]
url = "https://oauth2.googleapis.com"
reason = "Sign-in for mailbox remediation"
approved_by = "Chief Information Security Officer"

[[residency.overrides]]
url = "https://gmail.googleapis.com"
reason = "Mailbox remediation"
approved_by = "Chief Information Security Officer"

[[residency.overrides]]
url = "https://admin.googleapis.com"
reason = "Directory sync"
approved_by = "Chief Information Security Officer"
```

## 3. Mail flow

In the Admin console, under Apps, Google Workspace, Gmail, Spam, phishing and
malware, add the gateway's addresses as an **Inbound gateway**, with
"Automatically detect external IP" on. Require TLS. Turn on "Reject all mail
not from gateway IPs" only after the MX records point at the gateway and mail
is arriving.

## 4. Differences from Microsoft 365

- Removed messages go to the user's **trash**, whichever `mailboxes.removal`
  is set. Gmail has no hidden folders, so the user can see the message there
  and take it back out. Gmail empties the trash after 30 days.
- A message in spam is found and moved to the trash too.
- Mail to a group is removed from each member's mailbox. If the group keeps a
  conversation history in Google Groups, that copy stays: there is no API to
  remove it.
- The directory lists users with every alias, including those from alias
  domains, and groups. Addresses that exist only through a routing rule or a
  catch-all are not in it. Import them before you turn on
  `recipients.validate`.
