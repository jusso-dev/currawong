# Logins for sending mail out

Mail servers, devices and applications can send mail out through Currawong in two ways:

- From an address in the tenant's `trusted_cidrs`, with no password.
- With a user name and password (SMTP AUTH), on a listener with `role = "submission"`. That is port 587 with STARTTLS, or 465 with TLS from the start. A password is never accepted without TLS.

This page covers the second. The commands work while the gateway runs, and count at once. Run them as the user the gateway runs as.

## Create a login

For a person or a device, use its email address as the user name:

```bash
sudo -u currawong currawongd --config /etc/currawong/currawong.toml \
  smtp-login add --tenant agency --username scanner@agency.example
```

It prints a password, once. The login may send as that address and nothing else. To let it send as other addresses too, add `--send-as office@agency.example`, as often as needed. With `--send-as`, the user name can also be a plain name such as `scanner`.

For a mail server that sends for everyone, such as Exchange:

```bash
sudo -u currawong currawongd --config /etc/currawong/currawong.toml \
  smtp-login add --tenant agency --username exchange --any-sender
```

It may send as any address in the tenant's domains, and send bounces. Policies for named users or groups go by the login, not by the sender, so they do not match the people behind a mail server.

Either way, the domain has to belong to the tenant, in `relay.tenants` or as a verified domain in the admin UI. A tenant in `relay.tenants` that sends only through logins has `trusted_cidrs = []`.

## Change or remove one

| Command | What it does |
| --- | --- |
| `smtp-login list` | Prints the tenant, the user name and what each login may send as. `--tenant` shows one tenant |
| `smtp-login reset --username …` | Prints a new password. The old one stops working |
| `smtp-login remove --username …` | Removes the login |

A connection that has already signed in carries on until it closes. To change what a login may send as, remove it and create it again. Each change is in the audit log, as `command line`.

## Failed logins

Ten failures in 15 minutes from one address (an IPv6 /64 counts as one), or on one user name, lock it for the rest of the 15 minutes. A new password does not lift that. The log has each failure with its address, and a lock-out is sent to your SIEM as [`login_locked`](events.md). `currawong_smtp_logins_total` counts them ([monitoring.md](monitoring.md)).
