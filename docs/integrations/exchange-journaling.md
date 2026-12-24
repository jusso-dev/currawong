# Monitor mode and Exchange journaling

Try Currawong without changing the MX. Exchange sends Currawong a journal copy
of each message; Currawong scans it, records what it would have done, and
stops. It delivers, holds and answers nothing.

```
Internet --MX--> current gateway --> Exchange --> mailboxes      (unchanged)
                                        |
                                        +--journal copy, TLS--> Currawong --> message log, events, trial report
```

## 1. Configure the tenant

```toml
[[relay.tenants]]
id = "acme"
domains = ["acme.example"]
# The Exchange servers. Journal copies are taken from nowhere else.
trusted_cidrs = ["192.0.2.25/32", "192.0.2.26/32"]
mode = "monitor"
journal_address = "journal-acme@ingest.currawong.example"
```

- `journal_address` belongs to one tenant and need not be in
  `domains.accept`. The gateway needs a STARTTLS or implicit TLS listener that
  Exchange can reach, normally port 25.
- Mail to that address is refused with `550 5.7.1` unless it comes from that
  tenant's `trusted_cidrs`, and with `530 5.7.0` without TLS. An SMTP AUTH
  login is not enough. A report must be the only recipient of its transaction
  (`452 4.5.3` otherwise, which makes the sender use another one).
- A journal copy is larger than the message in it. Set
  `limits.max_message_bytes` a few megabytes above Exchange's own limit, or
  the largest messages are missing from the trial.
- If the gateway in front of Exchange has a public address, SPF is checked
  against it rather than the real sender. See "What the verdicts mean".

## 2. Run the PowerShell

`currawong_admin::onboarding::journal::render_scripts` renders `journal.ps1`
and `rollback.ps1` for the Exchange Management Shell from the tenant's values.
`journal.ps1` creates a mail contact for the journal address, a remote domain
that sends plain MIME, a Send connector to Currawong that requires TLS, a
mailbox for copies that cannot be delivered, and then one of:

| Journaling | Licence | What is set |
| --- | --- | --- |
| Premium: a journal rule for all mail | An Exchange Enterprise CAL for each mailbox | `New-JournalRule "Currawong Monitor" -Scope Global` |
| Standard: whole mailbox databases | None extra | `Set-MailboxDatabase -JournalRecipient` for each database |

A database has one journal recipient, and the organisation has one address for
undeliverable journal reports. If either is already set, for example by an
archive, the script leaves it alone and says so.

Exchange Online can journal too, but it sends from addresses every Microsoft
365 customer shares, so Currawong cannot tell whose copies they are and does
not take them. In a hybrid organisation, journal on-premises.

## What the verdicts mean

Each copy goes through the same scan and policies as live mail, for the
sender and recipients in the journal report: To, Cc, Bcc, and people reached
through a group or a forward. Every recipient gets a row in the message log
with `monitor` set and the verdict that would have applied, and a
`message_verdict` event with `"monitor": true` is exported.

- Connection checks (DNS block lists, greylisting, rate limits, reputation)
  look at the sending host as it connects, so they do not run on a copy. Live
  mail would lose more junk than the trial shows.
- SPF is checked against the newest host in the original's `Received` fields
  that is public and not in `trusted_cidrs`. That is the real sender when mail
  came straight to Exchange, or through a gateway with a private address.
- Exchange reports the address in the From or Sender header as the sender.
  Newsletters that use another envelope sender may show an SPF failure they
  would not have live. DKIM is checked as usual.
- Mail from the tenant's own domains counts as outbound, unless Exchange
  marked it as received from outside.
- Links are not rewritten, and nothing is added to DMARC aggregate reports:
  the gateway in front of Exchange already sends those.
- When the scanner is not available a copy waits and is tried again, up to
  `scanner.max_scan_deferrals` times, and is then recorded as `defer`.

`currawong_store::trial_report(state, scope, since, until)` returns the
summary for the trial report page: messages per would-be verdict and
direction, the policies that would have acted, the people most of that mail
was for, and examples that show the sender and subject only. A message
Exchange journalled more than once counts once.

## Copies that cannot be read

A report with no attached message, sender or recipients, or nested past the
parser's limits, is not guessed at. It is logged as an error, counted in
`currawong_journal_unreadable_total`, recorded and exported with the verdict
`unreadable`, and counted in the trial report. The report itself stays in the
spool (`done/`) for an administrator to look at. Exchange is never sent a
bounce.

## Mail that is not a journal copy

`mode = "monitor"` also applies to mail that comes through the gateway for the
tenant, whichever way it flows. It is delivered whatever the verdict,
**malware included**, and as it came: no quarantine, rejection, redirect, link
rewriting, banner or encryption, and no wait when the scanner is down.
Currawong adds only its `Received` and `Authentication-Results` fields, and
signs outbound mail with DKIM if the tenant has a key. The would-be verdict is
recorded and exported as above.

So do not point the MX at Currawong for a tenant in monitor mode unless
something else protects its mailboxes. The daemon logs a warning at start-up
for every tenant in this mode. Mail is always decided per recipient: other
tenants on the same message are protected as usual.

Connection checks and `recipients.validate` run before a message has a tenant
and still apply.

To start enforcing, move the MX, set `mode = "enforce"` and run
`rollback.ps1`. Journal copies are only ever recorded, whatever the mode.

## Residency and retention

- A journal copy is a whole message with every recipient, Bcc included. It is
  personal and possibly protected information, held by whoever runs Currawong
  from the moment it arrives. Agree on that before the trial starts.
- The connection needs TLS and the PowerShell makes Exchange check
  Currawong's certificate. Copies are scanned on the gateway under the same
  residency rules as live mail (`docs/residency.md`).
- Copies are kept in the spool for `quarantine.retention_days` (30 by default)
  and then deleted by a daily pass, unreadable ones too. The pass runs even
  after journaling is turned off, so a finished trial cleans up after itself.
- The message log keeps the sender, recipients, subject and verdict for
  `state.message_retention_days`. It never holds content.
- A copy is recorded under the tenant that sent it and no other, even when it
  names another tenant's mailbox on the same gateway.

## Not verified

The scripts are checked against golden files and parsed by PowerShell, and the
journal report fixture is written from Microsoft's description of the format.
Neither has met a real Exchange server. See `docs/VALIDATION.md`.
