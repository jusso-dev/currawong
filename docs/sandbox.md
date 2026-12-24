# Attachment sandbox

Currawong can send suspicious attachments to an external sandbox and act on what it finds. Signatures miss documents nobody has seen before; running them does not. The sandbox is yours: Currawong speaks to [CAPE v2](https://github.com/kevoreilly/CAPEv2) and does not include one. It is off by default.

## Set up

1. Run CAPE inside the residency boundary: on your own network, or in an Australian region. The attachments are customer content. The URL is checked by the residency guard at start-up and before every request (`docs/residency.md`).
2. In CAPE, create an API user and token. Set `token_auth_enabled = yes` in `conf/api.conf`, and allow that user to download reports, which Currawong needs to read the score.
3. Raise CAPE's API rate limits. The defaults (two submissions and six reports a minute) are too low for a mail gateway. While CAPE refuses calls for this reason, files wait their turn.
4. Put the token in a file only `currawongd` can read, and configure:

```toml
[sandbox]
enabled = true
url = "https://cape.corp.example"
token_file = "/etc/currawong/cape.token"
mode = "hold"
```

`url` is the root of the web interface, without `/apiv2`. It must be `https`; plain `http` is accepted only for a loopback address. `currawongd --check-config` reports a refused URL and an unreadable token or CA file. It does not contact CAPE.

## Which attachments are sent

Every attachment and archive member whose type is in `file_types` (`office`, `pdf`, `executable`, `script`, `archive`), decided by its first bytes as well as its name. Each distinct file is sent once, by SHA-256.

- Files over `max_file_bytes` (32 MiB) are not sent. The message gets the policy flag `sandbox.skipped`.
- A message with more than `max_files_per_message` (10) such files is handled as if the sandbox gave no result.
- Files another engine already calls malware are not sent.

CAPE receives the file and its name. It is not told who sent or received it.

## Modes

**`hold`** (the default) keeps the message until every result is in. It is deferred with the reason `sandbox_pending`, which does not count towards `scanner.max_scan_deferrals`, and it is not scanned again until a result arrives. If there is no result, because CAPE took longer than `max_wait_secs` (15 minutes), was down or could not run the file, `on_no_result` decides:

- `quarantine` (the default) holds the message in the `scan-failed` queue.
- `deliver` lets it through. This is logged, counted and flagged `sandbox.no_result`, so a policy can add a warning header.

**`async`** delivers now and keeps waiting in the background. If a result is malicious, every message that carried the file gets a new verdict: the message log shows `quarantine`, and a `verdict_changed` event goes to your SIEM with `changed_by` set to `sandbox`. This includes copies made for different recipients and mail released from quarantine in the meantime.

In both modes, mail that went out without a result is still followed up if a malicious one arrives within a day. A message still queued for delivery at that moment (the next hop is down) is not stopped: it is delivered, then reported again for that recipient.

A malicious file is a malware finding like any other, so the built-in floor quarantines the message. CAPE's result counts as malicious when CAPE names a malware family, or when `malscore` is at least `malicious_score` (7, where CAPE itself says "Malicious"). A sample that did not run, or a report without a score, is never read as clean.

A platform policy can exempt mail from waiting with `override_floor = ["sandbox_pending"]`.

## Results are remembered

Results are kept by file hash in the state database, so the same file is not submitted twice. Clean results are reused for `cache_hours` (7 days), malicious ones for 30 days, and a failed analysis is tried again after an hour. Waiting work is in the database too and survives a restart. Files not submitted yet are in `<spool.dir>/sandbox` (mode 0700), at most `max_queue_bytes`; once that is full, held mail keeps waiting and `async` mail is delivered without analysis, with an error in the log.

## Watching it

| Metric | Meaning |
| --- | --- |
| `currawong_sandbox_up` | 1 while CAPE answers, 0 while it does not |
| `currawong_sandbox_errors_total` | Failed calls and files that could not be queued |
| `currawong_sandbox_pending_files` | Files waiting to be submitted or analysed |
| `currawong_sandbox_results_total{result}` | `clean`, `malicious` or `failed` |
| `currawong_sandbox_no_result_total{action}` | Held mail decided without a result: `quarantine` or `deliver` |

Alert on `currawong_sandbox_up == 0`. In `hold` mode with the default `on_no_result`, an outage longer than `max_wait_secs` puts mail with attachments in quarantine. The start and end of an outage are logged once each. `/readyz` does not depend on the sandbox, so an outage does not take the gateway out of service.
