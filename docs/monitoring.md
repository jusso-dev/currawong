# Monitoring and shutdown

`metrics.listen` (default `127.0.0.1:9090`) serves three paths. None needs a login, so keep the listener on loopback or a management network.

| Path | Answer |
| --- | --- |
| `/healthz` | 200 while the process runs |
| `/readyz` | 200 when mail can be accepted, otherwise 503 with the names of the failed checks. The reasons are in the log, not in the answer |
| `/metrics` | Prometheus text format |

## Metrics

Metrics never carry an address, a subject or message content. The Exchange and feed metrics do name the servers, tenants and feeds from your configuration.

| Metric | Meaning |
| --- | --- |
| `currawong_smtp_connections_total` | SMTP connections accepted |
| `currawong_smtp_active_connections` | SMTP connections open now, across all listeners |
| `currawong_messages_accepted_total` | Messages accepted after DATA |
| `currawong_messages_rejected_total` | Refusals during the SMTP session |
| `currawong_messages_verdict_total{verdict}` | Evaluations by verdict: `deliver`, `quarantine`, `reject`, `discard` or `defer`. A deferred message is evaluated again, and counted again |
| `currawong_refusals_not_kept_total` | Refusals that are in the log file only, because there were more than the admin UI keeps |
| `currawong_auth_results_total{method,result}` | SPF, DKIM, DMARC and ARC results. DKIM counts each signature, or one `none` when there is no signature |
| `currawong_smtp_logins_total{result}` | SMTP AUTH attempts: `accepted`, `rejected`, `locked` (refused unchecked, after ten failures in 15 minutes from that address or on that username) or `error` (the logins could not be read) |
| `currawong_clamd_signatures_timestamp_seconds` | When clamd's virus signatures were built, in Unix seconds, to within a day. Missing until clamd has answered |
| `currawong_scan_duration_seconds` | Time to evaluate one message |
| `currawong_spool_depth` | Messages waiting in the spool |
| `currawong_spool_oldest_message_age_seconds` | How long the oldest of them has waited |
| `currawong_spool_bad_files` | Files that recovery could not repair and put in `<spool.dir>/bad` for you to look at |
| `currawong_spool_free_bytes` | Room left on the disk that holds the spool. Below `limits.spool_min_free_bytes`, or the largest message if that is more, all mail is put off with a 452 |
| `currawong_delivery_outcomes_total{outcome}` | Changes in a recipient's delivery status: `delivered`, `temp`, `perm`, `bounced` or `recalled` |
| `currawong_delivery_tls_fallback_total{reason}` | Clear-text deliveries ([outbound-tls.md](outbound-tls.md)) |
| `currawong_tls_certificate_expiry_timestamp_seconds` | When the certificate in use expires, in Unix seconds. Missing without TLS |
| `currawong_dnsbl_failures_total{zone}` | DNS blocklist queries that the list refused or did not answer. Mail is accepted without that list |
| `currawong_scan_skipped_total` | Messages relayed on a valid scan stamp ([exchange-hybrid.md](integrations/exchange-hybrid.md)) |
| `currawong_routing_loops_total` | Messages refused because they were looping |
| `currawong_journal_unreadable_total` | Journal reports whose original message could not be read |
| `currawong_events_dropped_total{sink}` | Events that a sink lost ([events.md](events.md)) |
| `currawong_events_refused_total{sink}` | Events that a receiver would not take. They are kept for the next start |
| `currawong_residency_report_failures_total` | Residency reports that could not be written ([residency.md](residency.md)) |
| `currawong_llm_requests_total{outcome}` | Language model calls: `raised`, `unchanged` or `failed` ([llm.md](llm.md)) |
| `currawong_sandbox_*` | See [sandbox.md](sandbox.md) |
| `currawong_feed_*` | See [threat-feeds.md](integrations/threat-feeds.md) |
| `currawong_exchange_*` | See [exchange-onprem.md](integrations/exchange-onprem.md) |

## Refused mail

Mail that is refused during the SMTP session is not in the message log, because the gateway never took it. When somebody asks why a sender's mail did not arrive or came late, look under **Messages**, then **Refused mail**, in the admin UI, or at `/api/v1/refusals`. It has the sender, the recipient, the server and the answer it got, and can be searched by domain. Greylisting shows as a 451. The same refusal on the same day is one row with a count. Rows are kept as long as the message log (`state.message_retention_days`), up to 20,000 for one tenant and 200,000 in all.

A tenant's administrators see what was for their domains. What belongs to no tenant, such as a server that a blocklist or a rate limit turned away before it said who the mail was for, is for platform administrators only.

In a flood not every refusal is kept: at most 20 for one connection, and in an hour 200 different ones from one server, 2,000 for one tenant, 20,000 for all of them and 5,000 for mail of no tenant. The log has a warning when that happens, and `currawong_refusals_not_kept_total` counts what was left out.

The log file has a line for each refused MAIL, RCPT and DATA command too, with the message `mail refused` and the fields `ip`, `helo`, `mail_from`, `first_rcpt` (the first recipient so far), `command` and `reply`, and `connection refused` for a connection turned away before the greeting. It is limited only to 20 for one connection.

## The queue

`currawongd queue list` prints the mail that waits, oldest first: who it is from, how often it was tried, when it is tried next, and for each recipient what their server said last.

```bash
sudo -u currawong currawongd --config /etc/currawong/currawong.toml queue list
```

Mail that waits for a mail server that was down goes by itself once that server takes another message. Otherwise, once the cause is fixed, `queue retry` tries it all again now, and not when its next try is due, which can be an hour away. `--domain example.com.au` takes only mail for that domain, and `--id` only one message. Both commands work while the gateway runs.

## Alerts

Worth an alert:

- `/readyz` answering 503 for more than a few minutes.
- `currawong_spool_depth` rising for longer than your usual peak.
- `currawong_spool_oldest_message_age_seconds` more than two hours above `delivery.max_age_days` in seconds. Mail that cannot be delivered has bounced by then, so something else is holding the message: look for its id in `currawongd queue list` and in the log.
- `currawong_spool_bad_files` above 0. An accepted message may be waiting there.
- `currawong_spool_free_bytes` below twice `limits.spool_min_free_bytes`. Under that limit the gateway takes no mail, and `/readyz` fails.
- A jump in `currawong_auth_results_total{result="temperror"}`, which usually means that DNS is failing. A DMARC `temperror` defers the message.
- A jump in `currawong_smtp_logins_total{result=~"rejected|locked"}`: somebody is guessing passwords, or a device still has an old one. The log has the address of each failure, and [`login_locked`](events.md) events name the login under attack.
- `time() - currawong_clamd_signatures_timestamp_seconds > 7 * 86400`: freshclam has stopped. clamd still answers, from signatures that miss new malware. The gateway logs this once a day as well.
- `currawong_tls_certificate_expiry_timestamp_seconds - time() < 14 * 86400`: the certificate expires within 14 days. ACME renews a 90-day certificate with 30 days left, so this also catches a renewal that keeps failing.
- `currawong_smtp_active_connections` close to `limits.max_connections`. New connections get a 421 at the limit.

Without Prometheus, a platform administrator sees the queue, the disk space, ClamAV, the certificate, the S/MIME certificates of recipients, whether DNS has the DKIM keys it signs with (looked up every hour) and files set aside on the admin UI's **Health** page, and what needs somebody on **Overview**. Tenant and MSP administrators see there what concerns their own domains: mail that stopped, a DKIM key that DNS lost, and S/MIME certificates of their recipients that expire.

## Shutdown

On SIGTERM or Ctrl-C the gateway:

1. Closes the SMTP listeners, so new connections are refused and senders try the next MX. Idle sessions get a 421, and a transaction in progress has 30 seconds to finish. `/readyz` answers `not ready: draining`, while `/healthz` and `/metrics` carry on until the process ends.
2. Gives classification, open portal pages and link clicks another 15 seconds.
3. Sends queued events for up to 10 seconds. The rest are kept for the next start.

That is 55 seconds at most. The systemd unit and the Helm chart both allow 60 before the process is killed, so do not lower `TimeoutStopSec` or `terminationGracePeriodSeconds`. Accepted mail is on disk before the sender gets its 250, so a killed process loses none of it.
