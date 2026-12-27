# Events: `currawong.event.v1`

The gateway emits one event for every verdict it applies, and the schema also covers URL clicks, quarantine releases, admin actions and verdict changes. Events are exported to syslog, signed webhooks and Wedgetail by `crates/integrations` (`currawong_integrations::export`).

## Schema

Every event is a JSON object with these common fields and a `type` tag.

| Field | Type | Meaning |
| --- | --- | --- |
| `schema` | string | Always `currawong.event.v1` |
| `id` | string | ULID, unique per event. Sorts by time |
| `time` | string | RFC 3339, UTC |
| `tenant_id` | string, optional | Tenant that owns the message or action |
| `type` | string | One of the types below |

| `type` | Fields |
| --- | --- |
| `message_verdict` | `message_id`, `direction` (`inbound` or `outbound`), `mail_from`, `rcpt_to` (array), `verdict` (`deliver`, `quarantine`, `reject`, `discard` or `defer`), `reason` (optional), `monitor` (boolean, present only when `true`; see below), `classification` (the highest protective marking in the header or subject, such as `PROTECTED` or `OFFICIAL:Sensitive`; absent on unmarked mail) |
| `url_click` | `message_id`, `recipient` (the copy's recipients, comma separated; empty when there were too many), `url`, `action` (`allowed`, `warned` or `blocked`) |
| `quarantine_release` | `message_id`, `released_by`, `rcpt_to` (array) |
| `admin_action` | `actor`, `action`, `target` |
| `verdict_changed` | `message_id`, `from`, `to`, `changed_by` |
| `message_remediated` | `message_id`, `mail_from`, `recipient`, `provider` (`m365`, `google_workspace` or `exchange_ews`; `none` when the job failed before one was chosen), `outcome` (`removed`, `not_found` or `failed`), `requested_by`, `reason` (optional) |
| `routing_loop` | `mail_from`, `rcpt_to` (array), `remote_ip`, `own_hops`, `total_hops` |
| `exchange_health_changed` | `host` (the server as configured, or `inbound-flow` or `outbound-flow` when a tenant's mail stops), `healthy` (boolean; false also when the certificate expires within 30 or 7 days), `detail` |
| `login_locked` | `scope` (`address` or `username`), `remote_ip`, `username` (only for `username`), `failures` |

Example:

```json
{"schema":"currawong.event.v1","id":"01JA0000000000000000000001","time":"2026-10-17T00:00:00Z","tenant_id":"tenant-a","type":"message_verdict","message_id":"01JA00000000000000000000M1","direction":"inbound","mail_from":"billing@example.net","rcpt_to":["ap@example.com.au"],"verdict":"quarantine","reason":"malware"}
```

`"monitor": true` marks a verdict that was recorded and not applied: the tenant is in monitor mode, or the message is an Exchange journal copy (`docs/integrations/exchange-journaling.md`). `verdict` is then what would have happened. Monitored mail was delivered, so do not count it as blocked. A journal report that could not be read has the verdict `unreadable`, which only occurs with `monitor`.

New fields may be added to v1. Consumers must ignore fields they do not know. Removing or renaming a field needs `currawong.event.v2`.

## Severity

CEF severity (0 to 10) is the base. Syslog and OCSF severities are derived from it.

| Event | CEF | Syslog | OCSF `severity_id` |
| --- | --- | --- | --- |
| verdict `deliver` | 1 | 6 informational | 1 |
| verdict `defer` | 3 | 6 informational | 2 |
| verdict `discard` | 5 | 5 notice | 3 |
| verdict `quarantine` | 7 | 4 warning | 4 |
| verdict `reject` | 8 | 4 warning | 4 |
| monitored verdicts | as the verdict; `unreadable` 5 | as the verdict; 5 notice | as the verdict; 3 |
| `url_click` blocked / allowed | 7 / 3 | 4 / 6 | 4 / 2 |
| `quarantine_release`, `verdict_changed` | 5 | 5 notice | 3 |
| `admin_action` | 3 | 6 informational | 2 |
| `message_remediated` failed / otherwise | 8 / 5 | 4 / 5 | 4 / 3 |
| `routing_loop` | 7 | 4 warning | 4 |
| `exchange_health_changed` unhealthy / healthy | 8 / 3 | 4 / 6 | 4 / 2 |
| `login_locked` username / address | 7 / 5 | 4 / 5 | 4 / 3 |

## CEF

`CEF:0|Currawong|Currawong Gateway|<version>|<type>|<name>|<severity>|<extension>`

Header fields escape `\` and `|`, and line breaks become spaces. Extension values escape `\` and `=`, and encode line breaks as `\n` and `\r`. Golden files for every event type are in `testdata/cef/`.

| Event field | CEF key |
| --- | --- |
| `time` | `rt` (milliseconds since the epoch) |
| `id` | `externalId` |
| `tenant_id` | `cs1` (`cs1Label=tenant`) |
| `message_id` | `cs2` (`cs2Label=messageId`) |
| `verdict`, `action`, `to` | `act` (`release` for a quarantine release) |
| `verdict` with `monitor` | `act=monitor`, and the verdict in `cs5` (`cs5Label=wouldBeVerdict`) |
| `mail_from`, `released_by`, `actor`, `changed_by` | `suser` |
| `rcpt_to` (comma separated), `recipient` | `duser` |
| `direction` | `deviceDirection` (0 inbound, 1 outbound) |
| `reason` | `reason` |
| `classification` | `cs6` (`cs6Label=classification`) |
| `url` | `request` |
| `target` | `cs3` (`cs3Label=target`) |
| `from` (previous verdict) | `cs4` (`cs4Label=previousVerdict`) |
| `provider` | `cs3` (`cs3Label=provider`) |
| `outcome`, `healthy` | `outcome` |
| `remote_ip` | `src` |
| `host` | `dhost` |
| `requested_by` | `cs5` (`cs5Label=requestedBy`) |
| `own_hops`, `total_hops` | `cn1` (`cn1Label=ownHops`), `cn2` (`cn2Label=totalHops`) |
| `username`, `scope`, `failures` | `duser`, `cs3` (`cs3Label=scope`), `cn1` (`cn1Label=failures`), with `act=lock` |

## Syslog

RFC 5424 over TCP or TLS (TLS is the default), with octet-counted framing (RFC 6587, RFC 5425). Facility `local0`, APP-NAME `currawong`, MSGID is the event `type`, no structured data. The MSG is the CEF line by default, or the JSON event with `payload = "json"`.

```
<132>1 2026-10-17T00:00:00.000Z gw1.example.com.au currawong - message_verdict - CEF:0|Currawong|...
```

## Webhook

`POST` with `Content-Type: application/json` and body `{"schema":"currawong.event.v1","events":[...]}`.

- `X-Currawong-Timestamp`: Unix seconds.
- `X-Currawong-Signature`: `v1=` followed by the hex HMAC-SHA256 of `{timestamp}.{body}` with the shared secret.

Receivers recompute the HMAC over the raw body, compare in constant time, and refuse timestamps more than 300 seconds from their clock. `currawong_integrations::export::webhook::verify` does exactly that. Any 2xx response is success. 413 and 422 refuse the batch (see [Delivery and buffering](#delivery-and-buffering)). Anything else is retried.

## Wedgetail

Wedgetail's ingest API could not be checked for this release (see `docs/VALIDATION.md`), so the connector uses the fallback from issue #42: OCSF over HTTPS.

- `POST` to the configured URL, `Authorization: Bearer <token>`, `Content-Type: application/json`.
- Body: a JSON array of OCSF 1.3 events. Responses are read as for the webhook.

| Event | OCSF class | `activity_id` | `disposition_id` |
| --- | --- | --- | --- |
| `message_verdict` | Email Activity (4009) | 3 Scan | deliver 1 Allowed, reject 2 Blocked, quarantine 3 Quarantined, discard 6 Dropped, defer 14 Delayed; 17 Logged for every verdict with `monitor` |
| `verdict_changed` | Email Activity (4009) | 99 Other | from the new verdict |
| `quarantine_release` | Email Activity (4009) | 99 Other | 9 Restored |
| `url_click` | Email URL Activity (4012) | 3 Scan | blocked 2, allowed 1 |
| `admin_action` | API Activity (6003) | 99 Other | 0 |
| `message_remediated` | Email Activity (4009) | 99 Other | removed 5 Deleted, otherwise 0 |
| `routing_loop` | Email Activity (4009) | 2 Receive | 2 Blocked |
| `exchange_health_changed` | API Activity (6003) | 99 Other | 0 |
| `login_locked` | Authentication (3002) | 1 Logon | 2 Blocked |

Common OCSF fields: `category_uid`, `type_uid` (`class_uid * 100 + activity_id`), `time` (milliseconds), `severity_id`, `message` (the event type), `metadata.uid` (event id), `metadata.tenant_uid`, `metadata.product`, `metadata.version`. Email Activity adds `email.uid`, `email.from`, `email.to` and `direction_id` (1 inbound, 2 outbound). The full Currawong event is kept in `unmapped.currawong`, so nothing is lost when a field has no OCSF home.

## Delivery and buffering

Each exporter has its own bounded in-memory queue and worker. Emitting an event never waits: a slow or offline SIEM delays only its own exporter.

1. The event goes on the exporter's queue (`queue_capacity`, default 1024).
2. If the queue is full, it is written to `overflow_dir/<exporter>/<id>.json` (write to `.tmp`, then rename).
3. If the overflow already holds `overflow_max_files` events (default 100,000), the event is dropped and `currawong_events_dropped_total{sink=...}` is incremented.

Workers send batches of up to `batch_size` events, oldest overflow files first. A failed batch is moved to the overflow and retried with exponential backoff from 1 second to 60 seconds. Each failure halves the next batch and each success doubles it again, so a batch that is too big for the receiver gets through in pieces. Delivery is at least once. Ordering is best effort, so use `time` and `id`.

When the receiver answers 413 or 422 to a single event, sending it again cannot help and waiting would hold up every later event. It is logged, counted in `currawong_events_refused_total{sink=...}`, kept as `overflow_dir/<exporter>/<id>.refused` and sent once more on the next start. At most 1,000 are kept per exporter; past that they are dropped and counted as such.

Overflow files are not fsynced. Mail durability comes first, and a power loss can lose buffered events.

## Residency and TLS

Every exporter destination is checked against the residency guard (`docs/residency.md`) when the exporter is built and again before each send. HTTP exporters also check every redirect target, and a refused redirect fails the send. Syslog destinations are checked as `syslog://host:port` or `syslog-tls://host:port`, which is also the form a residency override must use.

HTTP exporters require `https`, ignore proxy environment variables and always verify certificates against the public web roots plus an optional private CA (`ca_file`). There is no setting that disables verification.

## Configuration

The `[events]` section of the main configuration (`crates/core/src/config.rs`, commented example in `config/currawong.example.toml`):

```toml
[events]
queue_capacity = 1024
batch_size = 100
overflow_max_files = 100000
# overflow_dir defaults to <spool.dir>/events

[events.syslog]
address = "siem.corp.example:6514"
tls = true
# ca_file = "/etc/currawong/siem-ca.pem"
payload = "cef"            # or "json"

[events.webhook]
url = "https://10.20.0.5/currawong"
secret_file = "/etc/currawong/webhook.key"

[events.wedgetail]
url = "https://wedgetail.corp.example/api/ingest/ocsf"
token_file = "/etc/currawong/wedgetail.token"
```

`currawongd --check-config` checks the shape of each sink (host and port for syslog, `https` for the webhook and Wedgetail) and runs every destination through the residency guard. A foreign SIEM fails the check. At start-up the daemon builds the sinks and installs the event bus. On shutdown it keeps sending for up to 10 seconds, then writes what is still queued, including a batch whose send it abandons, to the overflow for the next start.

## Emitters

| Event | Emitted by |
| --- | --- |
| `message_verdict` | The scheduler, after each verdict is applied (deliver, quarantine hold, reject, discard, defer). Split messages emit one per recipient group. For monitored mail and journal copies, with `monitor`, after the would-be verdict is recorded |
| `routing_loop` | The SMTP session, when it refuses a message with `554 5.4.6` |
| `exchange_health_changed` | The Exchange health monitor (`exchange.health`), when a server's state or a tenant's mail flow changes |
| `login_locked` | The SMTP listener, when ten failed logins within 15 minutes lock an address (an IPv6 /64 counts as one) or a username. Sent once per lock-out. A username that is not a login is not reported, because it may be a password typed in the wrong place |
| `admin_action` | The admin API and UI, for every change (the action is the one in the audit log, such as `domain.activate`), and the policy store, as `policy.reload` by `policy-store`, when the policy files or database change |
| `verdict_changed` | `currawong_integrations::remediation`, when a sandbox result (`docs/sandbox.md`) changes the verdict on mail that was passed for delivery, or an administrator removes mail. The message may still be queued, so the event does not prove that anyone received it. `changed_by` is `sandbox` or their address. One per tenant |
| `message_remediated` | The same, once per recipient when a removal is finished: `removed`, `not_found` or `failed` |
| `quarantine_release` | The quarantine store, when an administrator or a digest link releases a message |
| `url_click` | The click service, once per verified click: allowed, warned or blocked |
