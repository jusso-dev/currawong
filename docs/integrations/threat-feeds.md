# Threat intelligence feeds

Currawong downloads lists of known-bad domains, URLs, addresses and files, and
checks mail against them. It reads:

- **TAXII 2.1 collections** of STIX indicators, such as the ACSC's Cyber Threat
  Intelligence Sharing service (CTIS).
- **Plain lists**, one indicator per line.
- **CSV lists**, one column of a file. The URLhaus dumps are the example below.

Nothing is sent back: publishing to CTIS is not supported.

Feeds are off until you add a `[[feeds]]` entry. Restart `currawongd` after a
change. `currawongd --check-config` checks the settings and reads every file they name.

## What a match does

| Where | Matched against | Result |
| --- | --- | --- |
| Connection from outside | address | Refused with `554 5.7.1` when the confidence is at least `reject_confidence`. Weaker matches go on the scan report. |
| Links in a message | URL, domain (and its subdomains), address | `threat_intel.url`. The default policy pack quarantines to `phishing`. |
| Attachments and archive members | SHA-256 | `threat_intel.attachment`. The default policy pack quarantines to `malware`. |
| A click on a rewritten link | URL, domain, address | Blocked, even when the link was listed after delivery. Needs `[url_rewrite]`. |

Links and attachments come from the parser worker, so those checks need
`scanner.enabled`.

Each match is on the scan report (`threat_intel`) with the feed's name, the kind
of indicator, the indicator and its confidence. Policies can use these signals:

- flags `threat_intel`, `threat_intel.url`, `threat_intel.attachment`,
  `threat_intel.connection` and `threat_intel.feed.<name>`
- score `threat_intel`, the highest confidence that matched (0 to 100)
- count `threat_intel`, the number of matches

For example, to add a header instead of quarantining links that only a feed you
trust less has listed, put this before `threat-intel-url` (priority 21):

```toml
[[policy]]
id = "weak-link-intel"
priority = 15
conditions = [{ flag = "threat_intel.url" }, { score = { name = "threat_intel", below = 60 } }]
actions = [{ add_header = { name = "X-Currawong-Warning", value = "link reported as suspicious" } }, "deliver"]
```

If your gateway keeps its policies in a database (`policy.database`) from before
these two existed, add `threat-intel-attachment` and `threat-intel-url` on the
**Policies** page: see
[Default policies you do not have](../admin.md#default-policies-you-do-not-have).

The refusal a sender sees and the page shown for a blocked click do not say
which feed or indicator matched. Feeds such as CTIS are shared under terms that
restrict who may be told what they list. The log and the scan report have the
details, so treat those as you would the feed.

## ACSC CTIS

CTIS is for ASD Cyber Security Partnership Program partners. Eligibility, terms
and connection details are on the partner portal. Ask there for:

1. The TAXII API root (or the full objects URL) and the id of the collection to read.
2. An account for this gateway. Public integration guides describe a user name and
   password, with access limited to addresses you register.
3. A client certificate, if your connection uses one.

Then:

1. Register the public address the gateway connects from.
2. Put the password in a file only the gateway can read:

   ```bash
   install -m 0600 -o currawong -g currawong /dev/null /etc/currawong/ctis.password
   # then write the password into it with an editor
   ```

3. Add the feed:

   ```toml
   [[feeds]]
   name = "ctis"
   kind = "taxii"
   url = "https://<API root from the partner portal>/"
   collection = "<collection id>"
   username = "<user name>"
   password_file = "/etc/currawong/ctis.password"
   # client_cert = "/etc/currawong/ctis.pem"
   # client_key = "/etc/currawong/ctis.key"
   interval_minutes = 60
   ```

4. Run `currawongd --check-config`, restart, and look for `threat feed imported` in the log.

If the import fails with `401` or `403`, check the credentials and that the
gateway's address is registered.

The first import reads the whole collection. Later ones ask only for what was
added since (`added_after`). Changing the feed's URL, collection, confidence
settings, `lifetime_days` or `max_entries` starts from the beginning again.

This client was tested against a mock TAXII server, not against CTIS. See
`docs/VALIDATION.md`.

## URLhaus and other lists

abuse.ch needs a free key, which goes in the download URL. Keep it in a file and
write `{token}` in the URL, so that the key is not in the configuration or the log:

```toml
[[feeds]]
name = "urlhaus"
kind = "csv"
url = "https://urlhaus-api.abuse.ch/v2/files/exports/{token}/recent.csv"
token_file = "/etc/currawong/urlhaus.key"
column = 3
confidence = 70
interval_minutes = 30
```

Without `{token}` in the URL, `token_file` is sent as a bearer token.

A list may mix domains, `http(s)` URLs, addresses and SHA-256 hashes. Lines
starting with `#`, `;` or `//` are comments. In a plain list, anything after the
first word on a line is ignored. CSV fields may be quoted, but not span lines.

A list is taken as complete each time. An entry the publisher removed stops
matching at the next import.

## Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `name` | | 1 to 40 of `a-z`, `0-9` and `-`. |
| `kind` | `taxii` | `taxii`, `plain` or `csv`. |
| `url` | | The list, a collection's `.../collections/<id>/objects/` URL, or an API root with `collection`. |
| `collection` | | TAXII collection id. |
| `column` | 1 | CSV column of the indicator, from 1. |
| `username`, `password_file` | | HTTP basic authentication. |
| `token_file` | | Bearer token, or the value for `{token}` in `url`. |
| `client_cert`, `client_key` | | PEM client certificate. Can be combined with a password or token. |
| `ca_file` | | PEM bundle for a private CA. Public roots are always trusted. |
| `interval_minutes` | 60 | 5 to 10080. |
| `lifetime_days` | 30 | How long an indicator without its own expiry is used after it was last imported. |
| `confidence` | 50 | For indicators that do not state one. |
| `min_confidence` | 30 | Weaker indicators are not imported. STIX calls 1 to 29 "low". |
| `reject_confidence` | 80 | Connections from an address listed at or above this are refused. |
| `max_entries` | 200000 | Past this, lists keep the first entries and TAXII keeps the newest. |
| `max_download_bytes` | 67108864 | Limit for one response. |

Password, token and certificate files are read again for every import, so
renewed ones need no restart.

With the defaults an address listed without a confidence (50) is not refused at
connection. Raise that feed's `confidence` to 80 or more if you trust it that far.

## What is not imported

Skipped entries are counted by reason in the log and in `currawong_feed_skipped`.

- **`unsupported`**: STIX patterns that need more than one value. Only equality
  on `domain-name:value`, `url:value`, `ipv4-addr:value`, `ipv6-addr:value` and
  `file:hashes.'SHA-256'`, joined by `OR`, is used. A pattern with `AND`,
  `FOLLOWEDBY`, `NOT`, `LIKE`, `IN`, a time window or any other operator is left
  out whole, because half of it would block innocent mail. In an `OR`, parts on
  other properties, such as an MD5, are left out and the rest is used.
- **`own_domain`**: domains and URLs on your own domains, and parents of them.
  The first few are named in the log: a feed that lists you may know something you
  should look into.
- **`refused`**: private and reserved addresses, `localhost` and other local names,
  public suffixes (`com.au`, `github.io`), the hash of an empty file, and very common
  hosts such as `google.com` or `sharepoint.com`. A full URL on a common host
  (`https://docs.google.com/forms/...`) and a customer's own name
  (`bad.sharepoint.com`) are used.
- **`expired`**, **`low_confidence`**, **`malformed`** and **`over_limit`**.

Address ranges are not supported, other than a single address written as `/32` or `/128`.

STIX `valid_from`, `valid_until` and `revoked` are followed. An indicator stops
matching at its expiry time whether or not an import has run.

## When a feed blocks something it should not

- **A link or domain**: add `allow partner.example` to the file in
  `url_rewrite.blocklist`. It wins over every feed, for new mail and for clicks,
  and is read again within seconds. New mail uses it even when `url_rewrite.enabled` is off.
- **A sending address**: add it to `checks.allow_cidrs`.
- **An attachment**: release it from quarantine, or add a policy above
  `threat-intel-attachment`.

## Failures and monitoring

When a download fails, is empty or is not a list, the feed's earlier indicators
stay in use until they expire, the failure is logged and counted, and the import is
tried again within about 15 minutes. Indicators are kept in the state database, so
they are in use from the first connection after a restart.

| Metric | Meaning |
| --- | --- |
| `currawong_feed_indicators{feed}` | Indicators in use. |
| `currawong_feed_last_success_timestamp_seconds{feed}` | Time of the last import that worked. |
| `currawong_feed_failures_total{feed}` | Failed imports. |
| `currawong_feed_skipped{feed,reason}` | Entries the last import left out. |

Alert when the last success is older than a few intervals.

## Security and residency

A feed download sends no message content and no message metadata, only the
request and your credentials, so feeds are not residency content endpoints and
may be overseas. Which feeds you use is not checked by the residency guard or
listed in its report.

A feed decides what mail is blocked, so its server is always verified. Feeds must
use `https` with a valid certificate, and there is no setting to turn that off.
Plain `http` is accepted only for an address inside `residency.allowed_cidrs`, or a
name in `residency.allowed_names` that resolves only to such addresses. Redirects
are followed on the same server only.
