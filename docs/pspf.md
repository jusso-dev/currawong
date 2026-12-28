# PSPF protective markings

Currawong reads the `X-Protective-Marking` header and the `[SEC=...]` subject
marking defined by the Australian Government Email Protective Marking Standard
(EPMS), checks them, and exposes the result to policy.

## Version followed

The parser follows the EPMS header syntax as published for versions 2018.6
and 2024.1 (the `VER=` values in current Microsoft Purview guidance for
Australian Government tenants):

```
X-Protective-Marking: VER=<version>, NS=<namespace>, SEC=<classification>,
  CAVEAT=<type>:<value>, EXPIRES=<date|event>, DOWNTO=<classification>,
  ACCESS=<information management marker>, NOTE=<comment>, ORIGIN=<author email>
```

`VER`, `NS` and `SEC` are required and the fields must appear in that order.
`CAVEAT` and `ACCESS` may repeat. `EXPIRES` and `DOWNTO` go together, and
`DOWNTO` must be lower than `SEC`. Classifications are `UNOFFICIAL`,
`OFFICIAL`, `OFFICIAL:Sensitive`, `PROTECTED`, `SECRET` and `TOP-SECRET`
(case-insensitive; `OFFICIAL: Sensitive`, `OFFICIAL Sensitive` and
`OFFICIAL-Sensitive` are accepted). Information management markers are
`Legal-Privilege`, `Legislative-Secrecy` and `Personal-Privacy`.

The subject form is `[SEC=<classification>(, CAVEAT=...)*(, ACCESS=...)*]`;
the last one in the subject is used.

protectivesecurity.gov.au lists an EPMS 2026 edition. Its text could not be
retrieved while this was written, so differences between 2024.1 and 2026 are
not reflected yet (see `docs/VALIDATION.md`).

## What the gateway does

- The effective classification is the highest level found in the header and
  every `[SEC=...]` subject marking (including any second Subject header and
  the `SEC=` level a broken marking claims), so a lower marking elsewhere can
  never lower enforcement.
- A header section larger than 256 KiB is flagged `pspf.invalid`, while any
  markings within the first 256 KiB are still read so padding cannot hide or
  downgrade a marking.
- `pspf.invalid`: a marking is present but breaks the syntax above, or there
  is more than one `X-Protective-Marking` header.
- `pspf.mismatch`: header and subject (or multiple markings) disagree on the
  classification, caveats or `ACCESS` markers (independent of `ACCESS` or
  `CAVEAT` order).
- `pspf.missing`: no marking at all.
- `pspf.caveat`, `pspf.caveat.<caveat>` (lower case, for example
  `pspf.caveat.sh:cabinet`) and `pspf.access.<marker>` (for example
  `pspf.access.legal-privilege`) for policies on caveats and markers.
- Policy conditions: `{ marking = "PROTECTED" }` (exact), `{ marking_at_least =
  "PROTECTED" }` (that level or higher) and `{ not = { ... } }`.
- The effective classification goes to your SIEM in the `classification` field
  of each verdict ([events.md](events.md)), so a search for PROTECTED mail sent
  outside needs no policy of its own.

## Government pack

`config/policies/government.toml` is the default pack plus:

| Policy | Effect |
| --- | --- |
| `pspf-secret` | Outbound SECRET and TOP-SECRET are rejected. |
| `pspf-protected-external` | Outbound PROTECTED to anything but `*.gov.au` is rejected. Add partner domains as extra `not` conditions. |
| `pspf-protected-tls` | Disabled by default. Outbound PROTECTED is sent only over TLS with a verified certificate. |
| `pspf-invalid`, `pspf-mismatch` | Outbound mail with a broken or inconsistent marking is quarantined in `pspf`. |
| `pspf-required` | Outbound mail with no marking is quarantined in `pspf`. |
| `pspf-default-marking` | Disabled by default. The alternative to `pspf-required`: adds `SEC=OFFICIAL` to unmarked outbound mail. |

Without `pspf-protected-tls`, PROTECTED mail can go out in the clear: delivery
uses TLS when the receiving server offers it ([outbound-tls.md](outbound-tls.md)).
With it, mail to a server that has no verifiable certificate is retried and in
the end returned to its sender, so check the agencies you write to first. Use
`require_dane` in its place where they publish DANE records.

## Strictness

Values outside the classifications above, including legacy markings such as
`CONFIDENTIAL`, `RESTRICTED` and `HIGHLY PROTECTED`, are flagged invalid
rather than mapped. The government pack quarantines invalid markings, so this
fails safe; agencies still sending legacy markings will see them held.
