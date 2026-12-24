# Language model check for business email compromise

Currawong's own rules score inbound mail for business email compromise (BEC). For mail they already find suspicious, it can ask a language model for a second opinion. This is off by default, and mail filtering does not depend on it.

## Set up

Any server with an OpenAI-compatible chat completions API that supports `response_format` with a JSON schema will do, such as vLLM, Ollama or a gateway in front of Bedrock. Run it on your own network or in an Australian region: the URL is checked by the residency guard at start-up and before every request (`docs/residency.md`).

```toml
[llm]
enabled = true
url = "https://llm.corp.example/v1"
model = "your-model"
api_key_file = "/etc/currawong/llm.key"   # leave out if the server needs none
```

`url` must be `https`; plain `http` is accepted only for a loopback address, for example a local Ollama at `http://127.0.0.1:11434/v1`. `currawongd --check-config` reports a refused URL and an unreadable key or CA file. It does not contact the server.

## When it is asked

Only for inbound mail with a BEC score of at least `min_score` (0.3). It is not asked about mail that is already malware, is being deferred, or has the highest score.

## What is sent

- From, Reply-To and Subject.
- SPF, DKIM and DMARC results, and the names of the BEC rules that matched.
- The first 2,000 characters of the text.

Recipients, attachments and links behind text are not sent. Before anything is cut to length, every DLP detector runs over it, and each possible TFN, Medicare number, ABN, ACN, driver licence or card number is replaced with a marker such as `[tfn removed]`, at any confidence. Any other run of eight or more digits (bank accounts, phone numbers) is replaced with `[number removed]`.

Names, email addresses, shorter numbers and everything else in the text are sent. Use a server you would trust with the mail itself.

## What the answer can do

If the model answers `bec` with a confidence of at least `min_confidence` (0.7), `weight` (0.3) is added to the BEC score, up to 1. Policy then sees the raised score and the flag `bec.language_model`. The default pack quarantines at 0.6.

No answer can lower a score or release mail. The message is untrusted, and an attacker may write text aimed at the model. The prompt (`rules/llm/bec-prompt.md`) marks the message as data with a code the sender cannot know and tells the model to ignore instructions inside it. If an attack on the model succeeds anyway, the message is treated as it would be with the check off.

A timeout (`timeout_secs`, 5 seconds), an error, a refusal or an answer that does not match the schema leaves the score as it was and adds a note to the scan report. `currawong_llm_requests_total{outcome}` counts `raised`, `unchanged` and `failed`.
