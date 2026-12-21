# ShardLure decoy receipts

The opt-in Thinkst receiver accepts one operator-created token per process.
Use it only on an owned or explicitly authorized defensive sensor.
Do not embed the URL in documents you send to people, on a public demo site,
or in production user content. It is a detection signal, not an attribution
tool or a count of all requests.

| `canary.kind` | Thinkst token | What the receipt means |
| --- | --- | --- |
| `http` (default) | [Web bug / URL](https://docs.canarytokens.org/guide/http-token) | The decoy URL was reported requested. |
| `dns` | [DNS](https://docs.canarytokens.org/guide/dns-token.html) | The decoy hostname was reported queried, not necessarily by the resolver's end user. |
| `mcp` | [MCP configuration](https://docs.canarytokens.org/guide/mcp-token.html) | The provider reported activation under its configured connection or tool-call mode. ShardLure does not interpret tool arguments or guess which mode fired. |
| `credit_card` | [Credit Card](https://docs.canarytokens.org/guide/credit-card-token) (current V2 generic report) | Thinkst reported a payment attempt. Use only in a private, authorized billing decoy, never a public Cowrie persona or demo. |

## Configure one owned decoy

1. Add this to the same `shardlure.yaml` used by the dashboard and receiver:

   ```yaml
   canary:
     enabled: true
     kind: http
     sensor: SSH Lab
     decoy: Operations Runbook
   ```

   Keep the dashboard behind its existing private access controls and configure
   its normal dashboard credential. A tokenless dashboard cannot show
   receipts, including on loopback.

2. Generate a fresh 256-bit random value (for example, `openssl rand -hex 32`).
   Put the 64 lowercase hexadecimal characters in a protected environment file
   or another operator-controlled secret store as
   `SHARDLURE_CANARY_WEBHOOK_SECRET`. Do not reuse the dashboard token or the
   canary ID. Keep it out of shell history, access logs, screenshots and Git.
   Start this process as the same unprivileged user that owns ShardLure's
   database:

   ```bash
   shardlure -config /path/to/shardlure.yaml canary-webhook
   ```

   With no `SHARDLURE_CANARY_TOKEN_ID`, only provider validation is accepted.
   This mode does not create the data directory or open the database.
   This process binds to `127.0.0.1:19092` by default; any explicit bind must
   also be a literal loopback address. It serves no dashboard or other API.

3. For hosted delivery, use an operator-controlled HTTPS reverse proxy on a
   separate endpoint. Forward **only** the exact `POST /canary/<secret>` path
   to the receiver, unmodified. Require TLS; turn off access logging of that
   path at every edge, rate-limit requests, cap bodies at 64 KiB, and reject
   other paths and methods without forwarding them. Do not route or expose
   the dashboard through this endpoint. If you cannot isolate and redact the
   endpoint, leave this pilot off. The hosted service cannot deliver directly
   to a private or localhost address. See its [webhook sender](https://github.com/thinkst/canarytokens/blob/master/canarytokens/channel_output_webhook.py).

4. In Thinkst's UI, create the token matching the configured `canary.kind`.
   Set the webhook URL to
   `https://<your-webhook-host>/canary/<secret>`. The validation request is
   acknowledged but never stored. In the provider's management URL, copy
   **only** the 25-character lowercase alphanumeric `token` query value
   into the receiver's protected environment as `SHARDLURE_CANARY_TOKEN_ID`.
   Do not copy or expose the `auth` value or the full management URL.
   Restart the receiver with the token ID set. The receiver won't accept
   alerts for any other token. Like the mock inference receiver, it reserves
   its loopback port before opening the writable database. If another process
   holds the port, startup fails without touching stored data.

5. For an HTTP token, put only the generated **trigger URL** in a plain-text decoy runbook
   within the Cowrie persona on the owned sensor. This is a manual step:
   ShardLure does not change the persona or click the URL. Do not put the
   secret webhook URL or the management URL in the decoy. Check one deliberate
   test from a controlled client and open **Canary URL requests** on the signed-in
   dashboard. The provider may throttle or suppress deliveries.

   For the pilot, disable ShardLure's `capture.quarantine_fetch` and prevent
   the Cowrie sensor itself from reaching the token host. Make the deliberate
   test from a separate controlled client. Otherwise an automated fetch of a
   recorded command can also activate the URL. The receipt ledger never
   stores URLs, but ordinary Cowrie command logs can still contain the
   trigger URL if someone types it. Do not publish raw telemetry from the
   pilot without reviewing and redacting it.

   For a credit-card token, keep the Thinkst-issued bait in the private,
   authorized billing decoy. Do not paste it into ShardLure, chat, Git, logs,
   or support reports. The configured sensor and decoy labels for credit-card
   receipts must be digit-free. Do not submit a payment to test this integration: use
   the provider validation callback and synthetic test payloads. Opening the
   decoy file alone does not trigger a card alert. The receiver discards
   provider payment details rather than retaining card fields or full bodies.

## How to interpret a receipt

- The headline describes the configured token type and the report received.
  It does not prove a human read the file, link the request to an SSH session,
  or establish who made it. Automated scanning, link previews and test
  requests can trigger the URL. No receipt does not prove no one saw the link.
- The shared secret is a bearer credential, not a provider signature. Rotate
  it and update the provider webhook if it appears in logs or is disclosed.
  Do not include personal information in provider memo text. Hosted Thinkst
  processes the original request even though ShardLure discards source IP,
  browser, memo, URL and arbitrary payload details.
- ShardLure stores the operator labels, provider report time, local receipt
  time and a deduplication digest only. Reports for the same token and
  provider-reported second collapse into one receipt, so this is not a visit
  counter. The local ledger retains the latest 1,000 receipts. It stays
  separate from SSH analytics, threat intel, and event exports.
- Normal backup bundles can include this bounded ledger after its first
  write. Use the version that produced the bundle (or newer compatible
  version) to verify or restore it. Upgrade the dashboard before enabling new
  receipt types; an older UI cannot distinguish them from HTTP token alerts.
- To disable: remove the provider webhook and decoy material, stop its
  receiver, and set `canary.enabled: false`. For mock AI, stop that receiver
  and set `decoy_ai.enabled: false`. Restart the dashboard after changing
  either flag. The shared panel shows retained history while either feature
  is enabled. When both are disabled it is hidden; neither flag deletes
  previously stored receipts.

## Mock AI inference decoy

This does not call a model or pretend to be a real vendor. It serves a static
inference-shaped response to a dedicated ShardLure decoy key and records use
of that key separately. Requests with no matching key do not count as hits.

```yaml
decoy_ai:
  enabled: true
  sensor: SSH Lab
  decoy: Inference Sandbox
```

Generate a fresh key using `sl-decoy-` followed by 64 random lowercase hex
characters. Supply it to the receiver only as `SHARDLURE_DECOY_AI_KEY`, with
no reuse of a real provider key or the dashboard credential. Start this as
the unprivileged database owner:

```bash
shardlure -config /path/to/shardlure.yaml decoy-ai
```

It binds to `127.0.0.1:19093` and provides only `GET /v1/models` and
`POST /v1/chat/completions` with canned responses. If you need a controlled
reachable decoy, place only those routes behind an operator-owned HTTPS edge,
with a body limit and rate limit. Never log the authorization header, bodies,
prompt text, keys, or source identities for this feature. Do not expose the
dashboard there. Use only an inert prompt when testing locally.

The dedicated key's use is recorded as one observation per minute for the
same key and decoy; listing models and requesting a canned reply in the same
minute do not count separately. This is not a request counter. The private
dashboard uses the same receipt ledger. There are no external model calls,
prompt storage, content forwarding, or automatic response actions.
