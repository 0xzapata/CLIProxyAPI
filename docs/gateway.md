# Gateway: API keys, budgets, rate limits, combos and MCP

The gateway is an optional layer on top of CLIProxyAPI. It adds per-key API
keys with model allowlists, a cost ledger, rate limits and budgets, combos
that fall back across models, and an MCP endpoint for managing all of it. It
is built on CLIProxyAPI's own extension points (an access provider, a usage
plugin, a middleware and extra routes), so the core is unchanged.

It is off unless a `gateway.yaml` with `enabled: true` is found.

## Turning it on

1. Copy `gateway.example.yaml` to `gateway.yaml` next to `config.yaml`, or in
   the auth directory, or anywhere and point `CLIPROXY_GATEWAY_CONFIG` at it.
2. Set `enabled: true` and, for containers, a `data-dir` on a mounted volume
   (it defaults to `<auth-dir>/gateway`).
3. Start the server. On first start it creates `gateway.db`, a key-hashing
   secret (`gateway-secret`) and a one-time admin key in
   `<data-dir>/gateway-admin.key`. Use that key to create your own keys, then
   delete the file. Back up `gateway-secret` with `gateway.db`: without it no
   key can be checked. You can supply the secret with `CLIPROXY_GATEWAY_SECRET`
   instead of the file.

Gateway keys look like `cpk_<id>_<secret>`. Only an HMAC of the secret is
stored. Keys from `config.yaml` (`api-keys`) keep working alongside them and
are not limited by the gateway.

## Behaviour changes to know about

- **Keyless requests.** When the gateway is on and `config.yaml` has no
  `api-keys`, requests without a key get 401. Without the gateway, upstream
  CLIProxyAPI lets them through.
- **`require-gateway-keys: true`** refuses API requests that carry no gateway
  key, even with a valid `config.yaml` key, so every request is metered.
- **Websockets.** Keys with a model allowlist or denylist, a budget or a token
  limit cannot use websocket endpoints, because the gateway cannot read the
  model or meter them there. Other keys use them as before.
- **Realtime client secrets.** Keys with any limit (model lists, IP allowlist,
  expiry, rate limits or budgets) get 403 `realtime_not_allowed` on
  `/v1/realtime/client_secrets`, `/v1/realtime/sessions`,
  `/v1/realtime/transcription_sessions` and
  `/v1/realtime/translations/client_secrets`, because a minted secret would be
  used outside the gateway's checks.
- **One clear model.** For keys with model lists or limits, a request whose
  model is unclear gets 400 `invalid_request`: the body and `?model=` name
  different models, `model` (or `max_tokens` and its variants) appears twice
  or in another letter case, `model` is not a string, or JSON is followed by
  more data. A request with a body but no model gets 403 `model_required`.
  A thinking suffix such as `(high)` is checked with and without the suffix,
  so a denied model stays denied.
- **One instance per data directory.** `gateway.db` is a bbolt file that one
  process holds open. Running two replicas on the same volume will not work:
  the second fails to start after waiting two seconds for the lock.

## Admin API

All routes are under `/gateway/admin` and need a management key (a key with
scopes) as `Authorization: Bearer cpk_...`.

| Route | Scope |
| --- | --- |
| `GET /status` | any management key |
| `GET /keys`, `GET /keys/:id` | `keys:read` |
| `POST /keys`, `PATCH /keys/:id`, `POST /keys/:id/rotate`, `POST /keys/:id/revoke` | `keys:write` |
| `GET /usage?key=&days=`, `GET /ledger?key=&limit=` | `usage:read` |
| `GET /prices` | `pricing:read` |
| `PUT /prices`, `DELETE /prices?model=&confirm=true` | `pricing:write` |
| `GET /combos`, `GET /combos/:name`, `GET /combos/:name/resolve?key=` | `combos:read` |
| `PUT /combos/:name`, `DELETE /combos/:name?confirm=true` | `combos:write` |
| `GET /audit` | `admin` |

`admin` holds every scope. A key can only grant scopes it holds. A key can
rotate or revoke itself, but only an `admin` key can edit itself. A key that
has its own limits (expiry, IP allowlist, model lists, rate limits or budgets)
cannot create or edit keys, so it cannot hand itself a key without them.
Gateway admin and MCP requests are never written to the request log, since
their responses carry new API keys. Revoking and
deleting need `confirm`. Every change is written to the audit log.

## Costs, rate limits and budgets

Prices are US dollars per million tokens, set in `gateway.yaml` under
`pricing` or through the API. A pattern such as `gpt-5*` covers a family.
Costs are kept in pico-dollars, so sums are exact.

Per-key limits: `rpm`, `tpm`, `max_concurrent`, `daily_usd`, `weekly_usd`,
`monthly_usd`, `total_usd`, `daily_tokens`, `weekly_tokens`,
`monthly_tokens`. Periods follow `time-zone`.

How they are enforced:

- Requests and tokens per minute use a 60-second sliding window. Refusals are
  429 with `Retry-After`, and successful requests carry
  `X-Ratelimit-Limit-*` and `X-Ratelimit-Remaining-*` headers.
- Before a request runs, the gateway estimates its cost (input tokens from
  the body size, output tokens from `max_tokens` or `default-output-tokens`)
  and holds that amount against the budget. The hold is replaced by the real
  cost when the usage record arrives, so many requests at once cannot spend
  past a budget.
- A key with a dollar budget cannot use a model that has no price (403
  `model_unpriced`), because its cost could not be counted.
- A request whose estimate alone is over the key's `tpm` gets 400, since
  waiting would not help.
- The windows are saved every 10 seconds and on shutdown, so a restart does
  not reset them.

Known limits: the estimate is rough, so one request can take a budget past
its limit by that request's own cost; the next request is then refused. A
hold whose usage record never arrives (for example a request that failed
before reaching a provider) is released 30 seconds after the request ends.
If the ledger cannot write usage to disk after five tries, it logs an error
and that spend is missing from the totals; check the log for "failed to
record".

## Combos

A combo is a named list of models. Clients call it as the model
`combo/<name>` (or the bare name). Example:

```json
PUT /gateway/admin/combos/fast
{
  "strategy": "priority",
  "targets": [{"model": "claude-sonnet-4-5"}, {"model": "gpt-5-mini"}, {"model": "combo/local"}],
  "max_attempts": 3,
  "first_byte_seconds": 60,
  "overall_seconds": 300
}
```

- **Strategies:** `priority` (in order), `round-robin` (start one further on
  each request), `weighted` (random order by `weight`).
- **When it moves on:** timeouts, empty answers, 5xx, 401, 402, 403, 404,
  408, 409 and 429, and 400, 413 or 422 that say the model is unknown or the
  context is too long. Any other 400 stops at once, because the next model
  would refuse the same request.
- **No mixing:** nothing from a failed attempt reaches the client. The first
  attempt that starts a 2xx answer is streamed; after that the combo is
  committed. Responses carry `X-Gateway-Combo`, `X-Gateway-Target` and
  `X-Gateway-Attempts`.
- **If every target fails:** when they all failed the same way, that error is
  returned; otherwise a 502 (or 504 when the last one timed out) lists up to five targets and
  their status codes, without upstream error text.
- **Nesting:** a target can be another combo, three levels and twenty targets
  at most after expansion. Loops are refused when you save.
- **Who can call it:** a key whose `allowed_combos` matches the combo may use
  all its targets except its `denied_models`. Any other key gets only the
  targets its own `allowed_models` permits. A key with a dollar budget skips
  unpriced targets.
- **Limits:** one combo request is one admission, however many targets it
  tries, and is held at the price of its most expensive target.
- **Gateway keys only:** a request with a config key or no key is passed to
  CLIProxyAPI unchanged.
- **Formats:** OpenAI, Claude and Gemini JSON bodies, Gemini model paths and
  `?model=` queries. Multipart uploads cannot be combos. Each attempt is sent
  without compression.

## MCP endpoint

`/gateway/mcp` is a streamable HTTP MCP server. It takes the same management
keys as the admin API, as a bearer token. For example, with Claude Code:

```sh
claude mcp add --transport http cliproxy https://your-host/gateway/mcp \
  --header "Authorization: Bearer cpk_..."
```

Tools: `gateway_status`, `keys_list`, `key_get`, `key_create`, `key_update`,
`key_rotate`, `key_revoke`, `usage_get`, `ledger_list`, `prices_list`,
`price_set`, `price_delete`, `combos_list`, `combo_get`, `combo_resolve`,
`combo_save`, `combo_delete` and `audit_recent`.

Security:

- It runs stateless: every request is authenticated on its own, so there is
  no session to take over and a revoked key stops working on its next call.
- A client sees only the tools its scopes allow, and each call checks the
  key again before it runs.
- `key_revoke`, `key_rotate`, `price_delete` and `combo_delete` need
  `confirm: true`.
- MCP calls count toward the key's rate limits, and changes go to the audit
  log like admin API changes.
- `key_create` and `key_rotate` return the new secret once, in the tool
  result. That result is seen by whatever model drives the MCP client, so
  give MCP access only to keys and clients you trust with new secrets.
- Cross-site browser requests are refused. Requests that reach a loopback
  address with a Host header that is not localhost are refused as DNS
  rebinding; set `admin.mcp-behind-proxy: true` if a reverse proxy on the same
  machine forwards a public host name. Turn the endpoint off with
  `admin.mcp: false`.

Not covered yet: CLIProxyAPI's own provider credentials and routing settings.
Use its management API for those.
