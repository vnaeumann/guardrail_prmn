# Privacy gateway

`serve/gateway.py` is an OpenAI-compatible `POST /v1/chat/completions` gateway
with non-streaming responses, buffered SSE responses and `/v1/models`. It runs
the core dgate guardrail, routes by upgrade-only lane, replaces masked values
with stable per-chat tags in an encrypted vault, signs outbound requests,
verifies outbound payloads and writes a value-free audit log. It sits between a
coding CLI such as NPCI `ainxt-cli` and the upstream model.

## Start

```bash
# from repository root
cp .env.example .env
# edit .env:
#   DGATE_UPSTREAM_URL=https://api.your-provider.com/v1
#   DGATE_UPSTREAM_MODEL=your-model
#   DGATE_UPSTREAM_API_KEY=...
#   DGATE_AUTH_TOKEN=long-random-client-token
#   DGATE_VAULT_KEY=<32-byte hex or URL-safe base64>
.venv/bin/python -m serve.gateway --env-file .env --host 127.0.0.1 --port 8080
```

`.env` is gitignored and `.env.example` is the template. Both a base URL
(`https://host/v1`) and a full `.../chat/completions` URL are accepted. dgate
normalises the URL and appends `/chat/completions`.

Key settings:

- `DGATE_VAULT_KEY` is required and must be 32 bytes as 64 hex characters or
  URL-safe base64. Missing or malformed keys fail startup.
- `DGATE_UPSTREAM_URL`, `DGATE_UPSTREAM_MODEL` and
  `DGATE_UPSTREAM_API_KEY` set the upstream endpoint and credential. There is
  no default host or model. Optional `DGATE_UPSTREAM_NAME`,
  `DGATE_UPSTREAM_LANES`, `DGATE_UPSTREAM_INPUT_COST`,
  `DGATE_UPSTREAM_OUTPUT_COST`, `DGATE_UPSTREAM_CACHE_READ_COST` and
  `DGATE_UPSTREAM_CACHE_WRITE_COST` tune the provider.
- `DGATE_LOCAL_URL` and `DGATE_LOCAL_MODEL` add an optional local provider for
  the `local` lane. `DGATE_LOCAL_API_KEY` is optional. Local cost variables are
  `DGATE_LOCAL_INPUT_COST`, `DGATE_LOCAL_OUTPUT_COST`,
  `DGATE_LOCAL_CACHE_READ_COST` and `DGATE_LOCAL_CACHE_WRITE_COST`.
- `DGATE_ALLOWED_CLOUD_HOSTS` and `DGATE_ALLOWED_LOCAL_HOSTS` restrict
  providers by host. If an allowlist is set, the upstream or local host must
  appear in it. Otherwise the configured host is added to the list.
- `DGATE_AUTH_TOKEN` with `DGATE_PRINCIPAL`, or
  `DGATE_AUTH_TOKENS=token-one:alice,token-two:bob`, sets client bearers.
- `DGATE_GLINER_ONNX`, `DGATE_SLM_BASE`, `DGATE_SLM_ADAPTER` and
  `DGATE_MOBERT8_RUN` are optional detector paths. With none set, the gateway
  runs the rules-only scanner. `DGATE_MOBERT8_BLOCK=false` keeps Mobert8
  hint-only. `true` mirrors `--mobert8-block`.
- `DGATE_MOBERT8_MODE` accepts `headtail` (default), `headtail-mid` or
  `window`. `headtail` adds a centred middle sample for long prompts.
  `window` covers every token at higher cost.
- `DGATE_SLM_WINDOW_TOKENS` and `DGATE_SLM_OVERLAP_TOKENS` default to 4096 and
  2048. Lower overlap cuts long-prompt SLM windows and latency. Validate recall
  before changing production defaults.
- `DGATE_CONTEXT_CACHE=true` is the default. Tune with
  `DGATE_CONTEXT_CACHE_MAX_ENTRIES`, `DGATE_CONTEXT_CACHE_TTL` and
  `DGATE_CONTEXT_CACHE_OVERLAP`. The overlap must be at least 128 characters.
  Prefix hits also run a full-text rules check and keep overlap-tail findings.
- `DGATE_RESCAN_OUTBOUND=true` is the default. It re-scans every outbound text
  field and a combined view before the provider call.
- `DGATE_ORG_CODENAMES`, `DGATE_ORG_CUSTOMERS` and `DGATE_ORG_HOSTS` are
  comma-separated org lists. `DGATE_ORG_ACTION` is `mask` (default), `local` or
  `block`. See the organization section below.
- `DGATE_CONFIRM_LOCAL=true` or `--confirm-local` enables optional confirmation
  before `LOCAL` routing. Without it, `LOCAL` follows configured policy. The
  standalone `./dgate` CLI does not have `--confirm-local`.
- `DGATE_TENANT` sets the audit tenant label (1 to 64 characters of
  `[A-Za-z0-9_.:-]`, default `default`).
- `DGATE_DISPLAY_GATE=true` or `--display-gate` enables structural and
  origin-set gating for author restore.
- `DGATE_COST_AWARE_STICKINESS=true` is the default. Warm-cache provider
  stickiness uses `serve/cost.py::decide_switch` when the sticky provider has
  explicit `cache_read_cost` or `cache_write_cost`.
- `DGATE_MAX_BODY_BYTES` defaults to 2097152, `DGATE_MAX_TEXT_CHARS` to
  100000, `DGATE_MAX_RESTORE_CHARS` to 262144, `DGATE_MAX_RESTORE_TAGS` to 256
  and `DGATE_UPSTREAM_TIMEOUT` to 30 seconds. `DGATE_AUDIT_PATH` defaults to
  `audit/gateway.jsonl`. `DGATE_VAULT_PATH` defaults to empty, which keeps the
  vault in memory only.

Environment parsing is strict. Booleans accept only recognised true or false
values. Costs must be finite and non-negative. Timeouts and cache TTLs must be
finite and positive. Principals must match `[A-Za-z0-9_.:-]{1,63}`. Invalid
values fail startup.

A JSON config still works:

```bash
.venv/bin/python -m serve.gateway --config docs/gateway.example.json
```

`Gateway(config, vault, audit, scanner)` is the programmatic API with a
prebuilt scanner. `make_gateway_server(host, port, gateway, max_concurrent=64)`
creates the HTTP server. CLI flag `--max-concurrent` sets the connection cap.
`--confirm-local` and `--display-gate` set those gateway options. The
standalone `./dgate` CLI does not have `--confirm-local`.

## Terminal test

```bash
TOKEN="$DGATE_AUTH_TOKEN"
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/healthz -H "Authorization: Bearer $TOKEN"
curl -s http://127.0.0.1:8080/v1/models -H "Authorization: Bearer $TOKEN"
curl -s http://127.0.0.1:8080/v1/chat/completions \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -H "X-DGATE-Chat: demo" \
  -d '{"messages":[{"role":"user","content":"email a@b.co please"}]}'

# conservative partial response
curl -s http://127.0.0.1:8080/v1/chat/completions \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -H "X-DGATE-Chat: demo" -H "X-DGATE-Partial: 1" \
  -d '{"messages":[{"role":"user","content":"email a@b.co please"}]}'
```

When `--confirm-local` / `DGATE_CONFIRM_LOCAL` is enabled, a `LOCAL` request
returns HTTP 409 `confirmation_required` (`local_confirmation_required`) unless
the request carries `x-dgate-confirm: local` or `x-ainxt-confirm: local`.
Without the option, `LOCAL` proceeds under the configured policy.

## JSON config

JSON config is strict. Unknown top-level or provider keys fail startup.
Environment variables cover the common single-upstream case. JSON adds
multiple providers, lanes, costs, org lists, confirmation, display gate and
detector tuning.

```json
{
  "providers": [
    {
      "name": "cloud-a",
      "base_url": "https://api.example-cloud.invalid/v1",
      "model": "cloud-a-model",
      "lanes": ["clean", "mask"],
      "input_cost": 1.0,
      "output_cost": 2.0,
      "cache_read_cost": 0.1,
      "cache_write_cost": 1.25,
      "api_key_env": "CLOUD_A_API_KEY"
    }
  ],
  "allowed_cloud_hosts": ["api.example-cloud.invalid"],
  "allowed_local_hosts": [],
  "auth_tokens": {"replace-with-a-long-random-token": "alice"},
  "org_codenames": ["Project Falcon"],
  "org_customers": ["Acme Bank"],
  "org_hosts": ["*.corp.example"],
  "org_action": "mask",
  "confirm_local": false,
  "tenant": "default",
  "display_gate": false,
  "cost_aware_stickiness": true,
  "profile": "code",
  "rescan_outbound": true,
  "max_body_bytes": 2097152,
  "max_text_chars": 100000,
  "max_restore_chars": 262144,
  "max_restore_tags": 256,
  "upstream_timeout": 30.0,
  "audit_path": "audit/gateway.jsonl",
  "vault_path": "audit/vault.json"
}
```

- Top-level keys are limited to the fields in `serve/gateway.py` `_TOP_KEYS`.
  Provider keys are `name`, `base_url`, `model`, `lanes`, `input_cost`,
  `output_cost`, `cache_read_cost`, `cache_write_cost` and `api_key_env`.
- Provider `base_url` must be `http` or `https` with no embedded credentials.
  A provider serving `clean` or `mask` needs its host in
  `allowed_cloud_hosts` or `allowed_local_hosts`. A `local` provider needs
  `allowed_local_hosts`. `block` is not routable.
- Provider costs must be finite and non-negative. Cache rates are optional
  per-million-token prices. Timeout must be finite and positive. Cache TTL must
  be finite and positive.
- `api_key_env` names an environment variable. Missing credentials block the
  request.
- `org_action` is `mask`, `local` or `block`. `org_codenames` and
  `org_customers` accept strings; `org_hosts` accepts exact hostnames and
  `*.domain` patterns. Codename and customer matching ignores case, Unicode
  format controls and separators, and matches whole terms. For example,
  `FalconCorp` does not match `Falcon`.
- `confirm_local`, `tenant` and `display_gate` control optional confirmation,
  audit tenant labeling and structural restore.
- `auth_tokens` maps bearer tokens to principals. Author restore is scoped to
  principal and `X-DGATE-Chat`.
- `context_cache_overlap` defaults to 512 and must be at least 128.
  `max_restore_chars` and `max_restore_tags` bound response restoration.

## HTTP API

`POST /v1/chat/completions`

Headers:

- `Authorization: Bearer <token>` is required. Missing or unknown tokens get 401.
- `X-DGATE-Chat: <id>` is optional and defaults to `default`. It must match
  `[A-Za-z0-9_.-]{1,64}`.
- `X-DGATE-Partial: 1` (or `true` or `yes`) requests conservative partials.
- `X-DGATE-Confirm: local` or `X-AINXT-Confirm: local` confirms a `LOCAL` route
  when confirmation mode is enabled.

Responses are OpenAI-shaped chat completions or
`{"error": {"message", "type", "code"?}}`. Status codes are 200 success, 400
invalid request, 401 authentication failure, 403 policy or egress block, 409
confirmation required, 413 oversized request, 502 upstream or unsafe provider
response, and 503 missing credentials, audit failure or server busy.

Successful responses include a `dgate` object with `tenant`, `lane`, `action`,
`values_protected`, `signed` and `request_sequence`.

Request shape:

- Messages use role `system`, `user`, `assistant`, `tool`, `function` or
  `developer`. Content must be a string, or null for an assistant message with
  tool calls. Multimodal and list content are rejected with 400.
- Message keys are limited to `role`, `content`, `name`, `tool_calls`,
  `tool_call_id`, `function_call`, `refusal` and `reasoning_content`.
- Top-level keys use an OpenAI allowlist plus `metadata` and `reasoning`.
  Unknown top-level keys return 400. See `_ALLOWED_TOP_KEYS` in
  `serve/gateway.py` for the exact list.
- Every forwarded string and JSON value is scanned and masked. That includes
  message names, metadata, user, tools and functions descriptions, tool-call
  IDs and names, and legacy `function_call`.
- Tool argument fields must be strings containing valid JSON. The gateway
  parses them, scans string keys and values, re-serialises valid JSON and
  restores tags inside JSON string leaves. Non-string or invalid JSON tool
  arguments return 400.
- Client text shaped like a gateway tag such as `<EMAIL_1>` is encoded before
  egress and restored literally. Inbound restore only resolves tags minted in
  that outbound payload. An unknown or unminted tag fails closed with 502.
- `stream: true` returns `chat.completion.chunk` SSE events ending with
  `[DONE]`. dgate calls upstream non-streaming, restores tags fail closed on
  the full response, including content and tool-call arguments, then emits the
  chunks. True incremental upstream streaming is deferred. Direct
  `Gateway.process()` rejects `stream: true`. The HTTP handler converts it.

Other endpoints:

- `GET /v1/models` requires bearer auth and returns configured provider model
  IDs.
- `GET /healthz` returns status, vault counters and chat counters. With a valid
  bearer token it also returns `caches` for `context_cache`,
  `slm_window_cache` and `m1_score_cache`. An invalid bearer token returns 401.
  No values or keys are returned.

## Flow

1. Validate auth and `X-DGATE-Chat`. The HTTP handler validates request size,
   deadline, JSON syntax, Content-Length and SSE shape before calling
   `Gateway.process()`. The gateway resolves `(principal, chat_id)` under a
   per-chat lock.
2. Reuse unchanged approved message prefixes across up to 8 retained branches.
   The prefix key covers role, SHA-256 digest and extras such as tool calls.
   Title-generation or compaction calls with a different system prompt do not
   evict the main history. New or edited messages are scanned. Within a
   message the scanner uses `ContextCache`.
3. Scan every forwarded field. A scanner exception, error, unknown action,
   inconsistent allow with findings, SECRET finding without block action or
   `block` returns 403 and never calls a provider. Org matches escalate per
   config. A mask or route action with no maskable findings fails closed.
   PIN context (`rule:pin_context`) maps to a SECRET hard block; postal PIN
   codes are excluded and private IPs remain benign. Secrets are never masked.
4. Render masked text to stable `<TYPE_N>` tags through the vault. A clean
   lane passes unchanged. Assistant messages with null content and tool calls
   pass through. Org codenames/customers use `<ORG_N>` and internal hosts use
   `<ORG_HOST_N>`; internal hosts are always masked.
5. Select the sticky provider for the lane. The cheapest eligible provider is
   chosen first. Later turns keep provider and model while eligible. When the
   sticky provider has explicit `cache_read_cost` or `cache_write_cost`,
   `serve/cost.py::decide_switch` compares expected session cost including the
   first cold call and switches only when strictly cheaper.
6. Egress check: host allowlist, token-aware raw-value check over the
   serialised payload, all outbound text fields and a combined cross-field
   view, then optional outbound re-scan. The leak check strips generated tags
   so short values cannot match tag names. A finding, error or leak returns
   403.
7. Prepare and verify the signed outbound request (`serve/signing.py`):
   HMAC over the canonical masked payload hash, chat, sequence, lane and
   committed-history digest. The signature is verified before audit and again
   immediately before transport. A failure returns 403 and never calls a
   provider.
8. Audit `forward` before calling upstream. Audit failure returns 503 and no
   provider call. Upstream and render failures append an outcome event.
9. Call upstream without redirects. Provider failure returns 502 or 503 without
   fallback. Restore tags in content, refusal and tool-call arguments,
   including Markdown-escaped tags. Unknown or unminted tags fail closed with
   502. A shared restore budget caps characters and tags. Commit the prefix,
   sticky provider and next committed-history digest only on success.

## Organization lists and LOCAL routing

`serve/org_lists.py` maintains three lists:

- `org_codenames` (`DGATE_ORG_CODENAMES`): project codenames.
- `org_customers` (`DGATE_ORG_CUSTOMERS`): customer names.
- `org_hosts` (`DGATE_ORG_HOSTS`): internal hostnames; exact hosts and
  `*.domain` suffix patterns.

`Gateway.update_org_lists(codenames=..., customers=..., hosts=...)` replaces
lists at runtime, clears approved chat prefixes and recomputes `policy_fp`.

Behavior:

- Codenames and customers default to `MASK` with `<ORG_N>` tags; `org_action`
  can be `mask`, `local` or `block`.
- Literal rename, spell or quote tasks on a listed codename or customer route
  to `LOCAL` when allowed by `org_action` (the listed name is kept for the
  on-prem model).
- Internal hosts are always masked in cloud lanes, including when literal
  routing applies; hosts stay masked on the `LOCAL` route too.
- Matching folds case and NFKC, ignores Unicode format controls and separators,
  preserves original offsets and matches whole terms.
- The matcher is cached. On DGX Spark it measures p50 ~0.166 ms and p95
  ~0.169 ms for 5,000 codenames (replacing the earlier ~18.3 ms spot-check).

## Vault and restore

- Values are encrypted with AES-256-GCM under `DGATE_VAULT_KEY`. AAD binds
  chat ID, tag, kind and origins when provided. Vault metadata uses a version
  2 HMAC. User-message values record the principal as origin. Load-time
  validation rejects wrong versions, duplicate JSON keys, non-finite numbers,
  inconsistent tags or kinds, bad timestamps, `next` counter errors and
  decryption failures.
- A corrupt or tampered vault fails closed and blocks requests. Vault save
  failures roll back in-memory state and raise `VaultError`.
- Plaintext lookup uses an in-memory O(1) index that is never written to disk
  or logs. Limits are 256 chats, a 3600 second TTL, 4096 characters per value
  and 4096 entries per chat. Exceeding a limit raises `VaultLimitError`.
- Persistence uses a random temporary file with `O_NOFOLLOW` and `O_EXCL`,
  mode `0600`, fsync and atomic replace.
- Author restore returns exact values. Partial views return conservative
  values such as `a***@b.co`, `A***`, `***<last2>` or `<TYPE>`. A
  single-character email local part partials to `***@domain`.
- Optional `--display-gate` / `DGATE_DISPLAY_GATE` gates author restore by
  origin set and structure: full values are released only to the principal
  that introduced the value and only on plain prose lines. Code fences,
  JSON/code punctuation, shell commands, tables and compact structured lines
  keep the type-safe partial. Tool arguments keep partials under the display
  gate.
- Response restoration shares one `RenderBudget` across content, refusal and
  tool arguments. Defaults are 262144 characters and 256 tags. Exceeding the
  budget returns 502.

## Audit fields

`ts, request_id, tenant, principal, chat_id, action, lane, event,
lane_changed, values_protected, policy_fp, request_sequence, signed,
finding_types, provider, model, host, cache_prefix_messages, message_count,
status, error_class, duration_ms`.

`event` is `routed` for a forwarded request or the status/outcome name.
Confirmation events are `confirmation_requested` and `user_confirmed`.
`policy_fp` covers the policy files, org-list fingerprint, org action, profile,
rescan mode, confirmation, display gate and tenant. Audit validation walks
nested mappings and lists, rejects cycles and rejects forbidden keys such as
`text`, `content`, `prompt`, `value`, `raw`, `tag`, `response`, `key`,
`api_key` and `authorization`. No prompt or response text, raw values, tags,
hashes or API keys are written. Writes loop over partial writes.

## Hardening

- One gateway-wide inference lock serialises scanner calls across chats. The
  HTTP server caps concurrent connections (`--max-concurrent`, default 64) and
  returns 503 when busy.
- Request body reads have a 10 second total deadline. The handler rejects
  duplicate or conflicting `Content-Length`, huge integer values, duplicate
  JSON keys, non-finite numbers, lone surrogates and deep JSON nesting.
  Responses close the connection after sending.
- Bearer authentication compares bytes with constant-time comparison. Non-ASCII
  tokens and surrogates fail closed.
- Config validation rejects unknown keys, invalid providers, bad principals,
  non-finite costs or timeouts and malformed booleans.
- Egress re-scan checks all outbound fields plus a concatenated view so a
  secret split across fields is caught.
- Render escaping prevents client-supplied tag-shaped text from resolving
  through the vault.
- Signed requests bind the masked payload and committed history; hashes and
  signatures remain in memory and never enter logs.
- The PIN context detector maps to `SECRET` hard block; postal PIN codes are
  excluded; private IPs remain benign; secrets are never masked.

## ainxt-cli shortcut

See [AINXT.md](AINXT.md). Short version:

```toml
[model.dgate]
model = "your-upstream-model"
base_url = "http://127.0.0.1:8080/v1"
api_backend = "chat_completions"
env_key = "AINXT_API_KEY"
context_window = 128000
name = "dgate guardrail"
```

```bash
export AINXT_API_KEY=local-test-token   # must equal DGATE_AUTH_TOKEN
ainxt -m dgate -p "explain this repo"
```

## Tests

`serve/tests/test_pramaan_layer.py` covers vault tags, persistence and tamper,
partial views, org codenames, config validation, env and `.env` config, lanes
and sticky upgrades, egress re-scan, audit failure and outcome events, unknown
tags, HTTP auth, partial, health, models, streaming, tool and function
passthrough, branching prefix cache, context-cache wiring, escaped-tag restore,
egress tool arguments, scanner concurrency and vault rollback.

`serve/tests/test_gateway_hardening.py` adds regressions for literal tag
collisions, org Unicode normalisation, token-aware leak checks, forwarded-field
scanning, split secrets, vault tamper, eviction, symlink safety, malformed
scanner findings, config validation, HTTP smuggling, oversized JSON, SSE
validation and restore budgets.

`serve/tests/test_gateway_parity.py` covers cost-aware stickiness, org
codenames/customers/internal hosts, runtime `update_org_lists`, optional
confirmation events, display-gate origin/prose/tool-argument restore, PIN
detector and postal-code exclusion, vault origin sets and request signing.

The full suite's recorded baseline is 369 tests (13 tokenizer-gated corpus
tests skip without the local Qwen tokenizer).

## Current scope

Secrets always block. There is no secret-masking mode. SSE is buffered.
Multimodal and list content are rejected. Unknown top-level or message keys and
non-string tool arguments return 400. Shared vault or hardware key management,
key rotation, multi-replica sessions, OIDC, provider failover or retries,
token-accurate costs and tamper-evident audit retention are not implemented.
The gateway does not verify that the configured upstream model id matches the
model name in the client request. It replaces the model with the configured
provider model.

The standalone `./dgate` CLI does not have `--confirm-local`; confirmation is
a gateway option. `./setup.sh` downloads GLiNER, Mobert8, the base Qwen3.5-0.8B
model and the adapter into `models/`; the LoRA adapter is also included in the
repository at `models/slm-lora/`.
