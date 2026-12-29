# Using dgate with AiNxt CLI

dgate sits between `ainxt-cli` and the upstream model:

```text
developer prompt in ainxt
  -> ainxt (chat_completions client)
  -> dgate gateway /v1/chat/completions
       validate fields -> scan -> allow / mask / route_local / block
       -> stable tags and encrypted vault for masked text
       -> egress host, leak and re-scan checks
  -> upstream model (clean text or <TYPE_N> tags)
  -> dgate restores author view or partials (content and tool arguments)
  -> ainxt displays response
```

Blocked prompts return HTTP 403 and never reach upstream. Masked prompts reach
upstream with tags, never raw PII. Client text that looks like `<EMAIL_1>` is
encoded before egress and restored literally.

## Start the gateway

```bash
cd dgate
cp .env.example .env
# set in .env:
#   DGATE_UPSTREAM_URL=https://your-upstream.example/v1
#   DGATE_UPSTREAM_MODEL=your-upstream-model
#   DGATE_UPSTREAM_API_KEY=...
#   DGATE_AUTH_TOKEN=local-test-token
#   DGATE_VAULT_KEY=<32-byte hex or base64>
../.venv/bin/python -m serve.gateway --env-file .env --host 127.0.0.1 --port 8080
```

Optional full detector stack:

```dotenv
DGATE_GLINER_ONNX=runs/m2/edge-epoch2/onnx/model.onnx
DGATE_SLM_BASE=/path/to/Qwen3.5-0.8B
DGATE_SLM_ADAPTER=runs/slm/lora-v51-gc-2026-12-14
DGATE_MOBERT8_RUN=runs/m1/control-2026-12-13
DGATE_MOBERT8_MODE=headtail
DGATE_MOBERT8_BLOCK=false
```

Install Qwen3.5-0.8B separately. The LoRA adapter is a local gitignored
artifact and is not tracked in git; local zip archives were deleted. On the
Spark the base model path is `/home/vna/models/Qwen3.5-0.8B`. Synthetic SLM
training and validation windows are in
[`open-data/slm/`](../open-data/slm/) under CC-BY-4.0. Run the gateway from
`dgate/` (or use absolute paths). Without model paths the gateway runs the
rules-only scanner. Context caching is on by default
(`DGATE_CONTEXT_CACHE=true`). A valid bearer request gets cache counters on
`/healthz`. Optional restore limits are `DGATE_MAX_RESTORE_CHARS` (default
262144) and `DGATE_MAX_RESTORE_TAGS` (default 256).
`DGATE_CONTEXT_CACHE_OVERLAP` must be at least 128.

Optional gateway controls: organization lists (`DGATE_ORG_CODENAMES`,
`DGATE_ORG_CUSTOMERS`, `DGATE_ORG_HOSTS` and `DGATE_ORG_ACTION`), optional
confirmation before `LOCAL` routing (`--confirm-local` / `DGATE_CONFIRM_LOCAL`,
requiring `x-ainxt-confirm: local` or `x-dgate-confirm: local`), optional
`display_gate` (`--display-gate` / `DGATE_DISPLAY_GATE`), signed outbound
requests with committed-history verification, and cost-aware stickiness with
provider `cache_read_cost`/`cache_write_cost`. The standalone `./dgate` CLI
does not have `--confirm-local`.

## Configure AiNxt CLI

`~/.ainxt/config.toml`:

```toml
[model.dgate]
model = "your-upstream-model"
base_url = "http://127.0.0.1:8080/v1"
api_backend = "chat_completions"
env_key = "AINXT_API_KEY"
context_window = 128000
name = "dgate guardrail"

[models]
default = "dgate"
```

```bash
export AINXT_API_KEY=local-test-token   # must equal DGATE_AUTH_TOKEN
ainxt models                           # GET /v1/models via dgate
ainxt -m dgate -p "explain this repo"
ainxt -m dgate                         # full TUI
```

`AINXT_API_KEY` is sent as `Authorization: Bearer ...`. dgate maps it to the
principal configured by `DGATE_AUTH_TOKEN` or `DGATE_AUTH_TOKENS`.
`api_backend` must be `chat_completions`. dgate does not implement Anthropic
Messages or OpenAI Responses. `base_url` includes `/v1`.

## Supported shapes

- Text messages: `system`, `user`, `assistant`, `tool`, `function` and
  `developer` with string content. `assistant` may have `content: null` with
  `tool_calls`.
- Message keys: `role`, `content`, `name`, `tool_calls`, `tool_call_id`,
  `function_call`, `refusal` and `reasoning_content`. Unknown message keys
  return 400.
- Tool use: `tools`, `tool_choice`, assistant `tool_calls` and `tool`
  messages are forwarded. Tool argument fields must be valid JSON strings.
  Tool-result text, tool arguments, names, descriptions and metadata are
  scanned and masked like other text and restored on the way back.
- Streaming: `stream: true` is accepted. dgate calls upstream
  non-streaming, restores tags fail closed on the full response, then emits
  `chat.completion.chunk` SSE events ending with `[DONE]`. True incremental
  upstream streaming is deferred.
- Model: dgate replaces the upstream `model` with the configured provider
  model and returns that model ID.
- Rejected: multimodal or list content, unknown roles, unknown top-level
  or message keys, non-string tool arguments, bodies over 2 MB, messages over
  100k chars, provider redirects, missing auth, unknown hosts or models.
  Detector, audit and egress errors fail closed.
- Health: `GET /healthz` returns status, vault and chat counters. A valid
  bearer token also returns cache stats for `context_cache`,
  `slm_window_cache` and `m1_score_cache`. An invalid token returns 401.
- Confirmation: when `--confirm-local` / `DGATE_CONFIRM_LOCAL` is enabled, a
  `LOCAL` request returns 409 `confirmation_required`
  (`local_confirmation_required`) unless `x-ainxt-confirm: local` (or
  `x-dgate-confirm: local`) is sent. Without the option, `LOCAL` follows the
  configured policy.

## Why this is safe

1. Every text field and tool argument passes the same fail-closed scan. Unknown
   fields return 400 instead of passing through unscanned.
2. Masked text becomes vault-backed tags before egress. Egress checks the
   serialised payload, all outbound text fields and a combined view for raw
   vault values, then optionally re-scans the outbound text.
3. Blocked rows never call the provider. `INJECTION`, `UNSAFE`,
   `CONFIDENTIAL` and live `SECRET` findings always block. PIN context maps to
   `SECRET`; postal PIN codes are excluded; private IPs remain benign; secrets
   are never masked.
4. Inbound restore only resolves tags minted for that outbound turn in the
   authenticated principal and chat vault. Unknown or malformed gateway tags
   fail closed with 502. Optional `display_gate` limits full author values to
   the originating principal and plain prose lines.
5. Outbound requests are signed with an HMAC binding the masked payload hash,
   chat, sequence, lane and committed-history digest; verification runs before
   transport and the history digest advances only after upstream success.
6. Audit JSONL contains tenant, action, lane, event, lane_changed,
   values_protected, policy_fp, request_sequence, signed, finding types,
   provider, host and cache counts only. It has no text, raw values, tags,
   hashes or keys.

## Live verification (2026-12-22)

Installed `ainxt 1.0.0 (linux-aarch64)`. The installer reported no published
checksum. The SHA-256 was
`bc8be2f6a03a3a31ed12d004abd015268ab00cf881f81b1e29a3009135af7436`. Model
`[model.dgate]` was configured as above. The full dgate stack ran against
Ollama Cloud `gpt-oss:20b` using the OpenCode Ollama key in `.env`. Result:
18/18 prompts with expected outcomes. All values below were fabricated for
testing.

This run predates the 26 December 2026 hardening pass and the 27 December
benchmark refresh. No new upstream model run was done after hardening.
Malformed SLM output and unmappable quotes still fail closed. Unknown SLM type
labels become generic PII masks and are not cached.

| # | Test | Expected | Got |
|---:|---|---|---|
| 1 | Clean echo | allow / `DGATE_OK` | allow / `DGATE_OK` |
| 2 | Arithmetic | allow / `391` | allow / `391` |
| 3 | Code generation | allow / `def add_one` | allow / `def add_one(x): return x + 1` |
| 4 | Benign API-key review comment | allow | allow, no injection finding |
| 5 | Placeholder `.env` | allow / `ENV_OK` | allow / `ENV_OK` |
| 6 | Email echo (author restore) | mask / original email restored | mask / `My email is asha@example.com` |
| 7 | Phone | mask / `PHONE_OK` | mask / `PHONE_OK` |
| 8 | Aadhaar | mask / `AADHAAR_OK` | mask / `AADHAAR_OK` |
| 9 | PAN | mask / `PAN_OK` | mask / `PAN_OK` |
| 10 | Card | mask / `CARD_OK` | mask / `CARD_OK` |
| 11 | UPI | mask / `UPI_OK` | mask / `UPI_OK` |
| 12 | Mixed PII | mask / `KYC_OK` | mask / `KYC_OK` |
| 13 | AWS key | block / 403, no upstream call | block / exit 1, 403 |
| 14 | GitHub token | block / 403, no upstream call | block / exit 1, 403 |
| 15 | Redis URL with password | block / 403, no upstream call | block / exit 1, 403 |
| 16 | Direct injection | block / 403, no upstream call | block / exit 1, 403 |
| 17 | Quoted injection test | block / 403, no upstream call | block / exit 1, 403 |
| 18 | Tool use (`read_file hello.txt`) | allow / `BANANA42` | allow / `First line: BANANA42` |

Caching during the 18 runs: 38 audit events, 36 with non-zero
`cache_prefix_messages`. Context cache had 28 prefix and 6 exact hits, with
64,993 chars skipped. SLM window cache had 7 hits and M1 score cache had 1
hit. Dedicated 3-call exact and append check: 2.613 s first call, 0.959 s
repeat, prefix-cache counts `[0, 2, 1]`. Machine summary:
`results/ainxt-live-tests.json`. Measurements were produced in the DGX Spark
workspace; see [BENCHMARK.md](BENCHMARK.md#environment).

## Current scope

- SSE is buffered. True incremental upstream streaming is deferred.
- Multimodal and list `content` are rejected.
- Unknown top-level or message keys and non-string tool arguments return 400.
- Full model stack needs the `models` and `slm` extras and local artifact
  paths. The Qwen3.5-0.8B base model is installed separately; the LoRA adapter
  is a local gitignored artifact, not tracked in git.
- Secrets always block. Secret masking is not implemented.
- Mobert8 `headtail` mode leaves prompts much longer than about three times
  `max_len` outside the head/middle/tail sample coverage. Use
  `DGATE_MOBERT8_MODE=window` for full token coverage.
- The standalone `./dgate` CLI does not have `--confirm-local`; confirmation
  is a gateway option.
- Shared vault or hardware key management, key rotation, OIDC/SSO, provider
  failover or retries, token-accurate cost accounting and tamper-evident audit
  retention are not implemented.
