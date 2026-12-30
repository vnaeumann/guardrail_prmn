# Usability

dgate runs as a CLI scan, a local scan service and an OpenAI-compatible privacy
gateway. The same `serve.app.scan` pipeline backs all three.

## Install

From the repository root, one command creates the virtual environment, installs the package and downloads the Hugging Face models:

```bash
./setup.sh
```

For rules-only setup without downloading models:

```bash
./setup.sh --rules-only
# or manually:
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
make test
```

`./setup.sh` is equivalent to `make setup`; it downloads GLiNER, Mobert8, the LoRA adapter and Qwen3.5-0.8B into `models/`.

Runtime dependencies are `pyyaml`, `numpy` and `cryptography`. Model extras are
`models` (`onnxruntime`, `transformers`, `gliner`) and `slm` (`torch`, `peft`,
`accelerate`). Python 3.12 or later is required.

## Configure model paths

`./setup.sh` downloads the runtime models into `models/` automatically. The
CLI and benchmark scripts default to these paths:

```bash
export DGATE_GLINER_ONNX=models/gliner/model.onnx
export DGATE_SLM_BASE=models/Qwen3.5-0.8B
export DGATE_SLM_ADAPTER=models/slm-lora
export DGATE_MOBERT8_RUN=models/mobert8
```

The gateway defaults to rules-only unless those paths are set in `.env` or the
JSON config. Override any path in the environment or `.env` when models live
elsewhere.
dgate attaches the LoRA adapter to the Qwen3.5-0.8B base with PEFT
(`PeftModel.from_pretrained`) when both `DGATE_SLM_BASE` and
`DGATE_SLM_ADAPTER` are set. See
[`models/slm-lora/README.md`](../models/slm-lora/README.md) for a manual attach
snippet.

`DGATE_MOBERT8_MODE` accepts `headtail` (default), `headtail-mid` or `window`.
Mobert8 is hint-only unless `--mobert8-block` or `DGATE_MOBERT8_BLOCK=1` is
set. Missing artifacts fail closed. Use an explicit rules-only command when
model files are unavailable.

## CLI scan

```bash
# from repository root

# Full default stack
.venv/bin/python ./dgate --text "email a@b.co" --json

# Rules-only, no model files required
.venv/bin/python ./dgate --no-gliner --no-slm --no-mobert8 \
  --text "email a@b.co" --json

# File, pipe or multiline input
.venv/bin/python ./dgate --file prompt.txt --json
printf '%s' "$PROMPT" | .venv/bin/python ./dgate
.venv/bin/python ./dgate --multiline
```

Useful flags:

- `--profile local` opts into `route_local`.
- `--slm`, `--no-slm`, `--always-slm`, `--no-gliner`, `--no-mobert8`.
- `--mobert8-block`, `--mobert8-mode`, `--mobert8-device`.
- `--slm-overlap-tokens` and `--slm-window-tokens` tune long-prompt SLM work.
- `--json` adds structured fields such as `skipped_detectors` and `slm_skipped`.

The CLI returns one of the four actions: `allow`, `mask`, `route_local` or
`block`. Secrets, OTP, PIN, injection, unsafe and confidential findings block.
PII is masked with `<TYPE>` tags in CLI output and with stable `<TYPE_N>` tags
in the gateway.

## Gateway

Create a local `.env` from the template; it is gitignored and never bundled.

```bash
# from repository root
cp .env.example .env

# Generate a vault key
python3 -c 'import os,base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())'
```

Set at minimum:

```dotenv
DGATE_UPSTREAM_URL=https://your-upstream.example/v1/chat/completions
DGATE_UPSTREAM_MODEL=your-model-name
DGATE_UPSTREAM_API_KEY=replace-with-your-api-key
DGATE_AUTH_TOKEN=replace-with-a-long-random-token
DGATE_PRINCIPAL=alice
DGATE_VAULT_KEY=replace-with-32-byte-hex-or-base64
```

`DGATE_VAULT_KEY` must be 32 bytes as 64 hex characters or URL-safe base64.
There is no default provider host or model. `DGATE_ALLOWED_CLOUD_HOSTS` and
`DGATE_ALLOWED_LOCAL_HOSTS` restrict provider hosts; `DGATE_LOCAL_URL` and
`DGATE_LOCAL_MODEL` configure the optional local provider.

Start the gateway:

```bash
# from repository root
.venv/bin/python -m serve.gateway --env-file .env --host 127.0.0.1 --port 8080
```

Check and call it:

```bash
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/healthz -H "Authorization: Bearer $DGATE_AUTH_TOKEN"
curl -s http://127.0.0.1:8080/v1/models -H "Authorization: Bearer $DGATE_AUTH_TOKEN"

curl -s http://127.0.0.1:8080/v1/chat/completions \
  -H "Authorization: Bearer $DGATE_AUTH_TOKEN" \
  -H "Content-Type: application/json" \
  -H "X-DGATE-Chat: demo" \
  -d '{"messages":[{"role":"user","content":"email a@b.co please"}]}'
```

Request headers:

- `Authorization: Bearer <token>` is required and maps to a configured
  principal.
- `X-DGATE-Chat: <id>` selects the chat scope; default is `default`.
- `X-DGATE-Partial: 1` requests conservative partial restoration.
- `x-dgate-confirm: local` or `x-ainxt-confirm: local` confirms an explicit
  LOCAL move for clients such as `ainxt`.

The gateway forwards OpenAI-style tools and function calls, restores tags inside
JSON tool arguments, and accepts `stream: true` with buffered SSE output.
Multimodal/list content and unknown top-level or message fields return 400.

## AiNxt CLI

Add a model entry in `~/.ainxt/config.toml`:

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
ainxt models
ainxt -m dgate -p "explain this repo"
```

See [AINXT.md](AINXT.md) for the full setup and live check table.

## Local routing, org lists and confirmation

LOCAL routing follows configured policy (`--profile local`, scanner
`route_local`, or `org_action=local`/literal org routing). Optional
confirmation mode is enabled on the gateway with `--confirm-local` /
`DGATE_CONFIRM_LOCAL`; in that mode a LOCAL move requires
`x-dgate-confirm: local` or `x-ainxt-confirm: local` and returns a
confirmation request otherwise.

Organization controls are configured through:

- `DGATE_ORG_CODENAMES`, `DGATE_ORG_CUSTOMERS`, `DGATE_ORG_HOSTS` and
  `DGATE_ORG_ACTION` (`mask` default, `local` or `block`). Matching folds case
  and NFKC, ignores format controls and separators, and keeps original offsets.
  Codenames/customers receive `<ORG_N>` tags; internal hosts receive
  `<ORG_HOST_N>` tags and are always masked.
- `Gateway.update_org_lists(...)` updates lists at runtime and clears approved
  chat prefixes. Literal rename/spell/quote tasks on codenames/customers route
  to LOCAL and send the literal to the on-prem model while PII stays masked.
- Optional `display_gate` (`--display-gate` / `DGATE_DISPLAY_GATE`) enables
  origin-set and structural display gating: full values only on plain prose
  lines for their originating principal; code/JSON/tool arguments get partials.

Provider selection is cost-aware and sticky. `decide_switch` compares expected
session cost with warm-cache awareness; optional provider `cache_read_cost` and
`cache_write_cost` pricing can be configured when a provider exposes cache
rates. Without explicit cache pricing, cache rates default to the input rate.

## Caches and observability

- Gateway context caching is on by default (`DGATE_CONTEXT_CACHE=true`).
  Tune with `DGATE_CONTEXT_CACHE_MAX_ENTRIES`, `DGATE_CONTEXT_CACHE_TTL` and
  `DGATE_CONTEXT_CACHE_OVERLAP` (minimum 128 characters).
- A valid bearer request to `/healthz` returns counters for
  `context_cache`, `slm_window_cache` and `m1_score_cache` without values or
  keys.
- Audit defaults to `audit/gateway.jsonl` (`DGATE_AUDIT_PATH`). Records are
  value-free and include `tenant`, `lane_changed`, `values_protected`,
  `policy_fp` and confirmation events alongside action, lane, finding types,
  provider, model, host, cache counts, status, error class and duration.
- Vault persistence is optional (`DGATE_VAULT_PATH`); empty keeps it in memory.

## Useful operational patterns

| Task | Command or setting |
|---|---|
| Fast rules-only smoke test | `dgate --no-gliner --no-slm --no-mobert8 --text "..." --json` |
| Rules + GLiNER | `dgate --no-slm --text "..." --json` |
| Force SLM on clean prompts | `dgate --always-slm --text "..." --json` |
| Full long-prompt Mobert8 coverage | `DGATE_MOBERT8_MODE=window` or `--mobert8-mode window` |
| Run tests without tokenizer | `make test` |
| Run tokenizer-gated tests | `SLM_TOKENIZER=models/Qwen3.5-0.8B make test` |
| Re-scan outbound payloads | `DGATE_RESCAN_OUTBOUND=true` (default) |
| Restrict provider hosts | `DGATE_ALLOWED_CLOUD_HOSTS`, `DGATE_ALLOWED_LOCAL_HOSTS` |

## Troubleshooting

- **Missing model artifacts:** startup or scan fails closed. Set the explicit
  `DGATE_*` model paths or run rules-only with all three `--no-*` flags.
- **Vault key rejected:** provide 32 bytes as 64 hex characters or URL-safe
  base64. There is no built-in default key.
- **Provider not configured:** dgate has no default host or model. Set the
  upstream URL, model and API key, and include the host in the allowlist if an
  allowlist is configured.
- **Unknown request field or multimodal content:** the gateway returns 400 by
  design. Use string content and supported OpenAI fields.
- **Tag restore error:** unknown, unminted or over-budget tags return 502 by
  design; the response is not returned un-restored.

## Related docs

- [CLI.md](CLI.md): full CLI flags, scan service and cache API
- [GATEWAY.md](GATEWAY.md): `.env` and JSON configuration, HTTP API, vault and audit
- [AINXT.md](AINXT.md): AiNxt configuration and live verification
- [ARCHITECTURE.md](ARCHITECTURE.md): pipeline, gating and cache invariants
- [README.md](../README.md): install, model paths and test commands
