# How to run dgate

These steps work from a repository checkout with the model artifacts supplied
locally under `dgate/runs/`, or from a deploy bundle with the same layout. The
Qwen3.5-0.8B LoRA adapter is a local gitignored artifact and is not tracked in
git; local zip archives were deleted. The Qwen3.5-0.8B base model is installed
separately and pointed to by `DGATE_SLM_BASE`. Synthetic SLM training and
validation windows are in
[`dgate/open-data/slm/`](dgate/open-data/slm/) under CC-BY-4.0.

## 1. Install

From the directory containing `dgate/`:

```bash
python3 -m venv .venv
.venv/bin/pip install -e "dgate[dev,models,slm]"
```

Use `dgate[dev]` only for tests or a rules-only gateway without local models.

## 2. Configure model paths

Run the CLI and gateway from `dgate/`. With artifacts under `dgate/runs/`:

```bash
cd dgate
export DGATE_GLINER_ONNX=runs/m2/edge-epoch2/onnx/model.onnx
export DGATE_SLM_BASE=/path/to/Qwen3.5-0.8B  # install Qwen3.5-0.8B separately
export DGATE_SLM_ADAPTER=runs/slm/lora-v51-gc-2026-12-14
export DGATE_MOBERT8_RUN=runs/m1/control-2026-12-13
```

On the Spark checkout, `runs` links to `../archive/v5.1/runs`, so use the same
`runs/...` paths and set `DGATE_SLM_BASE=/home/vna/models/Qwen3.5-0.8B`. The
Qwen3.5-0.8B base model is installed separately, not part of the repository or
deploy bundle.

Missing artifacts fail closed. Use an explicit rules-only invocation when
models are not available.

## 3. CLI scan

Full default stack:

```bash
cd dgate
../.venv/bin/python ./dgate --text "email a@b.co" --json
```

Rules-only, no model files required:

```bash
cd dgate
../.venv/bin/python ./dgate --no-gliner --no-slm --no-mobert8 \
  --text "email a@b.co" --json
```

Other useful forms:

```bash
../.venv/bin/python ./dgate --file prompt.txt --json
../.venv/bin/python ./dgate --text "email a@b.co" --no-slm --json
```

## 4. Gateway

Create `.env` locally; it is never bundled or committed.

```bash
cd dgate
cp .env.example .env

# Generate a vault key
python3 -c 'import os,base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())'
```

Edit `.env` and set at least:

```dotenv
DGATE_UPSTREAM_URL=https://your-upstream.example/v1/chat/completions
DGATE_UPSTREAM_MODEL=your-model-name
DGATE_UPSTREAM_API_KEY=replace-with-your-api-key
DGATE_AUTH_TOKEN=replace-with-a-long-random-token
DGATE_PRINCIPAL=alice
DGATE_VAULT_KEY=replace-with-32-byte-hex-or-base64

# Full local detector stack (omit for rules-only):
DGATE_GLINER_ONNX=runs/m2/edge-epoch2/onnx/model.onnx
DGATE_SLM_BASE=/path/to/Qwen3.5-0.8B
DGATE_SLM_ADAPTER=runs/slm/lora-v51-gc-2026-12-14
DGATE_MOBERT8_RUN=runs/m1/control-2026-12-13
```

`DGATE_SLM_BASE` must point to a separately installed Qwen3.5-0.8B model.

Start the gateway:

```bash
cd dgate
../.venv/bin/python -m serve.gateway --env-file .env --host 127.0.0.1 --port 8080
```

Confirmation before `LOCAL` routing is optional. Start the gateway with
`--confirm-local` or set `DGATE_CONFIRM_LOCAL=true` to require
`x-dgate-confirm: local` or `x-ainxt-confirm: local`; otherwise `LOCAL` follows
the configured policy. The standalone `./dgate` CLI does not have
`--confirm-local`. Organization lists use `DGATE_ORG_CODENAMES`,
`DGATE_ORG_CUSTOMERS` and `DGATE_ORG_HOSTS`; see `dgate/docs/GATEWAY.md`.

Test it in another terminal:

```bash
curl -s http://127.0.0.1:8080/healthz

curl -s http://127.0.0.1:8080/healthz \
  -H "Authorization: Bearer $DGATE_AUTH_TOKEN"

curl -s http://127.0.0.1:8080/v1/chat/completions \
  -H "Authorization: Bearer $DGATE_AUTH_TOKEN" \
  -H "Content-Type: application/json" \
  -H "X-DGATE-Chat: demo" \
  -d '{"messages":[{"role":"user","content":"email a@b.co please"}]}'
```

`DGATE_VAULT_KEY` must be 32 bytes as 64 hex characters or URL-safe base64.
There is no default upstream host or model. See `dgate/docs/GATEWAY.md` for
the full environment and JSON config, lanes, vault, signing, audit and
confirmation details.

## 5. Tests

From the repository-or-bundle root, point `SLM_TOKENIZER` at the separately
installed Qwen3.5-0.8B model to run the tokenizer-gated tests:

```bash
SLM_TOKENIZER=/path/to/Qwen3.5-0.8B make dgate-test
```

Without the tokenizer, the 13 tokenizer-gated corpus tests skip and the rest
of the 367 tests still run.

## 6. Layout

- `dgate/dgate`: CLI entry point
- `dgate/serve/`: scanner, cascade, caches, gateway, vault, rendering, signing, cost and audit
- `dgate/rules/`, `dgate/policy/`, `dgate/eval/`, `dgate/slm/`: detectors, policy, scoring and SLM runtime
- `dgate/scripts/`: benchmark, dev500 and large-prompt runners
- `dgate/runs/`: runtime detector models (GLiNER, Mobert8, local gitignored SLM LoRA adapter)
- Qwen3.5-0.8B base model: installed separately; set `DGATE_SLM_BASE`
- `dgate/open-data/slm/`: synthetic SLM train/val data, CC-BY-4.0
- `dgate/docs/`: CLI, gateway, architecture, results, submission and operating docs

Secrets always block and are never masked. `.env`, audit/vault files, caches,
sealed data and historical training checkpoints are not part of the bundle.

## Docs

- [`dgate/docs/ABOUT.md`](dgate/docs/ABOUT.md), [`USABILITY.md`](dgate/docs/USABILITY.md)
- [`ACCOUNTABILITY.md`](dgate/docs/ACCOUNTABILITY.md), [`COMPLIANCE.md`](dgate/docs/COMPLIANCE.md)
- [`GOVERNANCE.md`](dgate/docs/GOVERNANCE.md), [`SECURITY_HARDENING.md`](dgate/docs/SECURITY_HARDENING.md)
- [`SCALABILITY.md`](dgate/docs/SCALABILITY.md), [`BENCHMARK.md`](dgate/docs/BENCHMARK.md)
- [`IMPACT.md`](dgate/docs/IMPACT.md), [`SUBMISSION.md`](dgate/docs/SUBMISSION.md)
- [`dgate/open-data/slm/`](dgate/open-data/slm/) (CC-BY-4.0)
