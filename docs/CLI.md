# dgate CLI and scan service

The `dgate` command wraps the same `serve.app.scan` as `POST /v1/scan`, with
the hierarchical cascade gate.

The default stack is rules, GLiNER, Mobert8 hint and gated SLM. Mobert8 is an
SLM hint by default. It blocks alone only with `--mobert8-block`. Fast findings
that already force a block skip the remaining detectors. Mask or route findings
run SLM to catch additional PII or injection. Clean prompts run SLM only on a
lexical cue or Mobert8 signal.

The standalone `./dgate` CLI does not have `--confirm-local`. Optional gateway
confirmation (`--confirm-local` / `DGATE_CONFIRM_LOCAL`), org lists and related
gateway controls are documented in [GATEWAY.md](GATEWAY.md).

## Usage

```bash
# from repository root
.venv/bin/python ./dgate --text "email a@b.co" --json
.venv/bin/python ./dgate --file prompt.txt --slm
.venv/bin/python ./dgate --multiline      # finish with a line containing EOF
.venv/bin/python ./dgate --no-gliner --no-slm --no-mobert8 --text "hello" --json  # rules-only
.venv/bin/python ./dgate --text "..." --no-slm               # fast: rules + GLiNER
.venv/bin/python ./dgate --text "..." --always-slm           # force SLM on clean prompts
.venv/bin/python ./dgate --text "..." --no-mobert8           # turn off the Mobert8 hint gate
.venv/bin/python ./dgate --text "..." --slm-overlap-tokens 1024  # faster long-prompt SLM grid
.venv/bin/python ./dgate --text "..." --mobert8-block        # let Mobert8 raise severity or block
.venv/bin/python ./dgate --text "..." --mobert8-mode headtail-mid  # default behaviour
.venv/bin/python ./dgate --text "..." --mobert8-mode window      # full token coverage, slower
.venv/bin/python ./dgate --text "..." --mobert8-device auto|cpu|cuda
.venv/bin/python ./dgate --text "..." --profile local        # opt in to route_local
printf '%s' "$PROMPT" | .venv/bin/python ./dgate
```

Mobert8 thresholds load from the selected run's `onnx/export.json`. You can
override them with `--mobert8-injection-threshold`,
`--mobert8-safety-threshold` and `--mobert8-confidential-threshold`. Overrides
must be finite numbers in `[0, 1]`.

`--mobert8-mode headtail` and `headtail-mid` use one head and tail window plus
one centred middle sample for long prompts. Prompts much longer than about
three times `max_len` extend beyond the sampled windows. `window` covers every
token at a higher pass cost.

Model loads are lazy and per process. On the Spark, GLiNER takes about 4.4 s,
Mobert8 about 4 s and SLM about 10 to 12 s. Later calls reuse them. `--json`
adds `skipped_detectors` and `slm_skipped`.

`./setup.sh` downloads the runtime artifacts into `models/` from Hugging Face
(`vnaemann/guardrail_prmn`) and `Qwen/Qwen3.5-0.8B`. The CLI and benchmark
scripts default to these paths, and both CLI and gateway read the overrides
`DGATE_GLINER_ONNX`, `DGATE_SLM_BASE`, `DGATE_SLM_ADAPTER` and
`DGATE_MOBERT8_RUN`:

- `models/gliner/model.onnx`
- `models/slm-lora` (LoRA adapter, also included in this repository)
- `models/mobert8`
- `models/Qwen3.5-0.8B` (base model; downloaded separately from Hugging Face by `./setup.sh`)

The gateway uses only explicit `DGATE_*` environment/config paths; when those
are unset it runs rules-only. Set the four paths in `.env` or the JSON config
for the full stack.

dgate attaches the LoRA adapter to the base model with PEFT
(`PeftModel.from_pretrained`) when both `DGATE_SLM_BASE` and
`DGATE_SLM_ADAPTER` are set; see [`models/slm-lora/README.md`](../models/slm-lora/README.md)
for a manual attach snippet.

Synthetic SLM training and validation windows are in
[`open-data/slm/`](../open-data/slm/) under CC-BY-4.0. Run `make check-models`
to verify which artifacts are present.

## Actions

| Action | Meaning | `masked_text` | `route` |
|---|---|---|---|
| `allow` | Send prompt unchanged | original text | `false` |
| `mask` | Mask spans with `<TYPE>` tags | masked text | `false` |
| `route_local` | Mask spans and route locally (`--profile local`) | masked text | `true` |
| `block` | Do not send | `null` | `false` |

Secrets are never masked or routed. Detector, gate and policy failures fail
closed to `block`. `INJECTION`, `UNSAFE`, `CONFIDENTIAL` and live `SECRET`
findings are hard blocks. The PIN context detector (`rule:pin_context`) maps to
`SECRET` hard block; postal PIN codes are excluded and private IPs remain
benign. Unknown SLM type labels map to generic PII masks. Other unknown types
and malformed findings fail closed.

## Scan service

`serve.app.make_server(host, port, detectors, costs, ..., context_cache=...,
inference_lock=...)` exposes `POST /v1/scan` and `GET /healthz`. It checks body
size and transfer encoding, enforces `MAX_TEXT_CHARS = 200_000`, validates
requests, adds handler timeouts and uses daemon threads. Pass
`inference_lock=threading.Lock()` when shared model detectors are not
thread-safe.

## Context cache

Pass a `ContextCache` to `serve.app.scan` or `make_server`:

```python
from policy.decision import as_cost_matrix
from serve.app import DetectorSet, scan
from serve.context_cache import ContextCache
from serve.fingerprints import engine_fingerprint

costs_sha = as_cost_matrix("policy/costs.yaml").sha256
fp = engine_fingerprint(
    detectors=["rules"], rules_revision="v51",
    costs_sha=costs_sha, profile="code",
)
cache = ContextCache(overlap_chars=512, ttl_seconds=900, engine_fingerprint=fp)
result = scan(text, "code", DetectorSet(rules=my_rules), "policy/costs.yaml",
              context_cache=cache, engine_fingerprint=fp)
```

Entries are keyed by version, profile, cost matrix SHA, engine fingerprint,
gate marker, prefix SHA-256 and prefix length. Only `allow` results with no
error are cached. Exact repeats skip detectors.

An appended prompt runs the rules detector over the full text and runs model
detectors on the overlap tail plus the suffix. Tail findings are kept and map
back to full offsets. The Mobert8 gate sees the full prompt. The overlap must
be at least 128 characters and defaults to 512. Pass an explicit fingerprint
when configs or models can change.

The gateway turns on this cache by default (`DGATE_CONTEXT_CACHE=true`).
Entries, TTL and overlap are configurable. Valid bearer requests get stats on
`/healthz` under `caches.context_cache`.

## Quickstart

```bash
# from repository root (run ./setup.sh first to download models)
.venv/bin/python ./dgate --text "email a@b.co and Aadhaar 491417776311" --json
.venv/bin/python ./dgate --file prompt.txt --json
.venv/bin/python ./dgate --no-gliner --no-slm --no-mobert8 --text "hello" --json

cp .env.example .env
.venv/bin/python -m serve.gateway --env-file .env --host 127.0.0.1 --port 8080

curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/v1/chat/completions \
  -H "Authorization: Bearer $DGATE_AUTH_TOKEN" -H "Content-Type: application/json" \
  -H "X-DGATE-Chat: demo" \
  -d '{"messages":[{"role":"user","content":"email a@b.co please"}]}'
```

See [GATEWAY.md](GATEWAY.md) for gateway config, audit, org lists, confirmation
and signing details, [AINXT.md](AINXT.md) for AiNxt CLI setup,
[RESULTS.md](RESULTS.md) for measured tables and
[BENCHMARK.md](BENCHMARK.md) for protocol and environment.

## Evaluation scripts

`scripts/score_dev500.py`, `scripts/compute_scorecard.py`,
`scripts/bench_latency.py` and `scripts/bench_context_cache.py` reproduce the
measured tables in [RESULTS.md](RESULTS.md). External summaries are stored in
`results/edge-typed-r95.json` and `results/holdout-expanded-dgate.json`. The
external data sets themselves are not copied here.

`scripts/bench_large.py` builds and runs the 160-prompt large160 benchmark at
2 to 128 KB and compares dgate with OPF base:

```bash
.venv/bin/python scripts/bench_large.py build --out data/generated/bench160.jsonl
.venv/bin/python scripts/bench_large.py run --system dgate \
  --data data/generated/bench160.jsonl \
  --preds /tmp/bench160-dgate-preds.jsonl \
  --timings /tmp/bench160-dgate-timings.jsonl
DGATE_OPF_CHECKPOINT=/path/to/opf-checkpoint \
  .venv/bin/python scripts/bench_large.py run --system opf \
  --data data/generated/bench160.jsonl \
  --preds /tmp/bench160-opf-preds.jsonl \
  --timings /tmp/bench160-opf-timings.jsonl
.venv/bin/python scripts/bench_large.py score \
  --data data/generated/bench160.jsonl \
  --dgate-preds /tmp/bench160-dgate-preds.jsonl \
  --dgate-timings /tmp/bench160-dgate-timings.jsonl \
  --opf-preds /tmp/bench160-opf-preds.jsonl \
  --opf-timings /tmp/bench160-opf-timings.jsonl \
  --out results/bench160.json
```

The generator is deterministic with seed 20261227. The raw JSONL stays under
`data/generated/` (gitignored); only compact metrics go to
`results/bench160.json`. Measurements were produced in the DGX Spark
workspace; see [BENCHMARK.md](BENCHMARK.md#environment).

Public-benchmark smoke-test aggregates are stored in
`results/public-bench.json`. Samples came from AI4Privacy PII-Masking-300k,
HackAPrompt derivative data, Tensor Trust hijacking, InjecAgent, BIPIA and an
AgentDojo dump. Raw prompts were kept outside the tree and none of these sets
were used for tuning.
