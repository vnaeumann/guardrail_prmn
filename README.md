# dgate

dgate is a fail-closed guardrail and privacy gateway for developer prompts. It
detects PII, secrets and prompt injection, masks PII with stable vault-backed
tags, blocks secrets and injection, and sits in front of an OpenAI-compatible
model.

The default stack combines deterministic rules, optional GLiNER spans, an
optional Mobert8 hint gate, a gated Qwen3.5-0.8B LoRA SLM, an approved-context
cache and an OpenAI-compatible privacy gateway. PII is masked; secrets and hard
block classes are blocked. Detector, policy, cache, vault, audit or egress
errors fail closed to `block`.

## Repository layout

This is a standard flat Python project: installable package, CLI, tests,
scripts, docs, open data and runtime artifacts live at the repository root.

| Path | What is here |
|---|---|
| `dgate` | Executable CLI entry point (`./dgate --text ...`) |
| `serve/` | Core scan pipeline, fusion, cascade, caches, gateway, vault, render, signing, cost routing, org lists, audit, HTTP service |
| `rules/` | Deterministic detectors (India IDs, PAN/Aadhaar/card/UPI/email, secrets, injection, confidential terms, normalization) |
| `policy/` | Canonical type table, cost matrix, hard-rule policy, model labels/configs and policy tests |
| `eval/` | Taxonomy, span/action scoring, scorecard and evaluation tests |
| `slm/`, `model/` | SLM runtime/quote mapping and model chunking helpers |
| `datagen/` | Synthetic data generators, negative controls, SLM window builder and their tests |
| `scripts/` | Benchmark runners, dev500/large160/Pramaan-style fixtures, model checker |
| `tests/` | Top-level CLI, benchmark, dataset and script tests |
| `docs/` | Architecture, gateway, CLI, benchmark, impact, compliance, governance, accountability, usability, security and submission docs; diagrams and example config |
| `data/dev500/` | Synthetic dev500 benchmark rows and manifest |
| `results/` | Compact measured JSON artifacts (no raw prompts or values) |
| `open-data/slm/` | Open synthetic SLM training/validation windows, manifest, verifier and CC-BY-4.0 licence |
| `models/` | Included SLM LoRA adapter (`models/slm-lora/`) and model setup notes; large models are installed separately |
| `runs/` | Local-only gitignored runtime artifacts for GLiNER/Mobert8 |
| `archive/` | Local-only gitignored historical versions; never pushed |
| `.github/workflows/` | Optional CI workflow (local example) |

Local environment/config files (`.env`, `truth.txt`, generated data, raw
prediction streams, caches and virtual environments) are gitignored.

## Install

From the repository root:

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"             # tests + rules-only runtime
.venv/bin/pip install -e ".[dev,models,slm]"   # optional full model stack
make test
```

`make test` runs the test suite without a GPU. Tokenizer-gated corpus tests
skip when the Qwen tokenizer is not present; the remaining tests run.

## Run without any model weights

Rules-only mode needs no external model files:

```bash
.venv/bin/python ./dgate --no-gliner --no-slm --no-mobert8 \
  --text "email a@b.co" --json
```

The gateway is also rules-only when no model path variables are set:

```bash
cp .env.example .env       # set upstream URL/model/key, auth token, vault key
.venv/bin/python -m serve.gateway --env-file .env --host 127.0.0.1 --port 8080
```

## Models: what ships and how to run the full stack

The repository includes the small **LoRA adapter** at `models/slm-lora/`
(~42 MB). It does **not** include the base Qwen3.5-0.8B weights (~1.7 GB) or the
large detector artifacts; see [`models/README.md`](models/README.md).

| Mode | Required artifacts | Setup |
|---|---|---|
| Rules-only | none | `pip install -e ".[dev]"`; use `--no-gliner --no-slm --no-mobert8` or no gateway model env |
| Rules + SLM | Qwen3.5-0.8B base + included LoRA | Install base at `models/Qwen3.5-0.8B/` (or set `DGATE_SLM_BASE`); set `DGATE_SLM_ADAPTER=models/slm-lora`; `pip install -e ".[dev,slm]"` |
| Full stack | above + GLiNER ONNX + Mobert8 | Place large artifacts under `runs/` or set `DGATE_GLINER_ONNX` / `DGATE_MOBERT8_RUN` to external object storage, release assets, Hugging Face or Git LFS; `pip install -e ".[dev,models,slm]"` |

The base Qwen3.5-0.8B model must be obtained from your approved model source
and pointed to by `DGATE_SLM_BASE`. The larger detector artifacts are kept out
of git because of size; `models/README.md` gives the exact paths and
alternatives. Missing artifacts fail closed; no model or tokenizer is silently
substituted. Run `make check-models` to see which artifacts are present.

```bash
# full-stack CLI example
export DGATE_SLM_BASE=models/Qwen3.5-0.8B
export DGATE_SLM_ADAPTER=models/slm-lora
export DGATE_GLINER_ONNX=runs/m2/edge-epoch2/onnx/model.onnx
export DGATE_MOBERT8_RUN=runs/m1/<mobert8-run>
.venv/bin/python ./dgate --text "email a@b.co" --json
```

## Gateway

The gateway exposes OpenAI-compatible `POST /v1/chat/completions`,
`GET /v1/models` and `GET /healthz` with bearer auth, strict field allowlists,
tool/function passthrough, buffered SSE, stable `<TYPE_N>` tags, encrypted
vault, author/partial restore, upgrade-only lanes
(`CLEAN < MASK < LOCAL < BLOCK`), org lists, signed outbound requests,
cost-aware provider selection and value-free audit.

```bash
cp .env.example .env
# edit .env: upstream URL/model/key, DGATE_AUTH_TOKEN, DGATE_VAULT_KEY
.venv/bin/python -m serve.gateway --env-file .env --host 127.0.0.1 --port 8080
```

Optional gateway flags: `--confirm-local` requires
`x-dgate-confirm: local` or `x-ainxt-confirm: local` before `LOCAL` routing;
`--display-gate` restricts full restore to plain prose lines for the
originating principal; `--audit-log PATH` overrides audit output. See
[`docs/GATEWAY.md`](docs/GATEWAY.md).

## Tests and fixtures

```bash
make test
make check-models
.venv/bin/python scripts/bench_pramaan.py build --out data/generated/pramaan-style.jsonl
.venv/bin/python scripts/bench_pramaan.py run --data data/generated/pramaan-style.jsonl \
  --out results/pramaan-style-bench.json
```

Measurements are recorded on the DGX Spark environment in
[`docs/BENCHMARK.md`](docs/BENCHMARK.md) and [`docs/RESULTS.md`](docs/RESULTS.md).
All fixture values are synthetic; no sealed data is read.

## Open data

Synthetic SLM training/validation windows are in
[`open-data/slm/`](open-data/slm/) under CC-BY-4.0 with a manifest, README and
verification script (`python3 open-data/slm/verify.py`).

## Docs

| File | Contents |
|---|---|
| [`docs/ABOUT.md`](docs/ABOUT.md) | Project overview, policy model and measured snapshot |
| [`docs/USABILITY.md`](docs/USABILITY.md) | Install, configure and run guide |
| [`docs/ACCOUNTABILITY.md`](docs/ACCOUNTABILITY.md) | Audit fields, accounting, provenance and reproducibility |
| [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md) | Technical privacy/compliance controls and scope |
| [`docs/GOVERNANCE.md`](docs/GOVERNANCE.md) | Policy hierarchy, change control and open decisions |
| [`docs/SCALABILITY.md`](docs/SCALABILITY.md) | Limits, deployment envelope, throughput and org-list scaling |
| [`docs/SECURITY_HARDENING.md`](docs/SECURITY_HARDENING.md) | Threat model and hardening controls |
| [`docs/BENCHMARK.md`](docs/BENCHMARK.md) | Benchmark protocol, environment and results |
| [`docs/IMPACT.md`](docs/IMPACT.md) | Measured impact and scalability arithmetic |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Pipeline, gating, caches, vault and gateway design |
| [`docs/GATEWAY.md`](docs/GATEWAY.md) | Gateway env/JSON config, HTTP API, vault and audit |
| [`docs/CLI.md`](docs/CLI.md) | CLI flags, scan service, cache API and benchmark commands |
| [`docs/AINXT.md`](docs/AINXT.md) | AiNxt CLI configuration and live check |
| [`docs/RESULTS.md`](docs/RESULTS.md) | Canonical measured tables and provenance |
| [`docs/SUBMISSION.md`](docs/SUBMISSION.md) | Submission-style project summary |
