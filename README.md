# dgate

dgate is a fail-closed guardrail and privacy gateway for developer prompts. It
detects PII, secrets and prompt injection, masks PII with stable vault-backed
tags, blocks secrets and injection, and sits in front of an OpenAI-compatible
model.

The default stack combines deterministic rules, GLiNER spans, an optional
Mobert8 hint gate, a gated Qwen3.5-0.8B LoRA SLM, an approved-context cache and
an OpenAI-compatible privacy gateway. PII is masked; secrets and hard block
classes are blocked. Detector, policy, cache, vault, audit or egress errors fail
closed to `block`.

## Quick start

From a fresh clone:

```bash
git clone https://github.com/vnaeumann/guardrail_prmn.git
cd guardrail_prmn
./setup.sh
```

`setup.sh` creates `.venv`, installs the project with model extras, downloads
GLiNER, Mobert8, the LoRA adapter and the Qwen3.5-0.8B base model from Hugging
Face into `models/`, and checks that every artifact is present. Models total
about 3.5 GB and download into gitignored paths.

Run the full-stack CLI:

```bash
.venv/bin/python ./dgate --text "email a@b.co" --json
```

No-model smoke test:

```bash
.venv/bin/python ./dgate --no-gliner --no-slm --no-mobert8 \
  --text "email a@b.co" --json
```

Run the gateway:

```bash
cp .env.example .env       # set upstream URL/model/key, auth token, vault key
.venv/bin/python -m serve.gateway --env-file .env --host 127.0.0.1 --port 8080
```

## Models

Models are hosted at
[`vnaemann/guardrail_prmn`](https://huggingface.co/vnaemann/guardrail_prmn) on
Hugging Face.

| Artifact | Path after setup | Source |
|---|---|---|
| GLiNER ONNX | `models/gliner/model.onnx` | `vnaemann/guardrail_prmn` (`gliner/`) |
| Mobert8 runtime | `models/mobert8/` | `vnaemann/guardrail_prmn` (`mobert8/`) |
| SLM LoRA adapter | `models/slm-lora/` | included in this repo and HF (`slm-lora/`) |
| Qwen3.5-0.8B base | `models/Qwen3.5-0.8B/` | `Qwen/Qwen3.5-0.8B` on Hugging Face |

`setup.sh` downloads the matching HF files into those paths (GLiNER uses the
full-precision ONNX export and Mobert8 uses the encoder plus heads-only
weights). On a machine where the base model is already installed elsewhere,
set `DGATE_SLM_BASE` to its path instead. Missing artifacts fail closed; no
model or tokenizer is silently substituted. To retry missing or outdated
downloads:

```bash
.venv/bin/python scripts/bootstrap.py
make check-models
```

For rules-only use, run `./setup.sh --rules-only` (or `make setup ARGS=--rules-only`)
to install only `.[dev]` without downloading models, then pass
`--no-gliner --no-slm --no-mobert8` (or leave gateway model env unset).
`models/README.md` describes the layout, sizes and alternatives.

Large artifacts are not stored in normal git. The HF repo holds them with
LFS-friendly downloads; the GitHub repo includes the small LoRA adapter and
synthetic training data under `open-data/slm/` (CC-BY-4.0).

### Attach the LoRA adapter

`models/slm-lora/` is a PEFT LoRA adapter for Qwen3.5-0.8B. dgate attaches it
automatically with `PeftModel.from_pretrained` when `DGATE_SLM_BASE` and
`DGATE_SLM_ADAPTER` are set. To attach it manually:

```python
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer

base = "models/Qwen3.5-0.8B"
tokenizer = AutoTokenizer.from_pretrained(base, trust_remote_code=True)
model = AutoModelForCausalLM.from_pretrained(
    base, dtype="auto", device_map="auto", trust_remote_code=True
)
model = PeftModel.from_pretrained(model, "models/slm-lora").eval()
```

The adapter config's `base_model_name_or_path` is `models/Qwen3.5-0.8B`; pass
the explicit base path if your copy lives elsewhere. See
[`models/slm-lora/README.md`](models/slm-lora/README.md) for the adapter layout.

## Repository layout

| Path | What is here |
|---|---|
| `dgate` | Executable CLI entry point |
| `setup.sh`, `scripts/bootstrap.py` | One-command environment and model setup |
| `serve/` | Scan pipeline, fusion, cascade, caches, gateway, vault, render, signing, cost routing, org lists, audit, HTTP service |
| `rules/` | Deterministic detectors (India IDs, PAN/Aadhaar/card/UPI/email, secrets, injection, confidential terms, normalization) |
| `policy/` | Canonical type table, cost matrix, hard-rule policy, model configs and policy tests |
| `eval/` | Taxonomy, span/action scoring, scorecard and evaluation tests |
| `slm/`, `model/` | SLM runtime/quote mapping and model chunking helpers |
| `datagen/` | Synthetic data generators, negative controls, SLM window builder and tests |
| `scripts/` | Benchmarks, dev500/large160/Pramaan-style fixtures, bootstrap and model checker |
| `tests/` | Top-level CLI, benchmark, dataset, setup and script tests |
| `docs/` | Architecture, gateway, CLI, benchmark, impact, compliance, governance, accountability, usability, security and submission docs; diagrams and example config |
| `data/dev500/` | Synthetic dev500 benchmark rows and manifest |
| `results/` | Compact measured JSON artifacts |
| `open-data/slm/` | Open synthetic SLM training/validation windows, manifest, verifier and CC-BY-4.0 licence |
| `models/` | Downloaded/runtime models; `models/slm-lora/` is tracked, large weights are gitignored |
| `archive/` | Local-only historical versions; never pushed |

`.env`, local model weights, `runs/`, `audit/`, generated data, raw prediction
streams, caches and virtual environments are gitignored.

## Install manually

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev,models,slm]"   # use ".[dev]" for rules-only
make test
```

`make setup` is equivalent to `./setup.sh`. `make test` runs the test suite
without a GPU; tokenizer-gated corpus tests skip when the Qwen tokenizer is
absent.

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
# uncomment DGATE_GLINER_ONNX/SLM_BASE/SLM_ADAPTER/MOBERT8_RUN for full stack;
# without model paths the gateway runs rules-only
.venv/bin/python -m serve.gateway --env-file .env --host 127.0.0.1 --port 8080
```

Optional gateway flags: `--confirm-local` requires
`x-dgate-confirm: local` or `x-ainxt-confirm: local` before `LOCAL` routing;
`--display-gate` restricts full restore to plain prose lines for the
originating principal; `--audit-log PATH` overrides audit output. See
[`docs/GATEWAY.md`](docs/GATEWAY.md).

## Tests and benchmarks

```bash
make test
make check-models
.venv/bin/python scripts/bench_pramaan.py build --out data/generated/pramaan-style.jsonl
.venv/bin/python scripts/bench_pramaan.py run --data data/generated/pramaan-style.jsonl \
  --out results/pramaan-style-bench.json
```

Measurements were recorded on the DGX Spark environment in
[`docs/BENCHMARK.md`](docs/BENCHMARK.md) and [`docs/RESULTS.md`](docs/RESULTS.md).
All fixture values are synthetic; no sealed data is read.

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
