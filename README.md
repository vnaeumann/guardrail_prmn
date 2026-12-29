# dgate

dgate is a fail-closed guardrail and privacy gateway for developer prompts. It
finds PII, secrets and prompt injection, masks PII with stable vault-backed
tags, blocks secrets and injection, and sits in front of an OpenAI-compatible
model.

The active project is [`dgate/`](dgate/). The default stack combines
deterministic rules, GLiNER spans, an optional Mobert8 hint gate, a gated
Qwen3.5-0.8B LoRA SLM, an approved-context cache and an OpenAI-compatible
gateway. PII is masked, secrets and hard block classes are blocked, and
detector, policy, cache, vault, audit or egress errors fail closed to `block`.
Unknown SLM type labels become generic PII masks and are not cached. The PIN
context detector (`rule:pin_context`) maps to a `SECRET` hard block, postal PIN
codes are excluded, and private IPs remain benign.

## Layout

| Path | What |
|---|---|
| `dgate/` | Active project: code, tests, policy, dev500, results, docs, diagrams and open synthetic SLM data |
| `archive/` | Local-only archive, ignored by git: old versions `v1` to `v5.1`, `v4.5`, `v4.75`, `v5oai`, `pre-update`, `PACKAGING.md` |
| `HOW_TO_RUN.md` | Install, model paths, CLI, gateway and test commands |
| `AGENTS.md` | Operating rules for this machine |
| `until_now.md` | Current handoff and open work |
| `results1234.md` | Short results summary with links to canonical tables |

Local model artifacts are not committed. On the Spark, `dgate/runs` is a local,
gitignored symlink to `../archive/v5.1/runs`. On another machine, place the
detector artifacts under `dgate/runs/...` or set `DGATE_GLINER_ONNX`,
`DGATE_SLM_BASE`, `DGATE_SLM_ADAPTER` and `DGATE_MOBERT8_RUN` explicitly. The
Qwen3.5-0.8B LoRA adapter is a local gitignored artifact and is not tracked in
git; local zip archives were deleted. The Qwen3.5-0.8B base model is installed
separately and pointed to by `DGATE_SLM_BASE`. Synthetic SLM training and
validation windows are in [`dgate/open-data/slm/`](dgate/open-data/slm/) under
CC-BY-4.0. The repository contains `dgate/` and the root docs, not `archive/`.

## Install and run

```bash
# from the repository root
python3 -m venv .venv
.venv/bin/pip install -e "dgate[dev]"             # tests + rules-only gateway
.venv/bin/pip install -e "dgate[dev,models,slm]"   # optional full detector stack
make dgate-test                                    # 367 tests; tokenizer tests skip if absent

cd dgate
cp .env.example .env            # set upstream, auth token, vault key, model paths
../.venv/bin/python -m serve.gateway --env-file .env --host 127.0.0.1 --port 8080
```

Scan one prompt with the CLI:

```bash
cd dgate
# needs local model artifacts; add --no-gliner --no-slm --no-mobert8 for rules-only
../.venv/bin/python ./dgate --text "email a@b.co" --json
```

The gateway supports optional confirmation before `LOCAL` routing
(`--confirm-local` or `DGATE_CONFIRM_LOCAL=true`) using `x-dgate-confirm: local`
or `x-ainxt-confirm: local`; otherwise `LOCAL` follows the configured policy.
The standalone `./dgate` CLI does not have `--confirm-local`.

To use `ainxt-cli`, add `[model.dgate]` with
`base_url = "http://127.0.0.1:8080/v1"`, `api_backend = "chat_completions"`
and `env_key = "AINXT_API_KEY"`. Export `AINXT_API_KEY` with the same value as
`DGATE_AUTH_TOKEN`. See [`dgate/docs/AINXT.md`](dgate/docs/AINXT.md).

## Results at a glance

Results were refreshed on 27 December 2026 after the hardening pass and the
SLM unknown-label fallback using taxonomy v5.1.4. Existing 27 December 2026
artifacts were produced in the DGX Spark workspace: NVIDIA DGX Spark, aarch64,
20 logical CPUs (Cortex-X925/A725), 121 GiB RAM, NVIDIA GB10 (driver
580.178.04), Linux 7.0.0-1019-nvidia, Ubuntu 24.04.5 LTS, Python 3.14.9. New runs
embed environment metadata; see [`dgate/docs/BENCHMARK.md`](dgate/docs/BENCHMARK.md#environment)
for full versions. See [`dgate/docs/RESULTS.md`](dgate/docs/RESULTS.md) for
method, per-size tables and provenance.

Measured scorecard metrics: edge exact F1 0.876, edge typed P@R95 0.788,
dev500 strict F1 0.953, hard-negative over-mask 0.027, hard-negative
over-block 0.133, secret span F1 0.957, secret full-value leak 0/136, and
fast-block p95 0.094/0.186 s at 64/128 KB.

- dev500 default: action 0.972, strict F1 0.953, exact F1 0.959, secret
  full-value leak 0/136, overall row leak 0.0054 (2 rows).
- Edge 544 rows: exact F1 0.876, strict typed F1 0.873, typed P@R95 0.788.
  Maximum strict typed recall is 0.978.
- Holdout_expanded: P 0.985 / R 0.634 / F1 0.771. Five of 70 rows fail closed
  with `slm:QuoteMapError` and return no spans. The five added PII types have
  recall 0.128 to 0.487.
- Large-prompt benchmark (`large160`, 160 new prompts from 2 to 128 KB):
  action accuracy 0.869 vs OPF base 0.700. Strict F1 0.925 vs 0.464. Mean
  latency 1.97 s vs 0.88 s. p95 11.35 s vs 2.63 s.
- Fast-block latency: 64/128 KB p95 0.094/0.186 s. PII deep path p95
  9.17/15.68 s.
- Approved-context prefix cache: 1.913× (2,753 to 1,439 ms, 575 chars scanned
  vs 16,433). SLM window cache: 2,020 to 4.9 ms repeat.
- Public benchmark smoke tests: AI4Privacy 300k sample strict F1 0.320 vs OPF
  base 0.339, with 3 rows with `slm:QuoteMapError` (down from 31 after the
  unknown-label fallback). On sampled public injection sets, rules-only block
  rates are 0% to 8% and dgate block rates are 0% to 26.5%.
- ainxt live check: 18/18 prompts with expected outcomes against Ollama Cloud
  `gpt-oss:20b` on 22 December 2026.

The names `v5.2`, `v6` and `v57` in historical artifact files and fields are
historical; the product is dgate.

## Docs

- [`HOW_TO_RUN.md`](HOW_TO_RUN.md): install, model paths, CLI, gateway and tests
- [`dgate/README.md`](dgate/README.md): quick start, layout and current scope
- [`dgate/docs/ABOUT.md`](dgate/docs/ABOUT.md): project overview and policy model
- [`dgate/docs/USABILITY.md`](dgate/docs/USABILITY.md): install, configure and run guide
- [`dgate/docs/ACCOUNTABILITY.md`](dgate/docs/ACCOUNTABILITY.md): audit, provenance and accountability
- [`dgate/docs/COMPLIANCE.md`](dgate/docs/COMPLIANCE.md): technical controls and compliance notes
- [`dgate/docs/GOVERNANCE.md`](dgate/docs/GOVERNANCE.md): policy, change control and open data
- [`dgate/docs/SECURITY_HARDENING.md`](dgate/docs/SECURITY_HARDENING.md): threat model and hardening controls
- [`dgate/docs/SCALABILITY.md`](dgate/docs/SCALABILITY.md): deployment envelope, caps and measured scaling
- [`dgate/docs/BENCHMARK.md`](dgate/docs/BENCHMARK.md): benchmark protocol, environment and reproduction
- [`dgate/docs/IMPACT.md`](dgate/docs/IMPACT.md): measured impact and external reference lines
- [`dgate/docs/SUBMISSION.md`](dgate/docs/SUBMISSION.md): submission-style project overview
- [`dgate/docs/AINXT.md`](dgate/docs/AINXT.md): AiNxt CLI setup, test table and cache evidence
- [`dgate/docs/GATEWAY.md`](dgate/docs/GATEWAY.md): config, HTTP API, vault and audit
- [`dgate/docs/ARCHITECTURE.md`](dgate/docs/ARCHITECTURE.md): pipeline, gating, caches and gateway design
- [`dgate/docs/CLI.md`](dgate/docs/CLI.md): CLI, scan service, benchmarks and cache API
- [`dgate/docs/RESULTS.md`](dgate/docs/RESULTS.md): measured tables, large-prompt and public benchmarks and current scope
- [`dgate/docs/COMPARISON.md`](dgate/docs/COMPARISON.md): archived versions and OPF baseline
- [`dgate/docs/DEV500-BENCHMARK.md`](dgate/docs/DEV500-BENCHMARK.md): benchmark composition and slices
- [`dgate/docs/SCORECARD-V52.md`](dgate/docs/SCORECARD-V52.md): measured scorecard metrics and definitions
- [`dgate/SNAPSHOT.md`](dgate/SNAPSHOT.md): included and excluded repository scope
- [`dgate/open-data/slm/`](dgate/open-data/slm/): synthetic SLM train/val data, CC-BY-4.0
- [`results1234.md`](results1234.md): root results summary
- [`until_now.md`](until_now.md): current handoff
