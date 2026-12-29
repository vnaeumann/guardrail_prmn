# AGENTS.md: DGX Spark operating rules

Read this file first. It lists what exists, what is safe to run and what you
must stop and report.

## Workspace layout

The repository root holds the active deliverable, `dgate/`, plus root docs.
Older versions live in `archive/` on this machine only. `archive/` is
gitignored and is never pushed.

| Path | State | What |
|---|---|---|
| `dgate/` | active | Guardrail core, caches, privacy gateway, CLI, tests, dev500, results and docs |
| `archive/` | local-only | Historical `v1` to `v5.1`, `v4.5`, `v4.75`, `v5oai`, `pre-update`, `PACKAGING.md`, plus model runs under `archive/v5.1/runs` |
| `README.md` | root | Project entry point and docs map |
| `until_now.md` | root | Current handoff and open work |
| `results1234.md` | root | Short results summary |
| `Makefile` | root | `make dgate-test`, plus archived-version recipes that point at `archive/` |

`dgate/runs` is a local, gitignored symlink to `../archive/v5.1/runs`. Do not
edit frozen archive versions. Fixes belong in `dgate/`.

## Read order

1. [`README.md`](README.md) and [`until_now.md`](until_now.md)
2. [`dgate/README.md`](dgate/README.md)
3. [`dgate/docs/ARCHITECTURE.md`](dgate/docs/ARCHITECTURE.md)
4. [`dgate/docs/GATEWAY.md`](dgate/docs/GATEWAY.md)
5. [`dgate/docs/AINXT.md`](dgate/docs/AINXT.md)
6. [`dgate/docs/CLI.md`](dgate/docs/CLI.md)
7. [`dgate/docs/RESULTS.md`](dgate/docs/RESULTS.md)
8. [`dgate/docs/COMPARISON.md`](dgate/docs/COMPARISON.md)
9. [`dgate/docs/DEV500-BENCHMARK.md`](dgate/docs/DEV500-BENCHMARK.md)
10. [`dgate/docs/SCORECARD-V52.md`](dgate/docs/SCORECARD-V52.md)
11. [`dgate/SNAPSHOT.md`](dgate/SNAPSHOT.md)

Additional docs: [`dgate/docs/ABOUT.md`](dgate/docs/ABOUT.md),
[`USABILITY.md`](dgate/docs/USABILITY.md),
[`ACCOUNTABILITY.md`](dgate/docs/ACCOUNTABILITY.md),
[`COMPLIANCE.md`](dgate/docs/COMPLIANCE.md),
[`GOVERNANCE.md`](dgate/docs/GOVERNANCE.md),
[`SECURITY_HARDENING.md`](dgate/docs/SECURITY_HARDENING.md),
[`SCALABILITY.md`](dgate/docs/SCALABILITY.md),
[`BENCHMARK.md`](dgate/docs/BENCHMARK.md),
[`IMPACT.md`](dgate/docs/IMPACT.md),
[`SUBMISSION.md`](dgate/docs/SUBMISSION.md) and
[`dgate/open-data/slm/`](dgate/open-data/slm/) (synthetic SLM train/val data,
CC-BY-4.0).

## Current state (2026-12-29)

- Tests: 367 passed with `make dgate-test`. `.venv` has the dev, model and SLM
  extras. `.venv-train` has `cryptography`. Thirteen tokenizer-gated corpus
  tests skip on machines without the local Qwen tokenizer. Gateway parity
  tests are in `serve/tests/test_gateway_parity.py`.
- Measurement environment: NVIDIA DGX Spark, aarch64, 20 logical CPUs
  (Cortex-X925/A725), 121 GiB RAM, NVIDIA GB10 (driver 580.178.04), Linux
  7.0.0-1019-nvidia, Ubuntu 24.04.5 LTS, Python 3.14.9. Existing 27 December 2026
  artifacts were produced in this workspace; new runs embed environment
  metadata. See [`dgate/docs/BENCHMARK.md`](dgate/docs/BENCHMARK.md#environment).
- Default stack: rules + GLiNER + Mobert8 hint + gated Qwen3.5-0.8B LoRA SLM.
  Mobert8 is hint-only unless `--mobert8-block` or `DGATE_MOBERT8_BLOCK=1`.
  The default `headtail` mode adds one centred middle sample for long prompts.
  `window` covers every token at higher cost.
- Hard blocks: `INJECTION`, `UNSAFE`, `CONFIDENTIAL` and live `SECRET`
  findings always block. PIN context (`rule:pin_context`) maps to `SECRET`
  hard block; postal PIN codes are excluded; private IPs remain benign. Secrets
  are never masked, routed or restored, even with a custom cost matrix.
  Malformed SLM output and unmappable quotes fail closed. Unknown SLM type
  labels become generic PII masks and are not cached.
- Taxonomy: `eval/taxonomy.yaml` is v5.1.4 with additive runtime aliases and
  canonical `PII`, `SSN` and `NATIONAL_ID`. All benchmarks were refreshed on
  27 December 2026 using v5.1.4. dev500 gold was built under v5.1.2 rules. The
  names `v5.2`, `v6` and `v57` in historical artifact files and fields are
  historical; the product is dgate.
- Scorecard metrics: edge exact F1 0.876, edge typed P@R95 0.788, dev500 strict
  F1 0.953, hard-negative over-mask 0.027, hard-negative over-block 0.133,
  secret span F1 0.957, secret full-value leak 0/136, fast-block p95
  0.094/0.186 s at 64/128 KB. Holdout_expanded F1 0.771.
- large160 (new, 160 prompts from 2 to 128 KB): dgate action accuracy 0.869,
  strict F1 0.925, mean 1.97 s, p95 11.35 s. OPF base action accuracy 0.700,
  strict F1 0.464, mean 0.88 s, p95 2.63 s.
- dev500 (synthetic developer benchmark): full default action 0.972, strict
  F1 0.953, exact F1 0.959, secret full-value leak 0/136, overall row leak
  0.0054 (2 rows). Manifest has 433 raw spans; 352 scored, 81 INJECTION spans
  excluded. One raw SLM row fails closed with `QuoteMapError` and does not
  reach the default gate.
- External checks: edge 544 rows exact F1 0.876, strict typed F1 0.873, typed
  P@R95 0.788. Holdout_expanded F1 0.771 (P 0.985 / R 0.634); 5 of 70 rows
  fail closed on `slm:QuoteMapError` and return no spans.
- Caches: context prefix cache 1.913× (2753 to 1439 ms, 575 chars scanned vs
  16,433). SLM window cache 2019.6 to 4.9 ms repeat. Gateway turns on
  `ContextCache` by default (`DGATE_CONTEXT_CACHE*`). Prefix hits also run a
  full-text rules check and keep overlap-tail findings.
- Latency: secret fast-block p95 0.006/0.094/0.186 s at 4/64/128 KB. PII deep
  path p95 3.416/9.169/15.681 s. The rules fast block skips GLiNER, Mobert8 and
  SLM.
- Org matcher cached: measured p50 ~0.166 ms / p95 ~0.169 ms for 5,000
  codenames on DGX Spark.
- Gateway: bearer auth, OpenAI-compatible `/v1/chat/completions` with buffered
  SSE, `/v1/models`, tool/function/tool-call passthrough, strict request
  allowlists, JSON-safe tool argument restore, lanes, encrypted vault with
  AAD-origin binding when provided, author and partial restore, optional
  `display_gate` (`--display-gate` / `DGATE_DISPLAY_GATE`), org codenames
  (`DGATE_ORG_CODENAMES`), customers (`DGATE_ORG_CUSTOMERS`) and internal hosts
  (`DGATE_ORG_HOSTS`) with admin `Gateway.update_org_lists`, literal-aware
  LOCAL routing for codenames/customers (hosts always masked), optional
  confirmation (`--confirm-local` / `DGATE_CONFIRM_LOCAL` requiring
  `x-dgate-confirm: local` or `x-ainxt-confirm: local` before LOCAL; otherwise
  LOCAL follows configured policy), signed outbound requests with
  committed-history verification (`serve/signing.py`), cost-aware stickiness
  (`serve/cost.py::decide_switch` when sticky provider has explicit
  `cache_read_cost`/`cache_write_cost`), egress re-scan over the complete
  outbound payload, value-free audit and branching chat-prefix cache. Audit
  fields include `tenant`, `event`, `lane_changed`, `values_protected`,
  `policy_fp`, `request_sequence` and `signed`; confirmation events are
  `confirmation_requested` and `user_confirmed`. The standalone `./dgate` CLI
  does not have `--confirm-local`.
- ainxt live check: `ainxt 1.0.0` + dgate full stack + Ollama Cloud
  `gpt-oss:20b` produced expected outcomes on 18/18 prompts on 22 December
  2026, before the hardening pass and before the benchmark refresh. See
  [`dgate/docs/AINXT.md`](dgate/docs/AINXT.md) and
  `dgate/results/ainxt-live-tests.json`.
- Public benchmark smoke tests (27 December 2026, small samples, no tuning):
  AI4Privacy 300k strict F1 0.320 for dgate vs 0.339 for OPF base, with 3 rows
  with `slm:QuoteMapError` (down from 31 after the unknown-label fallback).
  Rules-only block rate is 0% to 8% on HackAPrompt, Tensor Trust, InjecAgent,
  BIPIA and AgentDojo samples, and dgate block rate is 0% to 26.5%. Aggregates
  are in `dgate/results/public-bench.json` and
  [`dgate/docs/RESULTS.md`](dgate/docs/RESULTS.md).

## Hard rules

- Never train on the sealed set. Do not read the sealed set without final
  candidate sign-off.
- Do not train or tune on dev500, edge or holdout sets. Record external results
  as measured and include scope notes.
- Do not edit `archive/`. It is the rollback baseline.
- Do not use a frontier teacher's output without written permission. Record
  teacher and licence in every batch manifest.
- Do not put raw values, value prefixes or value hashes in logs, reports or
  filenames. Test values in docs must be fabricated placeholders.
- Do not copy `.env` files, `GUARDRAIL_SECRET`, the Ollama key or audit logs off
  the Spark. Create secrets locally. `.env` stays gitignored with mode `0600`.
- No default local model or provider host. Runtime paths and hosts must be
  explicit. Missing config fails closed.
- One seed for the first M1 run. Three seeds only for the final candidate.
- If a wheel, model or data set is missing, stop and report. Do not silently
  substitute another base model, tokenizer or data source.
- Fail closed: detector, policy, cache, vault, audit or egress errors block.

## Environment and commands

```bash
cd /home/vna/jev-guardrails-fintech

# Test suite
make dgate-test

# Full suite directly
cd dgate && PYTHONDONTWRITEBYTECODE=1 ../.venv/bin/python -m pytest -q

# CLI
cd dgate
../.venv/bin/python ./dgate --text "email a@b.co" --json

# Full-stack gateway
cp .env.example .env    # edit upstream URL/model/key, auth token, vault key
../.venv/bin/python -m serve.gateway --env-file .env --host 127.0.0.1 --port 8080
# optional: add --confirm-local or DGATE_CONFIRM_LOCAL=true

# Large-prompt benchmark
../.venv/bin/python scripts/bench_large.py build --out data/generated/bench160.jsonl

# Cache benchmark
../.venv/bin/python scripts/bench_context_cache.py
```

Python 3.12 or later is available in `.venv` (3.14) and `.venv-train` (3.12).
Measurement environment: NVIDIA DGX Spark, aarch64, 20 logical CPUs
(Cortex-X925/A725), 121 GiB RAM, NVIDIA GB10 (driver 580.178.04), Linux
7.0.0-1019-nvidia, Ubuntu 24.04.5 LTS, Python 3.14.9.
Local model paths on this Spark:

- GLiNER: `dgate/runs/m2/edge-epoch2/onnx/model.onnx`
- SLM adapter: `dgate/runs/slm/lora-v51-gc-2026-12-14` (local gitignored
  artifact, not tracked in git; local zip archives were deleted)
- Mobert8: `dgate/runs/m1/control-2026-12-13`
- SLM base: `/home/vna/models/Qwen3.5-0.8B` (installed separately)
- Synthetic SLM train/val data: `dgate/open-data/slm/` (CC-BY-4.0)

`dgate/runs` points to `archive/v5.1/runs`. On another machine, pass explicit
paths or recreate the artifacts locally. Diagrams: three `.drawio` files and
two PNGs (`architecture.png`, `context-cache.png`; `gateway.png` absent).

## Outputs to return

- checkpoint and artifact paths with SHA-256
- exact commands, environment versions and git commit
- per-head and proxy metrics with intervals, not one accuracy number
- span recall on names and addresses, plus hard-negative false positives
- injection recall at 1% false positives
- ECE after temperature scaling when calibrated
- p95 added latency at 4 KB and 64 KB
- slice list with example counts
- every current scope note with a number or reason

Write training outputs under `train/<model>/runs/<UTC-date>/` and model
artifacts under `models/`. Do not commit large checkpoints or generated JSONL.

## Open work

1. Holdout recall: F1 is 0.771. Five of 70 rows fail closed with
   `slm:QuoteMapError`. The five added PII types have recall 0.128 to 0.487.
   Improve without tuning on holdout.
2. Latency: PII deep path p95 is 9.169/15.681 s at 64/128 KB. Fast-block p95 is
   0.094/0.186 s.
3. SLM reliability: one raw dev500 row, 3 AI4Privacy rows and 5 holdout rows
   fail closed on unmappable quotes. Unknown labels now mask as generic PII
   instead of blocking. Investigate quote generation without hiding
   fail-closed behavior.
4. Edge exact F1 is 0.876 (0.942 before unknown labels became extra PII
   masks) and P@R95 is 0.788 (0.902 before).
5. Public benchmark samples: outside injection block rates are 0% to 26.5%
   for dgate and 0% to 8% for rules-only. AI4Privacy strict F1 is 0.320 vs
   0.339 for OPF base; rules primarily cover Indian formats. Do not tune on
   these samples without a clean split decision.
6. Gateway scope: true incremental upstream SSE (currently buffered),
   multimodal and list content, secret masking (secrets stay blocked), shared
   vault or hardware key management, key rotation, OIDC, failover and retries,
   token-accurate costs and tamper-evident audit retention.
7. Release: no remote is configured and nothing has been pushed.
   `archive/` stays local-only.
8. Documentation: keep docs, scorecard notes and measured artifacts in
   sync with code and results.

## Copying off the Spark

```bash
cd /home/vna/jev-guardrails-fintech
git ls-files -z | tar --null -T - -czf /tmp/opencode/jev-dgate.tgz
```

Never copy `models/`, `dgate/runs/`, `.env`, `GUARDRAIL_SECRET`, `audit/`,
`archive/`, sealed rows or raw value logs. Candidate ONNX artifacts under
`/tmp/opencode` are not part of the tree.

## Stop and ask

- corpus size, licence or teacher permission is missing
- the sealed set would need to be read before the final candidate
- a model fails ONNX export or INT8 quantisation
- a required metric falls outside the expected range
- the GPU runs out of memory or an ARM64 wheel is unavailable
- a decision below would change the product

## Open decisions

Do not settle these alone:

- O1: contract v1 additive vs contract v2 nonce
- O3: commercial data set and teacher licence sign-off
- O5: degraded model mode when an artifact is missing
- O7: local fleet endpoints, credentials and served model names
- O8: retention classification
- O9: DPDP timing

The PII policy, mask floor, secrets-never-restored rule and local-route
semantics are settled. Read `dgate/docs/ARCHITECTURE.md` and
`dgate/SNAPSHOT.md` before changing anything that touches them.
