# dgate snapshot

- Updated: 2026-12-29.
- Source: standalone deliverable derived from the archived v5.1 baseline.
- Included: rules, policy and canonical type table, eval, model and chunking
  modules, SLM runtime, CLI (`dgate`), scan service (`serve/app.py`),
  hierarchical cascade and caches, privacy gateway (`serve/gateway.py`,
  `vault.py`, `render.py`, `session.py`, `audit.py`, `lanes.py`, `signing.py`,
  `cost.py`, `org_lists.py`, `display_gate.py`), tests, synthetic
  `data/dev500/`, large160 generator and runner scripts, compact measured
  results, synthetic SLM train/val data under `open-data/slm/` (CC-BY-4.0),
  operating docs (`ABOUT.md`, `USABILITY.md`, `ACCOUNTABILITY.md`,
  `COMPLIANCE.md`, `GOVERNANCE.md`, `SECURITY_HARDENING.md`, `SCALABILITY.md`,
  `BENCHMARK.md`, `IMPACT.md`, `SUBMISSION.md`) and three validated `.drawio`
  diagrams with two PNG exports (`architecture.png`, `context-cache.png`;
  `gateway.png` absent).
- Not included (gitignored): model weights (`runs/`, `models/`), training and
  sealed corpora, raw prediction streams (`results/*.jsonl`), generated
  `data/generated/` prompts, public benchmark raw samples, audit logs and vault
  files, caches, virtual environments and `.env`. The Qwen3.5-0.8B LoRA
  adapter is a local gitignored artifact and is not tracked in git; local zip
  archives were deleted. The Qwen3.5-0.8B base model is a separate asset and is
  not bundled.
- Local model artifacts: `dgate/runs` points to `../archive/v5.1/runs` on the
  Spark. The archive is local-only and is not pushed.

## Provenance and safety

No sealed data was read. No model was retrained or quantized. dev500 was not
used for training. No training or tuning used the external edge or holdout
sets. Public benchmark samples were used only as an outside check and kept
outside the tree.

## SLM unknown-label fallback

Unknown SLM type labels are mapped to generic `PII` over the mapped quote and
those model outputs are not cached. Malformed JSON, invalid structure and
unmappable quotes still fail closed. This reduced AI4Privacy SLM error rows
from 31 to 3 rows, raised dev500 action accuracy to 0.972 and raised holdout F1
from 0.388 to 0.771.

## Scorecard (measured)

Measurements were produced in the DGX Spark workspace: NVIDIA DGX Spark,
aarch64, 20 logical CPUs (Cortex-X925/A725), 121 GiB RAM, NVIDIA GB10 (driver
580.178.04), Linux 7.0.0-1019-nvidia, Ubuntu 24.04.5 LTS, Python 3.14.9. Existing
27 December 2026 artifacts did not embed hardware fields; new runs embed
environment metadata. Full versions are in
[BENCHMARK.md](docs/BENCHMARK.md#environment). The names `v5.2`, `v6` and
`v57` in historical artifact files and fields are historical; the product is
dgate.

| Metric | dgate measured | OPF ft2 reference |
|---|---:|---:|
| Edge exact span F1 | 0.876 | 0.672 |
| Edge typed P at R≥0.95 | 0.788 | 0.229 |
| Independent holdout F1 | 0.771 | 0.930 |
| dev500 strict F1 (synthetic dev) | 0.953 | 0.936 |
| Hard-negative over-mask | 0.027 | 0.500 |
| Hard-negative over-block | 0.133 | — |
| Secret span F1 | 0.957 | 0.785 |
| Secret full-value leak | 0.000 | 0.000 |
| 64 KB p95 (s) | 0.094 | 1.270 |
| 128 KB p95 (s) | 0.186 | 2.180 |

Holdout_expanded F1 is 0.771 (P 0.985 / R 0.634). Five of 70 rows fail closed
with `slm:QuoteMapError` and return no spans. The five added PII types have
recall 0.128 to 0.487. dev500 secret full-value leak is 0/136; overall row
leak is 0.0054 (2 rows). dev500 manifest has 433 raw spans; 352 are scored and
81 INJECTION spans are excluded from span scoring.

All results were refreshed on 27 December 2026 using taxonomy v5.1.4. The
large160 benchmark has 160 prompts from 2 to 128 KB. dgate action accuracy is
0.869 vs OPF base 0.700, strict F1 is 0.925 vs 0.464, mean latency 1.97 s vs
0.88 s and p95 11.35 s vs 2.63 s.

Public benchmark smoke tests: AI4Privacy 300k sample strict F1 is 0.320 for
dgate vs 0.339 for OPF base, with 3 rows with `slm:QuoteMapError` (down from 31
after the unknown-label fallback). On sampled public injection sets, rules-only
block rates are 0% to 8% and dgate block rates are 0% to 26.5%. Aggregates are
in `results/public-bench.json`.

## Hardening pass and benchmark refresh

Core and policy: canonical type table, overlap residue clipping with coarse
GLiNER SECRET label-residue filtering, block finding preservation, strict span
merging, secret hard blocks, monotonic severity merge, bounded PEM whitespace,
full-text rules verification on context-cache hits, overlap floor 128,
zero-width normalisation, URL query email fixes and fail-closed malformed
finding handling. The PIN context detector (`rule:pin_context`) maps to SECRET
hard block; postal PIN codes are excluded and private IPs remain benign.

Gateway: strict field allowlist, recursive forwarded-field scanning, JSON-safe
tool argument restore, literal tag escaping, vault v2 metadata HMAC and O(1)
lookup, AAD-origin binding when provided, token-aware raw leak check, render
budgets, split-secret egress check, HTTP deadline and JSON validation, recursive
audit checks and auth-gated cache counters on `/healthz`. Added org codenames,
customers and internal-host lists with admin `Gateway.update_org_lists` and
literal-aware LOCAL routing (hosts always masked); optional confirmation
(`--confirm-local` / `DGATE_CONFIRM_LOCAL`, headers `x-dgate-confirm: local` or
`x-ainxt-confirm: local`); signed outbound requests and committed-history
verification (`serve/signing.py`); optional `display_gate` (`--display-gate` /
`DGATE_DISPLAY_GATE`); cost-aware stickiness (`serve/cost.py::decide_switch`
with provider `cache_read_cost`/`cache_write_cost`); audit fields `tenant`,
`event`, `lane_changed`, `values_protected`, `policy_fp`, `request_sequence`
and `signed` with `confirmation_requested` and `user_confirmed` events. The
standalone `./dgate` CLI does not have `--confirm-local`. The cached org matcher
measures p50 ~0.166 ms / p95 ~0.169 ms for 5,000 codenames on DGX Spark.

Eval, policy, Mobert8 and SLM: taxonomy v5.1.4 runtime aliases, malformed-row
validation, strict Mobert8 export and probability checks, default middle
sample window for long prompts, aligned policy and model configs, validated
window caches and unknown-label PII fallback.

The test suite passes 367 tests (13 tokenizer-gated corpus tests skip without
the local Qwen tokenizer). Gateway parity tests are in
`serve/tests/test_gateway_parity.py`. Dead modules and stray local artifacts
were removed. All docs were rewritten.

## Current scope

dev500 is synthetic and used for error analysis. Default secrets stay blocked
and are never masked or restored. PII deep-path p95 is 9.169 s and 15.681 s at
64/128 KB; fast-block p95 is 0.094/0.186 s. Holdout recall is 0.771 with 5 of
70 rows failing closed on `slm:QuoteMapError`. Public prompt-injection block
rates are 0% to 26.5% for dgate and 0% to 8% for rules-only. Secret masking,
true incremental upstream SSE and multimodal content are not implemented.
Mobert8 `headtail` mode leaves prompts much longer than about three times
`max_len` outside the sampled head/middle/tail windows. See
[README.md](README.md) and [docs/RESULTS.md](docs/RESULTS.md).
