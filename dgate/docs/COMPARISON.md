# Comparison: dgate, archived versions and OPF

Updated: 29 December 2026. Archived versions live under local-only `archive/`
and are not pushed. Only v5.1 and dgate share the dev500 benchmark. v1 and v2
are frozen sealed baselines. v3 to v4.75 used different corpora and holdouts.
OPF ft2 values are the frozen scorecard baseline. The ft2 weights are not on
disk. OPF base was re-run on dev500 and large160. Treat each row as its own
data set, not one leaderboard.

All dgate numbers below were refreshed on 27 December 2026 after the hardening
pass and the SLM unknown-label fallback using taxonomy v5.1.4. Measurements
were produced in the DGX Spark workspace; see
[BENCHMARK.md](BENCHMARK.md#environment). The names `v5.2`, `v6` and `v57` in
historical artifact files and fields are historical; the product is dgate.

## Capabilities and test surface

| Version | State | Core stack | Gateway, vault and lanes | Evidence | Tests |
|---|---|---|---|---|---:|
| v1 | archived, frozen | 8-head ModernBERT M1 and GLiNER M2. Sealed run | no | v1 sealed only | 1,378 |
| v2 | archived, frozen | Two-head M1, policy-first routing, P0 fixes | no | v2 sealed and pilot | 1,447 |
| v3 | archived baseline | Rules and encoders. Model search closed | no | edge 544 rules strict F1 0.9006, leak 0.0865 | 1,631 |
| v4 | archived encoder baseline | PII and secret primary, injection gated, safety unclaimed | no | edge and latency harness | 1,761 |
| v4.5 | archived SLM experiment | Qwen3.5-0.8B LoRA SLM service | no | 40-row supplied holdout 40/40 action | 1,785 |
| v4.75 | archived router | Encoder and SLM composition router | no | P1 to P4 live cases | 43 |
| v5.1 | archived reference | Rules, GLiNER, Mobert8 hint and gated SLM. Context cache | no | dev500. Old edge | 226 |
| dgate | active | Same stack with hierarchy fixes, canonical types, validated caches, unknown-label PII fallback and strict gateway checks | yes: auth, lanes, encrypted vault with AAD-origin binding, author and partial restore, optional display gate, org codenames/customers/internal hosts, optional confirmation, signed outbound requests, cost-aware stickiness, egress re-scan, audit, OpenAI-compatible gateway, `/v1/models`, SSE and tools. Live ainxt 18/18 on 22 December 2026 | large160, dev500, edge, holdout_expanded, public smoke tests and measured scorecard metrics | 367 |

## dev500 (shared by v5.1 and dgate)

| System | Action acc | Strict F1 | Exact F1 | Contain F1 | Leak | Over-block |
|---|---:|---:|---:|---:|---:|---:|
| dgate full default gated | 0.972 | 0.953 | 0.959 | 0.970 | 0.005 | 0.077 |
| v5.1 full default gated | 0.976 | 0.961 | 0.967 | 0.978 | 0.005 | 0.077 |
| v5.1 rules + GLiNER | 0.952 | 0.958 | 0.964 | 0.975 | 0.041 | 0.062 |
| v5.1 rules only | 0.912 | 0.914 | 0.914 | 0.925 | 0.095 | 0.062 |
| OPF base (+ policy proxy) | 0.664 | 0.404 | 0.647 | 0.742 | 0.365 | 0.031 |

dgate trades 0.004 action accuracy and 0.008 strict F1 from the v5.1 reference
for stricter validation and fallback handling. Secrets are hard-blocked and
never masked; PIN context maps to `SECRET` and postal PIN codes are excluded;
private IPs remain benign.

## large160 (new, 160 prompts, 2 to 128 KB)

| System | Action acc | Strict F1 | Exact F1 | Contain F1 | Leak | Over-block | Mean latency | p95 latency |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| dgate full default | 0.869 | 0.925 | 0.935 | 0.946 | 0.096 | 0.143 | 1.97 s | 11.35 s |
| OPF base (+ policy) | 0.700 | 0.464 | 0.571 | 0.665 | 0.423 | 0.000 | 0.88 s | 2.63 s |

dgate reports higher span F1 and action accuracy and lower leak. OPF reports
shorter latency and over-block 0.000. See [RESULTS.md](RESULTS.md) for
per-size and per-slice tables.

## Public benchmark smoke tests

Small public samples were run on 27 December 2026. On 100 AI4Privacy
PII-Masking-300k validation rows, dgate strict F1 is 0.320 and OPF base is
0.339. On sampled public injection sets, rules-only block rates are 0% to 8%
and dgate block rates are 0% to 26.5%, with several rows failing closed on
unmappable quotes. See [RESULTS.md](RESULTS.md) and
`results/public-bench.json`.

## External checks

| Set and system | Exact F1 | Strict typed F1 | Typed P@R95 | Notes |
|---|---:|---:|---:|---|
| edge 544, dgate default | 0.876 | 0.873 | 0.788 | Gated SLM with Mobert8 hint. 387 predictions. 12 raw SLM layer errors treated as no SLM output |
| edge 544, v5.1 frozen | 0.861 | 0.847 | — | Ungated. 373 predictions. Precision 0.791 |
| edge 544, OPF ft2 baseline | 0.672 | — | 0.229 | Scorecard baseline |
| edge 544, OPF base | 0.525 | — | — | v5.1 docs reference |
| holdout_expanded, dgate | 0.771 | — | — | P 0.985 / R 0.634. 5 of 70 rows fail closed with `slm:QuoteMapError` and return no spans |
| holdout_expanded, OPF ft2 | — | — | — | P 0.894 / R 0.968 / F1 0.930 |
| 40-row supplied holdout, v4.5 | — | — | — | 40/40 action, 260/260 spans |

Five added PII types are canonical and masked at runtime. Holdout recall is
0.128 to 0.487 on them. `eval/taxonomy.yaml` is v5.1.4 with additive runtime
aliases.

## Scorecard

See [RESULTS.md](RESULTS.md) for the full measured table. Edge exact F1 is
0.876, edge typed P@R95 is 0.788 and dev500 strict F1 is 0.953.
Holdout_expanded F1 is 0.771 with P 0.985 / R 0.634; 5 of 70 rows fail closed
with `slm:QuoteMapError` and return no spans. Secret full-value leak is 0/136
(overall row leak 0.0054, 2 rows) and fast-block p95 is 0.094/0.186 s at
64/128 KB.

## Latency and caches

| Measurement | dgate | v5.1 reference | OPF base |
|---|---:|---:|---:|
| dev500 per-row p95 (ms) | 1832 (mean 766) | 1791 (mean 734) | 137 |
| dev500 rules + GLiNER p95 (ms) | 881 | 751 | — |
| dev500 full ungated p95 (ms) | 2717 | 2715 | — |
| 4 KB secret fast-block p95 | 0.006 s | 0.866 s (old fixture) | 0.097 s |
| 64 KB secret fast-block p95 | 0.094 s | 0.845 s (old fixture) | 1.250 s |
| 128 KB secret fast-block p95 | 0.186 s | 0.916 s (old fixture) | 2.368 s |
| 64 KB PII deep path p95 | 9.169 s | 1.481 s (old fixture) | — |
| 128 KB PII deep path p95 | 15.681 s | 3.675 s (old fixture) | — |
| Context prefix cache | 1.913× (2753 to 1439 ms, 575 chars scanned) | 2.02× (old one-shot) | — |
| SLM window cache | Cold 2020 ms to 4.9 ms repeat | Not present | — |

OPF ft2 scorecard p95 is 1.27 s at 64 KB and 2.18 s at 128 KB. dgate PII deep
path p95 is 9.169 s and 15.681 s at 64/128 KB. The rules fast block skips
GLiNER, Mobert8 and SLM, giving secret fast-block p95 0.186 s at 128 KB. The
org-list matcher is cached; measured p50 ~0.166 ms / p95 ~0.169 ms for 5,000
codenames on DGX Spark.

## Gating and caches

- The SLM gate runs on 197/500 dev500 rows (39.4%) and skips 303. A fast rules
  block skips all remaining detectors. Mask or route runs SLM. A clean prompt
  runs SLM only on a lexical or Mobert8 hint.
- Context cache keys include version, profile, costs SHA, explicit engine
  fingerprint, gate marker, prefix SHA and length. Only `allow` results are
  stored. The cache uses TTL and LRU bounds. The Mobert8 gate sees the full
  prompt. Overlap is at least 128 chars and defaults to 512. Prefix hits run
  full-text rules and keep overlap-tail findings.
- SLM window cache stores validated per-window findings only. Malformed or
  incomplete output fails closed and is never cached. Rows with unknown SLM
  type labels are also not cached.
- Gateway adds a per-chat branching message-prefix cache, stable tags and an
  authenticated vault, lanes, an egress gate and value-free audit. See
  [GATEWAY.md](GATEWAY.md).
