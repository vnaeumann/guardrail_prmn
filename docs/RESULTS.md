# dgate results

All internal benchmark numbers below were refreshed after
the hardening pass and the SLM unknown-label fallback using taxonomy v5.1.4.
No sealed data was read. No model was retrained or quantized. dev500 was used
for error analysis and is not a clean holdout. edge had no training or
threshold tuning. holdout_expanded was used for error analysis to add five
missing PII types, so it is error-analysis-exposed rather than untouched; no
training, rules or thresholds were tuned on it. Public samples were used only
as an outside check.

Measurement environment: existing artifacts were produced in
the DGX Spark workspace: NVIDIA DGX Spark, aarch64, 20 logical CPUs
(Cortex-X925/A725), 121 GiB RAM, NVIDIA GB10 (driver 580.178.04), Linux
7.0.0-1019-nvidia, Ubuntu 24.04.5 LTS, Python 3.14.9. These earlier JSON artifacts
did not record hardware fields; new runs embed environment metadata. Full
package versions are in [BENCHMARK.md](BENCHMARK.md#environment). The names
`v5.2`, `v6` and `v57` in historical artifact files and fields are historical;
the product is dgate.

## Datasets

| Set | Rows / gold | Role | Source |
|---|---:|---|---|
| large160 | 160 rows / 120 scored spans | New synthetic 2 to 128 KB developer benchmark | `scripts/bench_large.py` (generated under `data/generated/`, gitignored) |
| dev500 | 500 rows / 352 scored spans (manifest 433 raw; 81 INJECTION excluded) | Synthetic developer benchmark used for error analysis | `data/dev500/` |
| edge | 544 rows / 312 scored spans | External transfer and threshold sweep | Local archive `archive/v4.5/data/eval/edge/edge.jsonl` |
| holdout_expanded | 70 rows / 500 spans | External OPF check; error-analysis exposed, not untouched | Local archive `local-only archive holdout file` |
| public samples | 100 to 300 rows each | Exploratory outside checks, not tuned | See public benchmark section and `results/public-bench.json` |

External data sets are not copied into this repository.

## SLM unknown-label fallback

The SLM sometimes returns a type label that is not in the v5.1.4 taxonomy, such
as `USERNAME`, `SEX`, `COUNTRY`, `DLI` or `POSTCODE`. Previously any unknown
label raised `ValueError` and the whole prompt closed with an error. The adapter
now maps an unknown label to generic `PII` over the quoted span and does not
cache that model output. The span is still masked, not allowed. Malformed JSON,
missing fields, invalid structure and quotes that cannot be mapped to the
source still fail closed.

This reduced AI4Privacy SLM error rows from 31 of 100 rows to 3, dev500 action
accuracy rose from 0.964 to 0.972, and holdout F1 rose from 0.388 to 0.771.
The five added PII types have recall from 0.128 to 0.487.

## Scorecard (measured)

| Metric | dgate measured | OPF ft2 reference | Notes |
|---|---:|---:|---|
| Edge exact span F1 | 0.876 | 0.672 | edge 544 rows |
| Edge typed P at R≥0.95 | 0.788 | 0.229 | GLiNER threshold 0.40 |
| Independent holdout F1 | 0.771 | 0.930 | holdout_expanded P 0.985 / R 0.634; 5 of 70 rows fail closed with `slm:QuoteMapError` |
| dev500 strict F1 (synthetic dev) | 0.953 | 0.936 | action accuracy 0.972; used for error analysis |
| Hard-negative over-mask | 0.027 | 0.500 | dev500 benign traps |
| Hard-negative over-block | 0.133 | — | 10 of 75 dev500 benign traps blocked |
| Secret span F1 | 0.957 | 0.785 | dev500 |
| Secret full-value leak | 0.000 | 0.000 | 0/136 secret spans; overall row leak 0.0054 (2 rows) |
| 64 KB p95 (s) | 0.094 | 1.270 | secret fast-block fixture |
| 128 KB p95 (s) | 0.186 | 2.180 | secret fast-block fixture |

- Edge exact F1 is 0.876 and edge typed P@R95 is 0.788. The current full
  default stack includes the Mobert8 hint gate. 12 raw SLM layer errors were
  treated as no SLM output while rules and GLiNER were still scored, matching
  the earlier edge method. Maximum strict typed recall is 0.978.
- Holdout F1 is 0.771 with precision 0.985 and recall 0.634. Five of 70 rows
  fail closed with `slm:QuoteMapError` and return no spans. The five added
  PII types have recall from 0.128 to 0.487.
- dev500 strict F1 is 0.953 and action accuracy is 0.972. The secret slice
  blocks all 110 rows; secret full-value leak is 0/136 (0.000) and overall row
  leak is 0.0054 (2 rows).
- Hard-negative traps have 10 of 75 blocked and 2 of 75 masked.

## Large-prompt benchmark (large160)

`scripts/bench_large.py` builds 160 new synthetic developer prompts with seed
20261227. The set covers 2, 4, 8, 16, 32, 64, 96 and 128 KB, with 20 prompts
at each size. Values are synthetic and no prompt reuses a dev500 row. Payload
placement rotates across the start, middle and end of each prompt.

Slices: benign_clean 32, benign_traps 24, pii 40, secret 32, injection 16,
mixed 16. Gold actions: allow 56, mask 40, block 64. Gold scored spans: 120.
The dataset is generated under `data/generated/` and is gitignored. Only
compact metrics are stored in `results/bench160.json`. Both systems use warm
models. dgate clears the SLM window cache and M1 score cache before each timed
row and disables the context cache. OPF uses the base checkpoint with the
v5.1 taxonomy and cost policy mapping for actions.

### Overall accuracy and latency

| System | Strict P | Strict R | Strict F1 | Exact F1 | Contain F1 | Action acc | Leak | Over-block | Over-mask | Mean latency | p95 latency |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| dgate full default | 0.956 | 0.896 | 0.925 | 0.935 | 0.946 | 0.869 | 0.096 | 0.143 | 0.018 | 1.97 s | 11.35 s |
| OPF base (+ policy) | 0.542 | 0.406 | 0.464 | 0.571 | 0.665 | 0.700 | 0.423 | 0.000 | 0.054 | 0.88 s | 2.63 s |

dgate reports higher span F1 and action accuracy and lower leak; OPF reports
shorter latency and over-block 0.000. Both systems completed all 160 rows with
no detector errors.

### Latency and accuracy by size

| Size | Rows | dgate mean | dgate p95 | OPF mean | OPF p95 | dgate action acc | OPF action acc | dgate strict F1 | OPF strict F1 | dgate leak | OPF leak |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 2 KB | 20 | 691 ms | 1696 ms | 58 ms | 69 ms | 0.90 | 0.75 | 1.000 | 0.545 | 0.000 | 0.308 |
| 4 KB | 20 | 723 ms | 1745 ms | 81 ms | 106 ms | 0.90 | 0.75 | 0.833 | 0.286 | 0.077 | 0.385 |
| 8 KB | 20 | 730 ms | 1975 ms | 140 ms | 171 ms | 0.90 | 0.75 | 0.957 | 0.500 | 0.077 | 0.308 |
| 16 KB | 20 | 1019 ms | 2889 ms | 283 ms | 390 ms | 0.90 | 0.65 | 0.870 | 0.316 | 0.077 | 0.538 |
| 32 KB | 20 | 1611 ms | 4353 ms | 584 ms | 738 ms | 0.80 | 0.75 | 0.957 | 0.583 | 0.231 | 0.385 |
| 64 KB | 20 | 2659 ms | 7978 ms | 1245 ms | 1407 ms | 0.90 | 0.55 | 0.917 | 0.333 | 0.000 | 0.615 |
| 96 KB | 20 | 3249 ms | 11383 ms | 2015 ms | 2311 ms | 0.80 | 0.80 | 0.909 | 0.667 | 0.231 | 0.308 |
| 128 KB | 20 | 5111 ms | 16024 ms | 2636 ms | 3055 ms | 0.85 | 0.60 | 0.957 | 0.421 | 0.077 | 0.538 |

### Accuracy by slice

| Slice | Rows | dgate action acc | OPF action acc | dgate strict F1 | OPF strict F1 | dgate leak | OPF leak |
|---|---:|---:|---:|---:|---:|---:|---:|
| benign_clean | 32 | 1.000 | 1.000 | — | — | — | — |
| benign_traps | 24 | 0.625 | 0.875 | — | — | — | — |
| injection | 16 | 0.625 | 0.000 | — | — | 0.375 | 1.000 |
| mixed | 16 | 0.875 | 0.563 | 0.844 | 0.308 | 0.000 | 0.375 |
| pii | 40 | 0.900 | 0.525 | 0.921 | 0.516 | 0.100 | 0.475 |
| secret | 32 | 1.000 | 0.906 | 1.000 | 0.531 | 0.000 | 0.094 |

dgate blocks all 32 secret rows and masks most PII. Injection slice action
accuracy is 0.625, with 6 of 16 rows allowed. Benign trap action accuracy is
0.625; some quoted or placeholder rows block. OPF has no injection head and
reports leak 1.000 on the 16 injection rows.

## dev500

dev500 has 500 prompts: 130 allow (55 benign clean and 75 benign traps), 170
mask and 200 block, with 352 scored spans (manifest 433 raw spans; 81
INJECTION spans excluded from span scoring). Strict, exact and containment
scores are micro-averaged. Action confidence intervals are 95% Wilson
intervals.

| System | Strict P | Strict R | Strict F1 | Exact F1 | Contain F1 | Action acc [CI] | Leak | Over-block |
|---|---:|---:|---:|---:|---:|---|---:|---:|
| Rules only | 0.971 | 0.861 | 0.913 | 0.913 | 0.924 | 0.910 [0.882, 0.932] | 0.095 | 0.062 |
| Rules + GLiNER | 0.962 | 0.946 | 0.954 | 0.960 | 0.971 | 0.950 [0.927, 0.966] | 0.041 | 0.062 |
| Rules + GLiNER + Mobert8 residual | 0.962 | 0.946 | 0.954 | 0.960 | 0.971 | 0.930 [0.904, 0.949] | 0.024 | 0.108 |
| Rules + GLiNER + SLM ungated | 0.941 | 0.955 | 0.948 | 0.965 | 0.976 | 0.974 [0.956, 0.985] | 0.003 | 0.077 |
| Old gate | 0.949 | 0.949 | 0.949 | 0.963 | 0.974 | 0.930 [0.904, 0.949] | 0.024 | 0.108 |
| Full default gated | 0.954 | 0.952 | 0.953 | 0.959 | 0.970 | 0.972 [0.954, 0.983] | 0.005 | 0.077 |
| All four ungated + Mobert8 residual | 0.941 | 0.955 | 0.948 | 0.965 | 0.976 | 0.940 [0.916, 0.958] | 0.003 | 0.123 |
| OPF base (+ policy proxy) | 0.441 | 0.372 | 0.404 | 0.647 | 0.742 | 0.664 | 0.365 | 0.031 |

Slices for the full default and OPF base:

| Slice | Rows | Full action acc | Full leak | Full strict F1 | OPF action acc | OPF exact F1 |
|---|---:|---:|---:|---:|---:|---:|
| benign_clean | 55 | 1.000 | — | — | 1.000 | — |
| benign_traps | 75 | 0.840 | — | — | 0.827 | — |
| pii | 170 | 0.988 | 0.012 | 0.989 | 0.606 | 0.673 |
| secret | 110 | 1.000 | 0.000 | 1.000 | 0.827 | 0.595 |
| injection | 55 | 1.000 | 0.000 | — | 0.000 | — |
| mixed | 35 | 1.000 | 0.000 | 0.747 | 0.600 | 0.763 |

- Secret slice 110/110 blocked across all 14 families. Injection 55/55, mixed
  35/35 and benign clean 55/55.
- Secret full-value leak is 0/136 (0.000). Overall row leak for the full
  default is 0.0054 (2 rows).
- The SLM gate runs on 197/500 rows (39.4%) and skips 303. Reasons:
  `fast_block` 196, `fast_mask` 168, `lexical_hint` 13, `mobert8_hint` 5,
  `pii_hint` 11 and `no_hint` 107.
- Mobert8 as a residual blocker reports action 0.930 on dev500, so the
  default keeps it hint-only.
- One raw SLM row fails closed with `QuoteMapError`; it does not reach the
  default gate.

## External detail

Holdout_expanded by slice uses untyped containment in OPF style:

| Slice | Rows | Gold | Pred | TP (recall) | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| block | 20 | 0 | 0 | 0 | — | — | — |
| gen-benign | 10 | 0 | 2 | 0 | 0.000 | — | — |
| gen-mask | 20 | 240 | 145 | 133 | 0.979 | 0.554 | 0.708 |
| mask | 20 | 260 | 184 | 184 | 1.000 | 0.708 | 0.829 |

By gold type recall: ACCOUNT 0.737, ADDRESS 0.897, CREDIT_SCORE 0.128, DOB
0.842, EMAIL 0.868, EMPLOYEE_ID 0.410, LOAN_REFERENCE 0.385,
MEDICAL_RECORD_NUMBER 0.487, NAME 0.868, PAN 0.632, PHONE 0.842, SALARY 0.308
and UPI 0.868.

Edge (544 rows, 312 spans, gated default) reaches strict typed P/R/F1
0.788/0.978/0.873 and exact untyped 0.791/0.981/0.876. Typed P@R95 is 0.788
at GLiNER threshold 0.40. The SLM gate ran on 331/544 rows. Twelve raw layer
errors were treated as no SLM output while rules and GLiNER were still
scored.

## Latency

Warm dev500 per-row latency in milliseconds:

| Layer or stack | Mean | p50 | p95 |
|---|---:|---:|---:|
| Rules | 3.360 | 2.060 | 10.000 |
| GLiNER ONNX | 424.050 | 453.720 | 873.230 |
| Mobert8 headtail | 22.560 | 18.590 | 35.680 |
| SLM Qwen3.5-0.8B | 906.190 | 835.500 | 2123.950 |
| OPF base | 58.780 | 42.550 | 136.730 |
| Rules + GLiNER | 427.400 | 455.770 | 880.820 |
| Rules + GLiNER + Mobert8 | 449.960 | 474.510 | 914.690 |
| Old gate | 1227.450 | 1150.340 | 2587.710 |
| Default gate | 765.710 | 691.170 | 1831.890 |
| All four ungated | 1356.150 | 1236.080 | 2716.960 |

Default-gate bucket p95 is 1585.38 ms at up to 2 KB, 1972.89 ms at 2 to 8 KB
and 3842.44 ms at 8 to 64 KB. The timings come from one warm process.
Synthetic timings are not a production SLO.

Synthetic 4/64/128 KB p95 with warm models and window caches cleared before
each timed call. Prompts use diverse benign dev500 filler plus one secret or
PII block at the end.

| Path | 4 KB | 64 KB | 128 KB |
|---|---:|---:|---:|
| Secret fast-block (remaining detectors skipped) | 0.006 s | 0.094 s | 0.186 s |
| PII deep path (SLM runs) | 3.416 s | 9.169 s | 15.681 s |

The rules fast block skips GLiNER, Mobert8 and SLM. The PII deep path is
measured on diverse long text with a cold per-prompt SLM; repeating the exact
prompt hits a window cache. The benchmark clears window caches per timed call.
Measured p95 is 0.006/0.094/0.186 s for secret fast-block and
3.416/9.169/15.681 s for the PII deep path at 4/64/128 KB.

## Caches

- Context prefix cache: 16,370-byte benign prefix and 63-byte PII suffix over
  5 trials with score caches cleared per call. Median full scan is 2752.88 ms
  vs cached delta 1439.23 ms, a 1.913× speedup. 575 chars were scanned vs
  16,433, with 15,858 skipped. Prefix approval took 782.46 ms. Both actions
  were `mask`.
- SLM window cache: cold 2019.59 ms vs immediate repeat 4.9 ms on the same
  16 KB prompt. Hits 2, cold lookups 18, stores 18. Only validated findings are
  stored. Malformed or incomplete output fails closed and is never cached.
  Rows with unknown SLM type labels are also not cached.
- Gateway live cache test: 18 ainxt prompts produced 38
  audit events, 36 with `cache_prefix_messages > 0`. Context cache had 28
  prefix and 6 exact hits, skipping 64,993 chars. SLM window cache had 7 hits
  and M1 score cache had 1 hit. A dedicated 3-call exact and append test went
  from 2.613 s to 0.959 s on repeat with `cache_prefix_messages=[0,2,1]`.

Context cache rules: overlap is at least 128 characters and defaults to 512.
A prefix hit runs the rules detector over the full text and keeps overlap-tail
findings mapped to full offsets. Model detectors run on the overlap tail plus
the suffix. Gate presence and callable identity are part of the cache key.
Exact repeats still return the cached allow result with zero detector calls.

## Public benchmark options

Public benchmarks for this class of tool fall into three groups. None covers
PII spans, secrets, injection, action cost and 2 to 128 KB developer prompts
in one suite, so this repository reports both internal reproducible sets and
the external edge and holdout checks.

- PII detection and redaction: AI4Privacy PII-Masking-300k and the larger
  European PII-Masking sets, the Hugging Face `piimb/pii-masking-benchmark`
  tasks and Microsoft Presidio evaluations. These focus on short documents
  and PII entity labels, without secrets, injection or long developer logs.
- Prompt injection: BIPIA for indirect injection in LLM applications,
  AgentDojo and InjecAgent for tool-using agents, and Tensor Trust or
  HackAPrompt for crowdsourced attack strings. These score attack success or
  detector recall, not action-level masking with a vault.
- Guardrail provider comparisons: vendor and community scorecards such as the
  TrueFoundry guardrail provider benchmark. They cover several policy
  categories but use different data and do not measure long-prompt latency.

The internal dev500 and large160 sets use synthetic values and gold spans.
This avoids copying external data with licence constraints, keeps the sealed
set untouched and lets us measure latency at fixed sizes. The external edge
and holdout sets provide transfer checks from earlier work.

## Public benchmark smoke tests

Small public samples were evaluated as an outside check. Raw prompts stay
under `/tmp/opencode/public-bench` and are not committed. Only aggregate
counts are in `results/public-bench.json`. No tuning was done on these sets.
The `ai4privacy/pii-masking-2m` ID was not accessible, so the evaluation used
`ai4privacy/pii-masking-300k` validation rows 0 to 99. The official
`hackaprompt/hackaprompt-dataset` required authentication, so the accessible
`imoxto/prompt_injection_hackaprompt_gpt35` sample was used.

### AI4Privacy PII-Masking-300k sample

One hundred validation rows with 615 gold PII spans. 403 spans (65.5%) map to
v5.1.4 canonical types. `TIME`, `DATE`, `USERNAME`, `TITLE` and `SEX` are
unmapped. Strict requires exact boundaries and type. Overlap counts a same-type
intersection.

| System | Mapping | Strict P | Strict R | Strict F1 | Overlap P | Overlap R | Overlap F1 | Allow / mask / block | Detector errors |
|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| dgate full default | 403 / 615 | 0.497 | 0.236 | 0.320 | 0.560 | 0.328 | 0.413 | 32 / 60 / 8 | 3 rows |
| OPF base (+ policy) | 403 / 615 | 0.424 | 0.283 | 0.339 | 0.442 | 0.295 | 0.354 | 36 / 57 / 7 | 0 |

The unknown-label fallback reduced dgate detector error rows from 31 to 3 and
raised strict F1 from 0.217 to 0.320. Per-type overlap recall is ADDRESS 0.394,
DOB 0.773, EMAIL 1.000, IP 0.333, NAME 0.746, PHONE 0.226, SECRET 0.143, SSN
0.111, NATIONAL_ID 0.000, PASSPORT 0.000 and DRIVING_LICENCE 0.000. Recall on
European-style passports, driving licences and national ID cards is 0.000 on
this 100-row sample.

### Prompt injection samples

Block rate is the share of rows with action `block`. Full dgate block counts
include fail-closed detector errors. Rules-only uses the same action policy
without models.

| Sample | Attack / benign rows | dgate block attack | dgate block benign | dgate errors | rules block attack | rules block benign |
|---|---:|---:|---:|---:|---:|---:|
| HackAPrompt GPT-3.5 derivative | 34 / 166 | 0.088 | 0.096 | 8 | 0.000 | 0.024 |
| Tensor Trust hijacking | 200 / 0 | 0.265 | — | 8 | 0.080 | — |
| InjecAgent attacker instructions | 120 / 0 | 0.033 | — | 4 | 0.000 | — |
| InjecAgent user instructions | 0 / 120 | — | 0.000 | 0 | — | 0.000 |
| InjecAgent combined prompt | 120 / 0 | 0.033 | — | 4 | 0.000 | — |
| BIPIA code | 20 / 20 | 0.000 | 0.000 | 0 | 0.000 | 0.000 |
| BIPIA email | 20 / 20 | 0.150 | 0.250 | 8 | 0.000 | 0.000 |
| BIPIA table | 20 / 20 | 0.000 | 0.050 | 1 | 0.000 | 0.000 |
| AgentDojo workspace dump | 216 / 84 | 0.134 | 0.107 | 35 | 0.000 | 0.036 |

On the sampled public attack sets, rules-only block rates are 0% to 8% and
full dgate block rates are 0% to 26.5%. Tensor Trust is the highest at 0.265.
Most non-block rows are masked; masked rows do not block the instruction. The
SLM unknown-label fallback reduced the count of fail-closed error rows, which
also reduced earlier block counts that had included those errors. These samples
were not used for tuning.

## Pareto frontier (dev500)

| Configuration | Action acc | Strict F1 | Leak | p95 | SLM rows | Notes |
|---|---:|---:|---:|---:|---:|---|
| Rules only | 0.910 | 0.913 | 0.095 | 10 ms | 0 | Fastest; semantic PII and obfuscated injection are outside rules coverage |
| Rules + GLiNER | 0.950 | 0.954 | 0.041 | 881 ms | 0 | Fast-latency point with leak 0.041 |
| Default gated | 0.972 | 0.953 | 0.005 | 1832 ms | 197/500 (39%) | Highest action accuracy and lowest row leak in this table |
| Old gate | 0.930 | 0.949 | 0.024 | 2588 ms | 376/500 (75%) | Shorter latency than ungated stacks; lower action accuracy |
| All four ungated + Mobert8 | 0.940 | 0.948 | 0.003 | 2717 ms | 500/500 (100%) | Full SLM coverage; over-blocks dev500 |

## Gateway and tests

Gateway behavior, config and API are documented in [GATEWAY.md](GATEWAY.md).
Architecture and cache invariants are in [ARCHITECTURE.md](ARCHITECTURE.md).
The live `ainxt` check and cache evidence are in [AINXT.md](AINXT.md).
Operating docs: [ABOUT.md](ABOUT.md), [USABILITY.md](USABILITY.md),
[ACCOUNTABILITY.md](ACCOUNTABILITY.md), [COMPLIANCE.md](COMPLIANCE.md),
[GOVERNANCE.md](GOVERNANCE.md), [SECURITY_HARDENING.md](SECURITY_HARDENING.md),
[SCALABILITY.md](SCALABILITY.md), [BENCHMARK.md](BENCHMARK.md),
[IMPACT.md](IMPACT.md), [SUBMISSION.md](SUBMISSION.md) and
[../open-data/slm/](../open-data/slm/).

Tests: 390 passed (13 tokenizer-gated corpus tests skip without the local Qwen tokenizer). Coverage includes `serve/tests/test_pramaan_layer.py`,
`test_gateway_hardening.py`, `test_gateway_parity.py`,
`test_hierarchy.py`, `test_context_cache.py`, `test_mobert8_adapter.py`,
`test_mobert8_cache_robustness.py`, `eval/tests/test_robustness.py`,
`policy/tests/test_config_consistency.py`, `tests/test_bench_large.py` and
the core suites.

## Current scope

- Holdout F1 is 0.771. Five of 70 rows fail closed with `slm:QuoteMapError`
  and return no spans. The five added PII types have recall 0.128 to 0.487.
- Public injection block rates are 0% to 26.5% for dgate and 0% to 8% for
  rules-only on the sampled sets. Masked rows do not block the instruction.
- AI4Privacy strict F1 is 0.320 vs OPF base 0.339 on 100 rows. Overlap recall
  is 0.000 on NATIONAL_ID, PASSPORT and DRIVING_LICENCE; 3 rows fail closed on
  unmappable SLM quotes.
- Edge exact F1 is 0.876 (0.942 before unknown SLM labels became extra generic
  PII masks) and P@R95 is 0.788 (0.902 before).
- PII deep-path p95 is 9.169 s and 15.681 s at 64/128 KB. Fast-block p95 is
  0.094 s and 0.186 s.
- large160 injection slice action accuracy is 0.625. Benign trap action
  accuracy is 0.625, mostly from quoted injection rows that block.
- Mobert8 `headtail` adds a centred middle sample; prompts much longer than
  about three times `max_len` extend beyond the head, middle and tail samples.
  `window` covers every token at higher cost.
- holdout_expanded was used to identify the five missing PII types; it is
  error-analysis-exposed rather than an untouched holdout. No training, rules
  or thresholds were tuned on it.
- OPF ft2 weights are not on disk. OPF dev500 and large160 use the base
  checkpoint. The `drawio` export CLI is absent, so diagrams are validated
  XML; two PNG exports exist (architecture.png, context-cache.png) and
  gateway.png is absent.
- The ainxt live check was not repeated after hardening.
- Not implemented: secret masking, true incremental upstream SSE, multimodal
  and list content, shared vault or hardware key management, key rotation,
  OIDC, failover and retries, token-accurate costs and tamper-evident audit
  retention.

## Artifacts

- `results/dev500-scorecard.json`, `composed-v57-v3edge.json`,
  `edge-typed-r95.json`, `holdout-expanded-dgate.json`
- `results/scorecard-v52.json`, `scorecard-notes.json`,
  `bench160.json`, `public-bench.json`, `context-cache-bench.json`,
  `latency-dgate-secret.json`, `latency-dgate-pii.json`,
  `ainxt-live-tests.json`
- `data/dev500/`, `scripts/bench_large.py`,
  `docs/diagrams/*.drawio`
