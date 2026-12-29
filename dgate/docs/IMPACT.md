# Impact

Updated: 29 December 2026.

This file separates three kinds of statements:

- **Measured:** values observed in the repository's result artifacts,
  refreshed on 27 December 2026 unless noted.
- **Derived:** arithmetic computed only from measured dgate and OPF values.
- **External:** AiNxt Pramaan submission lines. They are not dgate
  measurements and are not re-run in this repository.

The Pramaan-style run is stored in `results/pramaan-style-bench.json`
(seed 20261229, DGX Spark full-stack). Its measured and derived impact tables
are below.

## Environment

All measured dgate values in this file were produced in the DGX Spark
workspace: NVIDIA DGX Spark, aarch64, 20 logical CPUs (Cortex-X925/A725),
121 GiB RAM, NVIDIA GB10, driver 580.178.04, Linux 7.0.0-1019-nvidia,
Ubuntu 24.04.5 LTS, Python 3.14.9, torch 2.15.0, transformers 5.22.2,
onnxruntime 1.32.0, gliner 0.2.30, peft 0.22.0, numpy 2.5.5,
cryptography 51.0.1 and pytest 9.2.0. New Pramaan-style runs embed the
environment metadata in their JSON artifact. Full details are in
[BENCHMARK.md](BENCHMARK.md#environment).

## Measured quality and leak impact

### dev500

Measured on the DGX Spark workspace. Derived changes use the two measured
columns only.

| Metric | dgate full default (measured) | OPF base (measured) | Derived change |
|---|---:|---:|---:|
| Strict F1 | 0.953 | 0.404 | +0.549 absolute, 2.36× higher |
| Action accuracy | 0.972 | 0.664 | +0.308 absolute, 1.46× higher |
| Row leak | 0.0054 | 0.365 | 98.5% lower |

dev500 has 500 rows and 352 scored spans. The full default stack has exact F1
0.959, masks 168/170 PII slice rows and blocks 110/110 secret slice rows.
Secret full-value leak is 0/136. Overall row leak is 0.0054 (2 rows). The SLM
gate runs on 197/500 rows (39.4%) and skips 303.

### large160

Measured on the DGX Spark workspace. Derived changes use the two measured
columns only.

| Metric | dgate full default (measured) | OPF base (measured) | Derived change |
|---|---:|---:|---:|
| Action accuracy | 0.869 | 0.700 | +0.169 absolute, 1.24× higher |
| Strict F1 | 0.925 | 0.464 | +0.461 absolute, 1.99× higher |
| Row leak | 0.096 | 0.423 | 77.3% lower |
| Mean latency | 1.97 s | 0.88 s | dgate is 2.24× slower |
| p95 latency | 11.35 s | 2.63 s | dgate is 4.32× slower |

large160 contains 160 fresh synthetic prompts from 2 to 128 KB. The dgate
default has higher span F1, action accuracy and lower leak on this fixture. OPF
base is faster on the deep path. dgate's rules fast-block path skips GLiNER,
Mobert8 and the SLM; its 128 KB p95 is 0.186 s (see scalability below).

### External transfer checks

Environment: NVIDIA DGX Spark workspace as above.

| Set | Rows / scored spans | Measured result |
|---|---|---|
| edge | 544 / 312 | Exact untyped F1 0.876; strict typed F1 0.873; typed P@R95 0.788 |
| holdout_expanded | 70 / 500 | Precision 0.985, recall 0.634, F1 0.771; 5 rows produced no spans after `slm:QuoteMapError` |

edge includes 12 raw SLM layer errors treated as no SLM output while rules and
GLiNER were still scored. For holdout_expanded, the five added PII types have
recall from 0.128 to 0.487.

## Scalability in impact

Environment: NVIDIA DGX Spark, aarch64, 20 logical CPUs (Cortex-X925/A725),
121 GiB RAM, NVIDIA GB10, driver 580.178.04, Linux 7.0.0-1019-nvidia,
Ubuntu 24.04.5 LTS, Python 3.14.9, torch 2.15.0, transformers 5.22.2,
onnxruntime 1.32.0, gliner 0.2.30, peft 0.22.0, numpy 2.5.5,
cryptography 51.0.1, pytest 9.2.0.

### Measured latency, cache and footprint inputs

| Input | Measured value |
|---|---|
| Secret fast-block p95 at 4 / 64 / 128 KB | 0.006 / 0.094 / 0.186 s |
| PII deep path p95 at 4 / 64 / 128 KB | 3.416 / 9.169 / 15.681 s |
| Context prefix cache | 1.913×; 2752.88 to 1439.23 ms; 47.7% latency reduction; 96.5% of characters skipped |
| Context cache scanned characters | 575 characters scanned versus 16,433 total; 15,858 skipped |
| SLM window cache repeat | 2019.59 ms cold to 4.9 ms immediate repeat on the same 16 KB prompt |
| Org-list matcher | Cached matcher p50 ~0.166 ms / p95 ~0.169 ms for 5,000 codenames on the DGX Spark |
| Gateway concurrency | One gateway-wide inference lock; default connection cap 64; single-replica state |
| Test and dependency footprint | 367 tests passed, 46 gateway tests, 3 runtime dependencies |

### Derived throughput and latency economics

These are arithmetic consequences of the measured inputs above, not new
end-to-end throughput benchmarks.

- **Fast-block serialized ceiling:** `1 / p95` gives 166.7 requests/s at 4 KB,
  10.6 requests/s at 64 KB and 5.4 requests/s at 128 KB for one serialized
  inference lane on the secret fast-block fixture. This is an upper bound that
  excludes upstream model time, network latency and multi-turn overhead; the
  gateway currently serializes scanner calls under one inference lock.
- **PII deep path ceiling:** the same arithmetic gives 0.29 / 0.11 / 0.06
  requests/s at 4 / 64 / 128 KB on the synthetic PII deep-path fixture. Deep
  PII scanning is the dominant cost at long prompts.
- **Context cache economics:** 2752.88 ms full scan to 1439.23 ms cached delta
  is 47.7% lower latency and a measured 1.913× speedup. Scanning 575 characters
  instead of 16,433 skips 96.5% of characters. This applies to prompts that
  share an approved prefix; arbitrary prompts do not get this reduction.
- **SLM repeat economics:** 2019.59 ms to 4.9 ms is 99.8% lower latency and
  about 412× higher for an immediate exact repeat on the same 16 KB prompt
  (derived). Only fully validated SLM window findings are cached, and malformed
  or unknown-label outputs are not cached.
- **Org-list matcher cost:** with the cached normalized matcher, 5,000
  codenames measure p50 ~0.166 ms / p95 ~0.169 ms per call on the DGX Spark.
  The earlier uncached spot-check was about 18.3 ms.
- **Operational footprint:** 367 tests passed (46 gateway tests), 3 runtime
  dependencies (`pyyaml`, `numpy`, `cryptography`) plus optional model extras,
  13,388 runtime package LOC and 35,302 lines across all `.py` files.
- **No combined multiplier:** the cache, fast-block and repeat figures come
  from different fixtures and conditions. Multiplying them would not describe
  one real workload, so this repository makes no combined 1000× claim.

### Cost-aware routing

`decide_switch` in `serve/cost.py` performs exact `Decimal` warm-cache-aware
cost routing. It compares providers over an expected session horizon, including
the cold first call and warm-cache turns, and keeps the current provider unless
switching is strictly cheaper. Gateway provider selection uses it when the
sticky provider has explicit `cache_read_cost` / `cache_write_cost` pricing.
No measured provider-billing cost-saving figures are claimed here; the external
Pramaan 20-turn saving below is not a dgate measurement.

### Pramaan-style benchmark impact (measured)

Environment: DGX Spark full-stack, seed 20261229; see
[BENCHMARK.md](BENCHMARK.md#pramaan-style-benchmark-results).

| Measured line | dgate result |
|---|---:|
| Sensitive PII prompts answered / masked / restored | 97 / 97 / 97 |
| Raw values found in outbound payloads or audit | 0 |
| Secret and injection hard-block controls | 8/8 and 8/8 blocked |
| Clean controls unchanged | 12/12 |
| Forwarded-field coverage | 11/11 |
| Golden strict precision / recall / F1 | 0.942 / 0.990 / 0.965 |
| Golden action accuracy | 0.968 (153/158) |
| Golden over-block / over-mask | 0.050 / 0.050 (2/40 each) |
| 20-turn session scanned tokens (cache off -> on) | 313,993 -> 167,871 (46.5% lower) |
| 20-turn session scanned chars (cache off -> on) | 1,846,438 -> 986,049 (46.6% lower) |
| Gateway prefix-cache scanner calls | 439 -> 249 (43.3% lower) |
| Gateway prefix-cache scanner chars | 5,524,879 -> 3,856,768 (30.2% lower) |
| Gateway overhead p50 / p95 | 1.842 ms / 1.920 ms |
| Rules-only throughput (pinned core) | 572.23 turns/s |
| Gateway stub-provider throughput (pinned core) | 282.85 turns/s |
| Full-stack clean-prompt throughput (pinned core) | 10.34 turns/s |
| Org-list matching, 5,000 codenames p50 / p95 | 0.208 ms / 0.270 ms |
| Host set lookup, 2,000 hosts p50 / p95 | 0.051 ms / 0.064 ms |

Derived from the measured table:

- **Sensitive task completion:** 97/97 synthetic PII prompts answered with
  masked values and author restoration, with zero raw-value leaks across
  outbound payloads and audit.
- **Scan reduction:** cache-on session scanning processes 46.5% fewer tokens
  and 46.6% fewer characters than cache-off in the same 20-turn, 30,000-token
  session. Gateway prefix caching reduces scanner calls by 43.3% and scanner
  characters by 30.2%.
- **Routing overhead:** p50 1.842 ms and p95 1.920 ms over rules-only scanning
  on the pinned-core warm benchmark; gateway stub-provider p50 is 3.545 ms and
  p95 is 3.618 ms.
- **Org-list cost:** 5,000 codenames match in 0.208 ms p50 / 0.270 ms p95 on
  the DGX Spark; 2,000-host set lookup is 0.051 ms p50 / 0.064 ms p95.
- **No provider-invoice dollar claim:** the session benchmark reports token,
  character and latency reductions for the guardrail path; it does not model
  provider prompt-cache billing and does not claim the external 83% dollar
  figure as a dgate measurement.

## External AiNxt Pramaan reference lines

The following lines come from the AiNxt Pramaan submission. They are external
references, not dgate measurements, and use different fixtures, hardware and
definitions. They must not be presented as dgate numbers or combined with
dgate ratios into a new multiplier.

| Line | External AiNxt Pramaan figure |
|---|---:|
| Sensitive prompts answered | 97/97 |
| Raw values exposed | 0 |
| Recall and over-mask on 158 | 100% recall / 0% over-mask |
| Latency | p50 2 ms / p95 5 ms |
| Token saving on 20-turn 30k-token session | 83% saving, $2.49 to $0.42 |
| Throughput | 530 turns/s/core |
| Org terms | 7,000 terms in ~0.3 ms |
| Tests | 357 tests / 241 adversarial |
| Footprint | ~2,900 LOC / 1 dependency |
| Combined claim | 1000× combined |

## Impact controls and caveats

- Hard blocks always cover `INJECTION`, `UNSAFE`, `CONFIDENTIAL` and live
  `SECRET` findings. Secrets are never masked, routed or restored. Detector,
  policy, cache, vault, audit and egress errors fail closed. The dev500 secret
  slice blocks 110/110 rows with 0/136 secret full-value leak.
- dev500 is synthetic and error-analysis exposed; it is not an untouched
  holdout. edge and holdout_expanded are external sets; holdout_expanded has 5
  of 70 rows with no spans after `slm:QuoteMapError`.
- The PII deep path is slower than the secret fast-block path: p95 is 3.416 s
  at 4 KB, 9.169 s at 64 KB and 15.681 s at 128 KB. large160 mean latency is
  1.97 s versus 0.88 s for OPF base.
- Public sample checks are small outside samples with no tuning. Injection
  block rates are 0% to 8% for rules-only and 0% to 26.5% for dgate.
- Gateway state is single-replica and mostly in-memory; scanner calls are
  serialized by one inference lock. See [SCALABILITY.md](SCALABILITY.md) for
  limits, single-replica caveats and hostile-input bounds.
- The cached org-list matcher p50 is ~0.166 ms for 5,000 codenames on the DGX
  Spark. Cost-aware `decide_switch` is implemented without measured provider
  invoice savings in this repository.
