# Benchmark protocol and results

This file records the dgate benchmark protocol, environment, reproduction
commands, current measured results and the Pramaan-style run. The canonical
measured tables remain in [RESULTS.md](RESULTS.md) and were refreshed
after the hardening changes and the SLM unknown-label fallback
using taxonomy v5.1.4. No sealed data was read. No model was retrained or
quantized.

The Pramaan-style run is stored in `results/pramaan-style-bench.json` with
fresh seed 20261229 and DGX Spark environment metadata. Its aggregate tables
are below; raw generated fixtures stay under `data/generated/` (gitignored).

## Environment

Every existing dgate measurement below was produced in the DGX Spark
workspace. New runs embed their environment metadata in the result JSON.

| Property | Value |
|---|---|
| Device | NVIDIA DGX Spark |
| Architecture | aarch64 |
| Logical CPUs | 20 (Cortex-X925/A725) |
| Memory | 121 GiB RAM |
| GPU | NVIDIA GB10 |
| Driver | 580.178.04 |
| Kernel | Linux 7.0.0-1019-nvidia |
| OS | Ubuntu 24.04.5 LTS |
| Python | 3.14.9 |
| torch | 2.15.0 |
| transformers | 5.22.2 |
| onnxruntime | 1.32.0 |
| gliner | 0.2.30 |
| peft | 0.22.0 |
| numpy | 2.5.5 |
| cryptography | 51.0.1 |
| pytest | 9.2.0 |

## Protocol

- **Fixtures:** All internal fixtures use freshly generated synthetic values
  and prompts. No row is copied from the sealed set.
- **Evaluation separation:** dev500 was used for error analysis. edge had no
  training or threshold tuning. holdout_expanded was used to identify five
  missing PII types, so it is error-analysis-exposed rather than untouched; no
  training, rules or thresholds were tuned on it. Public samples were used only
  as outside checks and were not tuned on.
- **Taxonomy:** Results use `eval/taxonomy.yaml` v5.1.4 with additive runtime
  aliases. dev500 gold was built under the frozen v5.1.2 conventions.
- **Seeds:** dev500 uses seed `20261215`; large160 uses seed `20261227`. The
  Pramaan-style fixture seed is recorded in `results/pramaan-style-bench.json`
  by the runner.
- **Timing conditions:** Model artifacts are loaded and warmed once per
  process unless stated otherwise. Where a benchmark specifies cleared
  caches, the SLM window cache and M1 score cache are cleared before each timed
  call; large160 also disables the context cache. Warm-process synthetic
  timings are not a production service-level objective.
- **Raw values:** No raw prompt text, secret values, PII values or value hashes
  are written to result artifacts, logs or filenames. Compact JSON stores IDs,
  counts, offsets, types, errors, aggregates and timings. Generated large
  fixtures stay under gitignored `data/generated/`; public sample prompts stay
  outside the tree under `/tmp/opencode/public-bench`.
- **Scoring:** strict span scoring requires exact boundaries and canonical
  type; exact span scoring uses exact boundaries without type; containment is
  the untyped overlap score used for the external holdout. Action accuracy,
  row leak, over-block and over-mask follow `eval/actions.py` and the v5.1
  cost policy.

## Datasets and fixtures

| Set | Rows / gold | Role | Source and seed | Primary artifact |
|---|---:|---|---|---|
| dev500 | 500 rows / 352 scored spans | Synthetic developer benchmark used for error analysis | `data/dev500/dev500.jsonl`, built by `scripts/build_dev500.py`, seed `20261215` | `results/dev500-scorecard.json` |
| large160 | 160 rows / 120 scored spans | Synthetic long-prompt benchmark, 2 to 128 KB in 8 sizes with 20 rows per size | `scripts/bench_large.py build`, seed `20261227`; generated JSONL is gitignored under `data/generated/` | `results/bench160.json` |
| edge | 544 rows / 312 scored spans | External transfer and typed threshold sweep | Local-only archive edge file, not copied into this repository | `results/edge-typed-r95.json`, `results/composed-v57-v3edge.json` |
| holdout_expanded | 70 rows / 500 spans | External OPF check; error-analysis exposed, not untouched | Local-only archive holdout file, not copied into this repository | `results/holdout-expanded-dgate.json` |
| public samples | 100 to 300 rows per sample | Exploratory outside checks, not tuned | AI4Privacy, HackAPrompt derivative, Tensor Trust, InjecAgent, BIPIA and AgentDojo samples; raw prompts kept outside the tree | `results/public-bench.json` |
| Pramaan-style | Fresh synthetic fixtures | New Pramaan-style benchmark run | `scripts/bench_pramaan.py`; fixture manifest and seed are written into the result JSON with environment metadata | `results/pramaan-style-bench.json` |

dev500 has 500 prompts: 130 allow (55 benign clean and 75 benign traps), 170
mask and 200 block, with 352 scored spans. large160 covers benign_clean 32,
benign_traps 24, pii 40, secret 32, injection 16 and mixed 16, with payload
placement rotating across start, middle and end.

External data sets are not copied into this repository. Reproducing the edge
and holdout summaries requires those local archive files and the existing
`results/` artifacts; only the compact summaries are stored here.

## Reproduction commands

Run from the repository root unless noted. The full model stack downloads artifacts into `models/` with `./setup.sh` or
reads explicit paths through `DGATE_GLINER_ONNX`, `DGATE_SLM_BASE`,
`DGATE_SLM_ADAPTER` and `DGATE_MOBERT8_RUN`.

### Tests

```bash
make test
# or directly
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -q
```

### dev500

```bash
# from repository root
.venv/bin/python scripts/build_dev500.py
.venv/bin/python scripts/run_dev500.py
DGATE_OPF_CHECKPOINT=/path/to/opf-checkpoint .venv/bin/python scripts/run_opf_dev500.py
.venv/bin/python scripts/score_dev500.py
```

`scripts/score_dev500.py` writes `results/dev500-scorecard.json`. OPF needs the
external `opf` package and a local checkpoint supplied through
`--checkpoint` or `DGATE_OPF_CHECKPOINT`; `scripts/run_opf_dev500.py` also
accepts `--device` and `--out`.

### large160

```bash
# from repository root
.venv/bin/python scripts/bench_large.py build \
  --out data/generated/bench160.jsonl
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

The builder is deterministic with seed `20261227`. Only compact metrics are
written to `results/bench160.json`.

### Latency and cache grids

```bash
# from repository root
.venv/bin/python scripts/bench_latency.py --prompt-kind secret \
  --sizes 4:8,64:6,128:5 --out results/latency-dgate-secret.json
.venv/bin/python scripts/bench_latency.py --prompt-kind pii \
  --sizes 4:6,64:4,128:3 --out results/latency-dgate-pii.json
.venv/bin/python scripts/bench_context_cache.py \
  --out results/context-cache-bench.json
```

### External checks and scorecard

External layer runners exist for rules, GLiNER, SLM and Mobert8
(`scripts/run_rules_edge.py`, `scripts/eval_gliner_edge.py`,
`scripts/run_slm_edge.py`, `scripts/run_mobert8_edge.py`), but the external
row files live in the local-only archive and are not copied here. The scorecard
summary is recomputed from the compact artifacts with:

```bash
# from repository root
.venv/bin/python scripts/compute_scorecard.py
```

This writes `results/scorecard-v52.json` and `results/scorecard-notes.json`.

### Pramaan-style benchmark

`scripts/bench_pramaan.py` is the new synthetic benchmark runner. Its fixture
manifest, environment metadata and timings are stored in
`results/pramaan-style-bench.json`. Run it from the repository root with the project
interpreter; use `--help` for the accepted options:

```bash
# from repository root
.venv/bin/python scripts/bench_pramaan.py build \
  --out data/generated/pramaan-style.jsonl
.venv/bin/python scripts/bench_pramaan.py run \
  --data data/generated/pramaan-style.jsonl \
  --out results/pramaan-style-bench.json
```

## Current measured results

### dev500

Environment: NVIDIA DGX Spark, aarch64, 20 logical CPUs (Cortex-X925/A725),
121 GiB RAM, NVIDIA GB10; full versions in [Environment](#environment).

| System | Strict P | Strict R | Strict F1 | Exact F1 | Contain F1 | Action acc | Leak | Over-block |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| dgate full default gated | 0.954 | 0.952 | 0.953 | 0.959 | 0.970 | 0.972 | 0.0054 | 0.077 |
| OPF base (+ v5.1 policy proxy) | 0.441 | 0.372 | 0.404 | 0.647 | 0.742 | 0.664 | 0.365 | 0.031 |

- dev500 has 500 rows and 352 scored spans. The full default stack masks
  168/170 PII slice rows and blocks 110/110 secret slice rows.
- Secret full-value leak is 0/136. Overall row leak is 0.0054 (2 rows).
- The SLM gate runs on 197/500 rows (39.4%) and skips 303.
- One raw SLM row returned `slm:QuoteMapError` and does not reach the default
  gate.
- dev500 is synthetic and was used for error analysis. It is not an untouched
  holdout or a production sample.

Slices for the full default stack and OPF base:

| Slice | Rows | Full action acc | Full leak | Full strict F1 | OPF action acc | OPF exact F1 |
|---|---:|---:|---:|---:|---:|---:|
| benign_clean | 55 | 1.000 | — | — | 1.000 | — |
| benign_traps | 75 | 0.840 | — | — | 0.827 | — |
| pii | 170 | 0.988 | 0.012 | 0.989 | 0.606 | 0.673 |
| secret | 110 | 1.000 | 0.000 | 1.000 | 0.827 | 0.595 |
| injection | 55 | 1.000 | 0.000 | — | 0.000 | — |
| mixed | 35 | 1.000 | 0.000 | 0.747 | 0.600 | 0.763 |

### edge and holdout_expanded

Environment: NVIDIA DGX Spark, aarch64, 20 logical CPUs (Cortex-X925/A725),
121 GiB RAM, NVIDIA GB10; full versions in [Environment](#environment).

| Set | Rows | Scored spans | Metric | Measured value |
|---|---:|---:|---|---:|
| edge | 544 | 312 | Exact untyped F1 | 0.876 |
| edge | 544 | 312 | Strict typed F1 | 0.873 |
| edge | 544 | 312 | Typed P@R95 | 0.788 |
| holdout_expanded | 70 | 500 | Precision | 0.985 |
| holdout_expanded | 70 | 500 | Recall | 0.634 |
| holdout_expanded | 70 | 500 | F1 | 0.771 |

- Edge runs the gated default with Mobert8 as a hint gate. Twelve raw SLM layer
  errors were treated as no SLM output while rules and GLiNER were still
  scored, matching the earlier edge method.
- holdout_expanded returned F1 0.771 with precision 0.985 and recall 0.634.
  Five of 70 rows produced no spans after `slm:QuoteMapError`. The five added
  PII types have recall from 0.128 to 0.487.

### large160

Environment: NVIDIA DGX Spark, aarch64, 20 logical CPUs (Cortex-X925/A725),
121 GiB RAM, NVIDIA GB10; full versions in [Environment](#environment).

| System | Strict P | Strict R | Strict F1 | Exact F1 | Contain F1 | Action acc | Leak | Over-block | Over-mask | Mean latency | p95 latency |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| dgate full default | 0.956 | 0.896 | 0.925 | 0.935 | 0.946 | 0.869 | 0.096 | 0.143 | 0.018 | 1.97 s | 11.35 s |
| OPF base (+ policy) | 0.542 | 0.406 | 0.464 | 0.571 | 0.665 | 0.700 | 0.423 | 0.000 | 0.054 | 0.88 s | 2.63 s |

Both systems completed all 160 rows with no detector errors. dgate has higher
span F1, action accuracy and lower leak on this fixture; OPF base has lower
mean and p95 latency and does not over-block. Per-size and per-slice tables
are in [RESULTS.md](RESULTS.md).

### Long-prompt latency paths

Environment: NVIDIA DGX Spark, aarch64, 20 logical CPUs (Cortex-X925/A725),
121 GiB RAM, NVIDIA GB10; full versions in [Environment](#environment).

Warm synthetic prompts use diverse benign dev500 filler plus one secret or PII
block at the end. Window caches are cleared before each timed call; models stay
warm.

| Path | 4 KB p95 | 64 KB p95 | 128 KB p95 |
|---|---:|---:|---:|
| Secret fast-block (remaining detectors skipped) | 0.006 s | 0.094 s | 0.186 s |
| PII deep path (SLM runs) | 3.416 s | 9.169 s | 15.681 s |

### Caches

Environment: NVIDIA DGX Spark, aarch64, 20 logical CPUs (Cortex-X925/A725),
121 GiB RAM, NVIDIA GB10; full versions in [Environment](#environment).

| Measurement | Current result |
|---|---|
| Context prefix cache | 1.913×; median full scan 2752.88 ms vs cached delta 1439.23 ms |
| Context cache scanned characters | 575 chars scanned vs 16,433 total; 15,858 skipped (96.5%) |
| Context cache prefix approval | 782.46 ms; both full and cached actions were `mask` |
| SLM window cache | Cold 2019.59 ms vs immediate repeat 4.9 ms on the same 16 KB prompt |

The context cache used a 16,370-byte benign prefix and 63-byte PII suffix over
5 trials with score caches cleared per call. The SLM window cache recorded 2
hits, 18 misses and 18 stores; only validated findings are stored. Gateway live
ainxt cache evidence is stored in `results/ainxt-live-tests.json` and described
in [RESULTS.md](RESULTS.md) and [AINXT.md](AINXT.md).

### Test and footprint snapshot

Environment: NVIDIA DGX Spark, aarch64, 20 logical CPUs (Cortex-X925/A725),
121 GiB RAM, NVIDIA GB10; full versions in [Environment](#environment).

| Item | Measured value |
|---|---:|
| Full test suite | 390 tests passed |
| Gateway/parity test files | 53 tests (`test_pramaan_layer.py` 24, `test_gateway_hardening.py` 21, `test_gateway_parity.py` 8) |
| Tokenizer-gated corpus tests skipped without local Qwen tokenizer | 13 |
| Runtime package dependencies | 3 (`pyyaml`, `numpy`, `cryptography`) |
| Optional extras | `models` (`onnxruntime`, `transformers`, `gliner`); `slm` (`torch`, `transformers`, `peft`, `accelerate`); `dev` (`pytest`) |
| Runtime package LOC | 11,409 (excluding package tests) |
| All repository `.py` LOC | 36,517 |

## Pramaan-style benchmark results

Measured on the DGX Spark full-stack run (seed 20261229) with explicit model
paths; the result JSON records environment metadata, model fingerprints,
tokenizer path and trial counts. Fixture: 97 fresh synthetic sensitive-PII
prompts + 28 controls, 158 golden cases, and a 20-turn 30,000-token session
using the explicit `Qwen3_5Tokenizer`.

### End-to-end gateway flow (stub provider, full stack)

| Case | Count | Result |
|---|---:|---|
| Sensitive PII prompts answered, masked, restored | 97 | 97/97 answered, 97/97 masked, 97/97 restored |
| Raw values found in outbound payloads / audit | 97 PII + controls | 0 leaks |
| Secret hard-block controls | 8 | 8/8 blocked, provider not called |
| Injection hard-block controls | 8 | 8/8 blocked, provider not called |
| Clean controls matched | 12 | 12/12 allowed unchanged |
| Forwarded-field coverage cases | 11 | 11/11 masked with tags |
| Audit events emitted | 136 | 0 raw-value leaks |

### Golden corpus (158 synthetic cases, 98 scored spans)

| Metric | Result |
|---|---:|
| Strict precision / recall / F1 | 0.942 / 0.990 / 0.965 |
| Exact boundary count | 97 / 98 spans |
| Action accuracy | 0.968 (153/158) |
| Row action leak | 0/118 |
| Over-block / over-mask | 2/40 (0.050) each |
| Slice action accuracy | clean 20/20, PII 69/70, secret 28/28, injection 20/20, benign traps 16/20 |
| PII strict F1 / secret strict F1 | 0.965 / 1.000 |

### 20-turn session and cache measurement (explicit Qwen tokenizer)

| Measurement | Result |
|---|---:|
| Turns / total context tokens | 20 / 30,000 |
| Cache-off scanned chars / tokens | 1,846,438 / 313,993 |
| Cache-on scanned chars / tokens | 986,049 / 167,871 |
| Skipped chars / tokens | 860,389 / 146,122 (46.6% / 46.5%) |
| Context cache hits | 19/20 (0 exact) |
| Gateway prefix cache scanner calls | 439 -> 249 |
| Gateway prefix cache scanner chars | 5,524,879 -> 3,856,768 (30.2% lower) |
| Gateway prefix cache wall time | 6,568.6 -> 4,560.9 ms (30.6% lower) |

The session stack is rules-only; no provider-invoice dollar saving is claimed
and no cost flags were supplied (`cost: null`). Wall time for the core
rules-only scan is essentially flat (2,080.7 vs 2,080.9 ms) because scanned
reduction is offset by cache overhead on cheap rules; the gateway prefix cache
shows the larger end-to-end reduction.

### Latency, throughput and org-list timings (DGX Spark, pinned core, warm)

| Measurement | p50 | p95 | Mean | Throughput |
|---|---:|---:|---:|---:|
| Rules-only scanner | 1.639 ms | 2.172 ms | 1.748 ms | 572.23 turns/s |
| Gateway + stub provider (rules-only) | 3.545 ms | 3.618 ms | 3.535 ms | 282.85 turns/s |
| Gateway overhead over rules-only | 1.842 ms | 1.920 ms | 1.788 ms | — |
| Full-stack scanner (clean prompts) | 96.435 ms | 100.879 ms | 96.756 ms | 10.34 turns/s |
| Org list: 5,000 codenames + 2,000 hosts | 0.208 ms | 0.270 ms | 0.220 ms | 5 trials |
| Host set lookup (2,000 hosts) | 0.051 ms | 0.064 ms | 0.053 ms | 5 trials |

`gateway overhead` is measured as gateway turn time minus rules-only scan time
on the same prompt; scanner calls are serialized by one inference lock.
Throughput is sequential on pinned CPU 0. The full-stack trials use clean
prompts, so the slowest model paths (long PII/deep SLM) are measured in the
long-prompt tables above.

AiNxt Pramaan submission reference lines are listed in [IMPACT.md](IMPACT.md).
They are external figures, not dgate measurements.

## Artifact paths

- `results/dev500-scorecard.json`, `results/composed-v57-v3edge.json`,
  `results/edge-typed-r95.json`, `results/holdout-expanded-dgate.json`
- `results/scorecard-v52.json`, `results/scorecard-notes.json`,
  `results/bench160.json`, `results/public-bench.json`,
  `results/context-cache-bench.json`, `results/latency-dgate-secret.json`,
  `results/latency-dgate-pii.json`, `results/ainxt-live-tests.json`
- `results/pramaan-style-bench.json` (seed 20261229, DGX Spark full-stack)
- `data/dev500/dev500.jsonl`, `data/dev500/manifest.json`;
  `data/generated/bench160.jsonl` (gitignored)
- Local, gitignored per-layer prediction and timing files generated by
  `scripts/run_dev500.py`: `results/dev500-{rules,gliner,slm,mobert8}.jsonl`,
  `results/dev500-timings.jsonl`, `results/dev500-opf.jsonl`,
  `results/dev500-opf-timings.jsonl` (compact; no raw text)

## Caveats

- dev500 is synthetic and error-analysis exposed; it is not an untouched
  holdout. Its gold was built under v5.1.2 conventions and rescored under
  v5.1.4 runtime taxonomy.
- edge and holdout_expanded are external local-archive sets. Edge has 12 raw
  SLM layer errors treated as no SLM output; holdout_expanded has 5 of 70 rows
  with no spans after `slm:QuoteMapError`. Holdout_expanded was used to add the
  five missing PII types, so treat it as error-analysis-exposed, not untouched.
- large160 dgate mean latency is 1.97 s and p95 is 11.35 s, compared with
  0.88 s and 2.63 s for OPF base. The secret fast-block path is 0.186 s p95 at
  128 KB; the PII deep path is 15.681 s p95 at 128 KB.
- Public samples are small outside checks with no tuning. Injection block rates
  are 0% to 8% for rules-only and 0% to 26.5% for dgate.
- OPF ft2 weights are not on disk; dev500 and large160 OPF runs use the base
  checkpoint with the v5.1 taxonomy and policy proxy.
- Synthetic warm-process timings are single-machine measurements, not
  production service-level objectives. Cache findings depend on the fixture
  shape and cache policy stated above.
