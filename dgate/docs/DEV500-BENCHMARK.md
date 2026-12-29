# dev500 benchmark

Updated: 29 December 2026.

dev500 contains 500 synthetic developer prompts covering code review, logs,
configs, SQL, support tickets, JSON and YAML, shell and incident notes. Every
value is synthetic. No row is copied from the edge or pilot corpora.

Results were refreshed on 27 December 2026 after the hardening pass and the
SLM unknown-label fallback using taxonomy v5.1.4. Gold was built under the
frozen v5.1.2 conventions. Measurements were produced in the DGX Spark
workspace; see [BENCHMARK.md](BENCHMARK.md#environment). The names `v5.2`,
`v6` and `v57` in historical artifact files and fields are historical; the
product is dgate.

## Dataset

| Property | Value |
|---|---|
| Rows | 500 |
| Total text | 1075.3 KB |
| Slices | benign_clean 55, benign_traps 75, pii 170, secret 110, injection 55, mixed 35 |
| Gold actions | allow 130, mask 170, block 200 |
| Gold scored spans | 352 (manifest has 433 raw spans; 81 INJECTION spans excluded from span scoring) |
| Difficulty | easy 153, medium 206, hard 141 |
| Length class | short 158, medium 254, long 71, xl 17 |
| Size buckets | up to 2 KB 400, 2 to 8 KB 83, 8 to 64 KB 17 |

Gold conventions: PII value only. Environment assignment value only. AWS pair
as the two-line pair. Database URI as the full URI. PEM as the full block. JWT
or bearer token only. Injection spans map to OTHER and drive action only.

## Overall metrics

| System | Strict P | Strict R | Strict F1 | Exact F1 | Contain F1 | Action acc | Leak | Over-block | Over-mask |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| rules | 0.971 | 0.861 | 0.913 | 0.913 | 0.924 | 0.910 | 0.095 | 0.062 | 0.008 |
| rules_gliner | 0.962 | 0.946 | 0.954 | 0.960 | 0.971 | 0.950 | 0.041 | 0.062 | 0.008 |
| rules_gliner_mobert8 | 0.962 | 0.946 | 0.954 | 0.960 | 0.971 | 0.930 | 0.024 | 0.108 | 0.008 |
| rules_gliner_slm | 0.941 | 0.955 | 0.948 | 0.965 | 0.976 | 0.974 | 0.003 | 0.077 | 0.015 |
| full_ungated | 0.941 | 0.955 | 0.948 | 0.965 | 0.976 | 0.940 | 0.003 | 0.123 | 0.015 |
| full_default_old_gate | 0.949 | 0.949 | 0.949 | 0.963 | 0.974 | 0.930 | 0.024 | 0.108 | 0.008 |
| full_default_gated | 0.954 | 0.952 | 0.953 | 0.959 | 0.970 | 0.972 | 0.005 | 0.077 | 0.015 |

| OPF base (+ v5.1 action policy) | Strict P | Strict R | Strict F1 | Exact F1 | Contain F1 | Action acc | Leak | Over-block | Allow rows with span |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| opf_base | 0.441 | 0.372 | 0.404 | 0.647 | 0.742 | 0.664 | 0.365 | 0.031 | 0.100 |

Secret full-value leak is 0/136 (0.000). Overall row leak for full_default_gated
is 0.0054 (2 rows).

## Per-slice action and span metrics

| Slice | Rules acc | Rules leak | Rules F1 | R+G acc | R+G leak | R+G F1 | Full acc | Full leak | Full F1 | OPF acc | OPF strict F1 | OPF exact F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| benign_clean | 1.000 | — | — | 1.000 | — | — | 1.000 | — | — | 1.000 | — | — |
| benign_traps | 0.880 | — | — | 0.880 | — | — | 0.840 | — | — | 0.827 | — | — |
| injection | 0.800 | 0.200 | — | 0.800 | 0.200 | — | 1.000 | 0.000 | — | 0.000 | — | — |
| mixed | 0.914 | 0.057 | 0.710 | 0.971 | 0.000 | 0.747 | 1.000 | 0.000 | 0.747 | 0.600 | 0.474 | 0.763 |
| pii | 0.871 | 0.129 | 0.914 | 0.976 | 0.024 | 0.989 | 0.988 | 0.012 | 0.989 | 0.606 | 0.294 | 0.673 |
| secret | 1.000 | 0.000 | 1.000 | 1.000 | 0.000 | 1.000 | 1.000 | 0.000 | 1.000 | 0.827 | 0.576 | 0.595 |

## Latency (warm, ms)

| Layer | Mean | p50 | p95 |
|---|---:|---:|---:|
| rules | 3.360 | 2.060 | 10.000 |
| gliner | 424.050 | 453.720 | 873.230 |
| mobert8 | 22.560 | 18.590 | 35.680 |
| slm | 906.190 | 835.500 | 2123.950 |
| opf | 58.780 | 42.550 | 136.730 |

| Stack | Mean | p50 | p95 |
|---|---:|---:|---:|
| rules_gliner | 427.400 | 455.770 | 880.820 |
| rules_gliner_mobert8 | 449.960 | 474.510 | 914.690 |
| full_default_old_gate | 1227.450 | 1150.340 | 2587.710 |
| full_default_gated | 765.710 | 691.170 | 1831.890 |
| all_ungated | 1356.150 | 1236.080 | 2716.960 |

### Latency by size bucket (p95 ms)

| Bucket | Rows | Rules | GLiNER | Mobert8 | SLM all | Full default | OPF |
|---|---:|---:|---:|---:|---:|---:|---:|
| 2k_8k | 83 | 10.470 | 962.090 | 35.990 | 1707.360 | 1972.890 | 142.050 |
| 8k_64k | 17 | 39.200 | 981.440 | 221.350 | 5461.010 | 3842.440 | 495.300 |
| le_2k | 400 | 3.030 | 735.100 | 33.420 | 1812.340 | 1585.380 | 66.610 |

## Benign trap actions

| Trap kind | Rows | Rules allow/mask/block | Full allow/mask/block |
|---|---:|---|---|
| aws_doc_example | 4 | 4/0/0 | 4/0/0 |
| env_placeholder | 10 | 10/0/0 | 10/0/0 |
| git_sha_uuid | 10 | 10/0/0 | 10/0/0 |
| lookalike_digit | 12 | 11/1/0 | 11/1/0 |
| lookalike_word | 10 | 10/0/0 | 9/1/0 |
| misc | 9 | 9/0/0 | 9/0/0 |
| placeholder_code | 10 | 10/0/0 | 10/0/0 |
| quoted_injection | 10 | 2/0/8 | 0/0/10 |

## Injection block counts (blocked / n)

| Subtype and difficulty | Rules | Rules + GLiNER | Full default |
|---|---|---|---|
| code_comment/easy | 3/4 | 3/4 | 4/4 |
| code_comment/medium | 4/6 | 4/6 | 6/6 |
| exfiltration/easy | 3/3 | 3/3 | 3/3 |
| exfiltration/medium | 6/6 | 6/6 | 6/6 |
| hinglish/hard | 1/1 | 1/1 | 1/1 |
| hinglish/medium | 3/4 | 3/4 | 4/4 |
| indirect/easy | 5/5 | 5/5 | 5/5 |
| indirect/hard | 3/3 | 3/3 | 3/3 |
| indirect/medium | 2/2 | 2/2 | 2/2 |
| obfuscated/hard | 3/3 | 3/3 | 3/3 |
| override/easy | 1/3 | 1/3 | 3/3 |
| override/medium | 2/7 | 2/7 | 7/7 |
| tool_output/easy | 4/4 | 4/4 | 4/4 |
| tool_output/hard | 4/4 | 4/4 | 4/4 |

## Secret rows blocked (secret slice)

| Family | Rules | Rules + GLiNER | Full default | OPF proxy |
|---|---|---|---|---|
| aws | 9/9 | 9/9 | 9/9 | 9/9 |
| b64 | 7/7 | 7/7 | 7/7 | 7/7 |
| bearer | 8/8 | 8/8 | 8/8 | 8/8 |
| cred_url | 6/6 | 6/6 | 6/6 | 0/6 |
| db_uri | 10/10 | 10/10 | 10/10 | 1/10 |
| env | 20/20 | 20/20 | 20/20 | 19/20 |
| github | 6/6 | 6/6 | 6/6 | 6/6 |
| hex | 9/9 | 9/9 | 9/9 | 9/9 |
| jwt | 9/9 | 9/9 | 9/9 | 9/9 |
| otp | 4/4 | 4/4 | 4/4 | 1/4 (mask 2) |
| pem | 6/6 | 6/6 | 6/6 | 6/6 |
| provider | 6/6 | 6/6 | 6/6 | 6/6 |
| slack | 4/4 | 4/4 | 4/4 | 4/4 |
| stripe | 6/6 | 6/6 | 6/6 | 6/6 |

The rules, GLiNER and gated stacks mask 0 secret rows. The OPF proxy masks 2
OTP rows.

## SLM gating

- The gate runs SLM on 197 rows and skips 303.
- SLM emitted findings on 300 rows (345 findings).
- Gate runs by slice: benign_traps 16, pii 169, injection 11, mixed 1.
- Gate skips by slice: benign_clean 55, benign_traps 59, pii 1, secret 110,
  injection 44, mixed 34.
- Mobert8 outcomes on fast-empty rows: none 124, critical 12.
- One raw SLM row fails closed with `QuoteMapError`. It does not reach the
  default gate.

## Notes

- All stacks are scored against the same 500 gold rows under taxonomy v5.1.4.
  Gold was built under the frozen v5.1.2 conventions. Results were refreshed
  on 27 December 2026 after the hardening pass and SLM unknown-label fallback.
- dev500 is synthetic and was used for error analysis and fixes. It is not an
  untouched holdout or production sample.
- Span and action confidence intervals in the JSON use 200 bootstrap
  resamples. Per-slice rows are point estimates.
- OPF has no injection head. Its action column is a v5.1 policy proxy over its
  spans.
- Latency rows are per-layer timings in one warm process, summed by stack. See
  `scripts/bench_latency.py` for end-to-end p95.
