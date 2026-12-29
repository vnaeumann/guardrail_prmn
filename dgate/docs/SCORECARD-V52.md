# Scorecard (measured metrics)

Updated: 29 December 2026. The file name `SCORECARD-V52.md` and the artifact
names `scorecard-v52.json`, `composed-v57-v3edge.json` and internal `v6` field
names are historical; the product is dgate.

Measurements were produced in the DGX Spark workspace: NVIDIA DGX Spark,
aarch64, 20 logical CPUs (Cortex-X925/A725), 121 GiB RAM, NVIDIA GB10 (driver
580.178.04), Linux 7.0.0-1019-nvidia, Ubuntu 24.04.5 LTS, Python 3.14.9. Existing
27 December 2026 artifacts did not embed hardware fields; new runs embed
environment metadata. Full versions are in
[BENCHMARK.md](BENCHMARK.md#environment).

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

## Notes

- All metrics were refreshed on 27 December 2026 using taxonomy v5.1.4 and
  the SLM unknown-label fallback. Unknown SLM type labels now become generic
  `PII` masks and are not cached. Malformed output and unmappable quotes still
  fail closed.
- `edge_exact_f1`: edge 544-row set, dgate default exact untyped F1 0.875536.
  12 raw SLM layer errors were treated as no SLM output while rules and
  GLiNER were still scored. Source: `results/edge-typed-r95.json`.
- `edge_typed_p_at_r95`: strict typed precision at recall of at least 0.95 is
  0.788114 at GLiNER threshold 0.40, with recall 0.977564 and F1 0.872675.
- `holdout_f1`: holdout_expanded has 70 rows and 500 gold spans. Untyped
  containment reaches P 0.984894, R 0.634 and F1 0.771419. Five rows fail
  closed with `slm:QuoteMapError` and return no spans. The five added PII
  types have recall from 0.128 to 0.487. Source:
  `results/holdout-expanded-dgate.json`.
- `dev_f1`: dev500 strict F1 0.953059. Action accuracy is 0.972. The set is
  synthetic and has been used for error analysis. It is not an untouched
  holdout. The manifest has 433 raw spans; 352 are scored and 81 INJECTION
  spans are excluded.
- `hard_negative_overmask` and `hard_negative_overblock`: dev500
  benign_traps allow rows. Ten of 75 are blocked and 2 of 75 are masked.
- `secret_type_accuracy`: secret span F1, `2PR/(P+R)` on dev500.
- `secret_leak`: full-value gold secret spans not fully covered by a predicted
  mask or block, 0/136. Overall row action leak on dev500 is 0.0054 (2 rows).
- `p95_*`: warm default_gated latency on the synthetic secret fast-block
  fixture. The rules fast block skips GLiNER, Mobert8 and SLM. See
  `scripts/bench_latency.py`.
