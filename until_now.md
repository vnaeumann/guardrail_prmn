# until_now

Live handoff for the repository. Last updated: 2026-12-29.

## Current state

- Active project: `dgate/` at the repository root. Historical versions are in
  local-only, gitignored `archive/` (183 GB, not pushed).
- Tests: 367 passed with `make dgate-test`. `.venv` has the dev, model and SLM
  extras. `.venv-train` has `cryptography`. Thirteen tokenizer-gated corpus
  tests skip on machines without the local Qwen tokenizer. Gateway parity
  tests are in `serve/tests/test_gateway_parity.py`.
- Measurement environment: NVIDIA DGX Spark, aarch64, 20 logical CPUs
  (Cortex-X925/A725), 121 GiB RAM, NVIDIA GB10 (driver 580.178.04), Linux
  7.0.0-1019-nvidia, Ubuntu 24.04.5 LTS, Python 3.14.9. Existing 27 December 2026
  artifacts were produced in this workspace without embedded hardware fields;
  new runs embed environment metadata. See `docs/BENCHMARK.md#environment`.
- Scorecard metrics: edge exact F1 0.876, edge typed P@R95 0.788, dev500 strict
  F1 0.953, hard-negative over-mask 0.027, hard-negative over-block 0.133,
  secret span F1 0.957, secret full-value leak 0/136, and fast-block p95
  0.094/0.186 s at 64/128 KB. Holdout_expanded F1 is 0.771.
- All benchmark artifacts were refreshed on 27 December 2026 after the
  hardening pass using taxonomy v5.1.4. dev500 gold was built under the frozen
  v5.1.2 conventions. The names `v5.2`, `v6` and `v57` in historical artifact
  files and fields are historical; the product is dgate.
- large160: 160 new synthetic prompts from 2 to 128 KB, seed 20261227,
  20 prompts per size. Dataset is generated under `data/generated/`
  (gitignored). Compact metrics are in `results/bench160.json`.
  - dgate: action 0.869, strict F1 0.925, exact F1 0.935, leak 0.096,
    mean 1.97 s, p95 11.35 s. Both systems finished with 0 errors.
  - OPF base: action 0.700, strict F1 0.464, exact F1 0.571, leak 0.423,
    mean 0.88 s, p95 2.63 s.
- dev500: action 0.972, strict F1 0.953, exact F1 0.959, overall row leak
  0.0054 (2 rows), secret full-value leak 0/136 (0.0). The manifest has 433 raw
  spans; 352 are scored and 81 INJECTION spans are excluded from span scoring.
  One raw SLM row fails closed with `QuoteMapError` and does not reach the
  default gate.
- Edge: exact untyped F1 0.876, strict typed P/R/F1 0.788/0.978/0.873, typed
  P@R95 0.788 at GLiNER threshold 0.40. 12 raw SLM layer errors were treated
  as no SLM output while rules and GLiNER were scored.
- Holdout: P 0.985 / R 0.634 / F1 0.771. 5 of 70 rows fail closed with
  `slm:QuoteMapError` and return no spans. The five added PII types have
  recall 0.128 to 0.487.
- Public benchmark smoke tests (27 December 2026, small samples, no tuning):
  AI4Privacy PII-Masking-300k validation rows 0 to 99, 403 mapped gold spans:
  dgate strict F1 0.320 and overlap F1 0.413, with 3/100 rows with
  `slm:QuoteMapError` (down from 31 before the unknown-label fallback). OPF
  base strict F1 0.339, overlap F1 0.354. Prompt injection: Tensor Trust block
  rate 0.265 on 200 attacks. HackAPrompt 0.088 attack vs 0.096 benign.
  InjecAgent attacker 0.033 vs user 0.000. BIPIA code 0.000, email 0.150 vs
  0.250, table 0.000 vs 0.050. AgentDojo 0.134 vs 0.107. Rules-only block rates
  are 0% to 8%. Aggregates: `dgate/results/public-bench.json`. The 2M
  AI4Privacy ID and official HackAPrompt dataset were not accessible; public
  300k and a HackAPrompt derivative were used.
- Caches: context prefix cache 1.913× (2753 to 1439 ms, 575 chars scanned vs
  16,433, 15,858 skipped). Prefix approval 782 ms. SLM window cache 2019.6 to
  4.9 ms repeat. Gateway live test from 22 December 2026: 38 audit events,
  36 prefix hits, context cache 28 prefix + 6 exact hits, 64,993 chars skipped.
- Latency: secret fast-block p95 0.006/0.094/0.186 s at 4/64/128 KB. PII deep
  path p95 3.416/9.169/15.681 s. Warm dev500 default p95 1832 ms (mean
  766 ms). The rules fast block skips GLiNER, Mobert8 and SLM.
- Org matcher: cached; measured p50 ~0.166 ms and p95 ~0.169 ms for 5,000
  codenames on the DGX Spark.
- Gateway: OpenAI-compatible `/v1/chat/completions` (non-streaming and
  buffered SSE), `/v1/models`, tool/function/tool-call passthrough, strict
  forwarded-field allowlist, encrypted vault with AAD-origin binding when
  provided, author and partial restore, optional `display_gate`
  (`--display-gate` / `DGATE_DISPLAY_GATE`), org codenames/customers/internal
  hosts with admin `Gateway.update_org_lists` and literal-aware LOCAL routing,
  optional `--confirm-local` / `DGATE_CONFIRM_LOCAL` confirmation headers,
  signed outbound requests with committed-history verification
  (`serve/signing.py`), cost-aware stickiness (`serve/cost.py::decide_switch`
  with provider cache rates), PIN context SECRET hard block, egress re-scan
  over the full outbound payload, value-free audit and branching chat-prefix
  cache. `ContextCache` is on by default.
- ainxt live check: `ainxt 1.0.0` is installed at `~/.ainxt/bin/ainxt`. Model
  `dgate` is configured in `~/.ainxt/config.toml` with upstream Ollama Cloud
  `gpt-oss:20b` and the OpenCode Ollama key in gitignored `dgate/.env`. The
  18/18 prompt run on 22 December 2026 produced expected outcomes. It was not
  repeated after the hardening pass. See `dgate/docs/AINXT.md` and
  `dgate/results/ainxt-live-tests.json`.
- Git: no remote is configured and nothing has been pushed. `archive/` is
  ignored and local-only. The LoRA adapter is a local gitignored artifact, not
  tracked in git; local zip archives were deleted. Synthetic SLM training and
  validation windows are in `dgate/open-data/slm/` under CC-BY-4.0.
- Docs: new operating docs added under `dgate/docs/`: `ABOUT.md`,
  `USABILITY.md`, `ACCOUNTABILITY.md`, `COMPLIANCE.md`, `GOVERNANCE.md`,
  `SECURITY_HARDENING.md`, `SCALABILITY.md`, `BENCHMARK.md`, `IMPACT.md` and
  `SUBMISSION.md`.

## Hardening and fusion changes (2026-12-26 to 2026-12-27)

The six adversarial review streams completed and were integrated in three
disjoint fixer passes. Final numbers were recorded after the fusion residue
clipping change.

1. Core mask and block consistency:
   - `policy/canonical.py` owns the canonical type and alias table for fusion,
     policy and SLM validation. Unknown SLM labels map to generic PII masks
     and are not cached. Malformed output and unmappable quotes fail closed.
   - Fusion clips lower-precedence model spans to non-overlapping residue.
     Block-class findings are always preserved. Adjacent mask spans stay
     separate. Overlong model spans are rejected before policy, and an empty
     mask result fails closed.
   - Coarse GLiNER SECRET spans wrapping rule spans produced label-noise
     residues such as `GSTIN `, `Bearer ` and empty assignments. These residues
     are kept in mask coverage but omitted from typed SECRET findings and block
     decisions. Real token-like residues still block. dev500 strict F1 moved
     from 0.903 into the mid-0.95 range.
   - `SECRET` is always a hard block, including with custom cost matrices or a
     `kind: secret` field. `raise_severity` is monotonic. The SLM block signal
     with empty findings fails closed or returns an injection finding.
   - Unknown SLM type labels now become generic PII masks over the mapped
     quote and are not cached. Malformed JSON, invalid structure and unmappable
     quotes still fail closed. On AI4Privacy rows 0 to 99 this cut SLM error
     rows from 31 to 3, raised strict F1 from 0.217 to 0.320, raised dev500
     action accuracy from 0.964 to 0.972 and raised holdout F1 from 0.388 to
     0.771.
   - Zero-width normalization, bounded PEM whitespace, full-text rules
     verification and tail-finding retention in the context cache, overlap
     floor 128, arbitrary assignment lookback, placeholder-overlap fix, URL
     query email fix and Aadhaar/card context alignment are in place.
2. Gateway security:
   - Every forwarded field is validated or scanned, including message names,
     metadata, user, tools and functions descriptions, legacy `function_call`
     and tool-call IDs and names. Unknown top-level or message keys return 400.
     Tool arguments must be valid JSON strings and are scanned and restored
     JSON-safely.
   - Client text shaped like `<TYPE_N>` tags is escaped before egress and
     restored literally. Restore only accepts tags minted for the current
     outbound payload.
   - Vault metadata is HMAC-authenticated in version 2. AAD binds chat, tag and
     kind, plus origins when provided. Load validation rejects tampered,
     wrong-key or inconsistent entries and fails closed. Plaintext lookup is
     O(1). `leaks_raw` is token-aware and ignores generated tag text.
   - Render budgets cap restored characters and tags (`DGATE_MAX_RESTORE_CHARS`
     default 262144, `DGATE_MAX_RESTORE_TAGS` default 256). Egress checks the
     serialised payload, all outbound text fields and a combined view. Config
     parsing rejects malformed booleans, costs, timeouts, TTLs and principals.
   - HTTP handling rejects duplicate or huge `Content-Length`, invalid JSON,
     non-finite numbers, lone surrogates and deep nesting, enforces a body
     deadline and closes connections after each response. `/healthz` hides
     cache counters unless the bearer token is valid.
   - Audit validation walks nested mappings and lists and rejects cycles and
     forbidden fields.
3. Eval, policy and Mobert8:
   - `eval/taxonomy.yaml` is v5.1.4 with canonical `PII`, `SSN` and
     `NATIONAL_ID` plus the runtime alias inventory.
   - Eval loaders validate malformed rows, spans, predictions and score files
     and fail closed with structured row errors.
   - Mobert8 validates export files, thresholds and probability shapes
     strictly. The default `headtail` mode adds one centred middle sample
     window for long prompts, and `headtail-mid` is an alias. Prompts much
     longer than about three times `max_len` extend beyond the sampled windows;
     use `window` for full coverage.
   - `policy/models.yaml` matches the Mobert8 export thresholds and
     temperatures. `policy/labels.yaml` is version 3. `policy/policy.yaml` is
     a runtime reference with secrets-always-block. Window and score caches
     validate TTLs, bounds and probability shapes.
4. Benchmark and docs:
   - Added `scripts/bench_large.py` with `build`, `run --system dgate|opf` and
     `score`. Added `tests/test_bench_large.py`.
   - Re-ran dev500, OPF dev500, edge, holdout, large160 dgate and OPF, latency
     grids, context cache and scorecard on 27 December 2026.
   - Rewrote all root and dgate docs with current numbers, public benchmark
     context, measured scorecard metrics and holdout measurement notes.
   - Removed dead modules `rules/names.py`, `rules/code_surface.py`,
     `rules/needs_real_value.py` and `serve/m1_adapter.py`, plus local stray
     artifacts. Kept `datagen/corpus` because its 14 tests are active.

## Gateway parity additions (2026-12-29)

- Org lists: codenames (`DGATE_ORG_CODENAMES`), customers
  (`DGATE_ORG_CUSTOMERS`) and internal hosts (`DGATE_ORG_HOSTS`). Admin
  `Gateway.update_org_lists` replaces lists at runtime, clears approved
  prefixes and recomputes `policy_fp`. Internal hosts are always masked.
  Literal rename/spell/quote tasks on a listed codename or customer route to
  LOCAL if allowed; hosts stay masked. `org_action` is `mask`, `local` or
  `block`.
- Confirmation is optional on the gateway: `--confirm-local` or
  `DGATE_CONFIRM_LOCAL=true` requires `x-dgate-confirm: local` or
  `x-ainxt-confirm: local` before LOCAL; otherwise LOCAL follows configured
  policy. The standalone `./dgate` CLI does not have `--confirm-local`.
- Audit records include `tenant`, `event`, `lane_changed`,
  `values_protected`, `policy_fp`, `request_sequence` and `signed`.
  Confirmation events are `confirmation_requested` and `user_confirmed`.
- `serve/signing.py` signs outbound requests and verifies committed history;
  vault AAD binds origins when provided; optional `display_gate`
  (`--display-gate` / `DGATE_DISPLAY_GATE`) gates origin-set and structural
  restore.
- Cost-aware stickiness: `serve/cost.py::decide_switch` is used when the sticky
  provider has explicit `cache_read_cost`/`cache_write_cost`; provider keys
  and env variables are supported.
- PIN context detector `rule:pin_context` maps to SECRET hard block; postal PIN
  codes are excluded; private IPs remain benign; secrets are never masked.
- Diagrams: three validated `.drawio` files and two PNG exports
  (`architecture.png`, `context-cache.png`; `gateway.png` absent). The `drawio`
  export CLI is absent.

## Open work

1. Holdout recall: F1 is 0.771. Five of 70 rows fail closed with
   `slm:QuoteMapError`. The five added PII types have recall 0.128 to 0.487.
   Do not tune on holdout.
2. PII deep-path latency: 64/128 KB p95 is 9.169/15.681 s. Fast-block p95 is
   0.094/0.186 s.
3. SLM reliability: one raw dev500 row, 3 AI4Privacy rows and 5 holdout rows
   fail closed on unmappable quotes. Unknown labels now mask as generic PII
   instead of blocking. Investigate quote generation without hiding
   fail-closed behavior.
4. Edge: exact F1 is 0.876 (0.942 before unknown labels became extra PII
   masks) and P@R95 is 0.788 (0.902 before).
5. Public benchmark samples: outside injection block rates are 0% to 26.5%
   for dgate and 0% to 8% for rules-only. AI4Privacy strict F1 is 0.320 vs
   0.339 for OPF base; rules primarily cover Indian formats. No tuning was
   done on these samples.
6. Gateway scope: true incremental upstream SSE (currently buffered),
   multimodal and list content, secret masking (secrets stay blocked), shared
   vault or hardware key management, key rotation, OIDC, provider failover and
   retries, token-accurate costs and tamper-evident audit retention.
7. Release: no remote is configured. Push-readiness cleanup is done (portable
   `DGATE_*` model paths in CLI/scripts, rules-only CLI flag, tokenizer test
   skip without local models, full wheel package list). Configure a remote,
   confirm hidden/runtime paths stay ignored, and push `main`.
8. Docs: keep tables and numbers in sync with new runs. Do not reintroduce
   duplicate result walls.

## Local setup and artifacts

- `.env` in `dgate/` is gitignored with mode `0600`. It holds the upstream
  Ollama Cloud key, auth token and vault key. Do not copy it off the machine.
- Model artifacts: `dgate/runs` points to `archive/v5.1/runs`. Base model is
  `/home/vna/models/Qwen3.5-0.8B`. The LoRA adapter is a local gitignored
  artifact, not tracked in git; local zip archives were deleted. Synthetic
  SLM training and validation windows are in `dgate/open-data/slm/` under
  CC-BY-4.0.
- Results JSON: `dgate/results/` contains the dev500 scorecard, edge and
  holdout summaries, large160 summary, latency, context-cache bench and ainxt
  live summary.
- Diagrams: `dgate/docs/diagrams/*.drawio` (3 validated files) and two PNG
  exports (`architecture.png`, `context-cache.png`; `gateway.png` absent).
- The generated large160 JSONL lives under `dgate/data/generated/` and is
  gitignored. Regenerate it with `scripts/bench_large.py build`.

## Reminders

No sealed data was read. No model was retrained or quantized. No training or
tuning used dev500, edge or holdout. Test values in docs are fabricated
placeholders. Secrets remain blocked by default. PII is masked. Detector,
policy, cache, vault, audit and egress errors fail closed.
