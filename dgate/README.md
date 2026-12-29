# dgate

Updated: 29 December 2026.

dgate is a fail-closed guardrail and privacy gateway for developer prompts. It
detects PII, secrets and prompt injection, masks PII with vault-backed
`<TYPE_N>` tags, blocks secrets and injection, and sits between a coding CLI
such as `ainxt-cli` and an OpenAI-compatible upstream model.

The default stack is deterministic rules, GLiNER spans, an optional Mobert8
hint gate and a gated Qwen3.5-0.8B LoRA SLM. Every detector, policy, cache,
vault, audit or egress error fails closed to `block`. Live secrets always
block and are never masked, routed or restored. Malformed SLM output and
unmappable quotes block. Unknown SLM type labels become generic PII masks and
are not cached. The PIN context detector (`rule:pin_context`) maps to a
`SECRET` hard block; postal PIN codes are excluded and private IPs remain
benign.

## Install

```bash
# from the repository root
python3 -m venv .venv
.venv/bin/pip install -e "dgate[dev]"             # tests + rules-only gateway
.venv/bin/pip install -e "dgate[dev,models,slm]"   # optional full detector stack
make dgate-test
```

`make dgate-test` runs 367 tests without a GPU. The 13 tokenizer-gated corpus
tests skip when the local Qwen tokenizer is absent.

## Quick start

```bash
cd dgate

# Local model artifacts are gitignored. On the Spark the archive holds the runs;
# on another machine copy them under runs/ or set the DGATE_* model path vars.
ln -sfn ../archive/v5.1/runs runs        # Spark only

# CLI scan (omit model flags only when the artifacts are absent)
../.venv/bin/python ./dgate --text "email a@b.co" --json
../.venv/bin/python ./dgate --no-gliner --no-slm --no-mobert8 \
  --text "email a@b.co" --json           # rules-only smoke test

# Gateway
cp .env.example .env           # set upstream URL/model/key, auth token, vault key
../.venv/bin/python -m serve.gateway --env-file .env --host 127.0.0.1 --port 8080

# another terminal
curl -s http://127.0.0.1:8080/v1/chat/completions \
  -H "Authorization: Bearer $DGATE_AUTH_TOKEN" -H "Content-Type: application/json" \
  -H "X-DGATE-Chat: demo" \
  -d '{"messages":[{"role":"user","content":"email a@b.co please"}]}'
```

`DGATE_VAULT_KEY` must be 32 bytes as 64 hex characters or URL-safe base64.
There is no default provider host or model. A JSON config still works with
`../.venv/bin/python -m serve.gateway --config docs/gateway.example.json`.
Optional gateway confirmation before `LOCAL` routing uses `--confirm-local` or
`DGATE_CONFIRM_LOCAL=true` and requires `x-dgate-confirm: local` or
`x-ainxt-confirm: local`; otherwise `LOCAL` follows configured policy. The
standalone `./dgate` CLI does not have `--confirm-local`.

## Pipeline

```text
prompt / chat history
  ├─ Gateway: bearer auth, strict field allowlist, branching message-prefix cache
  ├─ Approved-context cache inside the scanner (default on)
  ├─ Rules → GLiNER → fast policy decision
  │     ├─ block or error -> skip remaining detectors (fail closed)
  │     ├─ mask/route -> gated SLM (validated window cache)
  │     └─ allow -> lexical cue or Mobert8 hint -> gated SLM / skip
  ├─ Fusion: rules > GLiNER/Mobert8 > SLM; overlaps clipped to residue
  ├─ Policy: allow | mask | route_local | block; block classes and SECRET hard-block
  ├─ Lanes: CLEAN < MASK < LOCAL < BLOCK (signals only escalate)
  ├─ Stable <TYPE_N> tags + AES-256-GCM vault; optional origin binding
  ├─ Egress: host allowlist, token-aware raw-value check, payload re-scan
  ├─ Provider: sticky cheapest eligible, cost-aware with cache rates; signed outbound request
  └─ Inbound: author restore / conservative partials; optional display gate; unknown tag fails closed
```

Offsets are Python character offsets. Secrets stay blocked by default.

## Gateway controls

- Org lists: codenames (`DGATE_ORG_CODENAMES`), customers
  (`DGATE_ORG_CUSTOMERS`) and internal hosts (`DGATE_ORG_HOSTS`), with
  `org_action` = `mask`, `local` or `block` and admin
  `Gateway.update_org_lists`. Internal hosts are always masked. Literal
  rename/spell/quote tasks on a listed codename or customer route to LOCAL
  when allowed; hosts stay masked.
- Org matching folds case and NFKC, ignores format controls and separators and
  preserves original offsets. The matcher is cached; measured p50 ~0.166 ms and
  p95 ~0.169 ms for 5,000 codenames on DGX Spark.
- Confirmation is optional: `--confirm-local` / `DGATE_CONFIRM_LOCAL` requires
  `x-dgate-confirm: local` or `x-ainxt-confirm: local` before LOCAL, returning
  409 `confirmation_required` otherwise; without the flag LOCAL follows
  configured policy.
- Signed outbound requests and committed-history verification live in
  `serve/signing.py`. Vault AAD binds chat, tag, kind and origins when
  provided. Optional `display_gate` (`--display-gate` / `DGATE_DISPLAY_GATE`)
  limits full author restore to the originating principal and plain prose
  lines; code, tables and tool arguments keep partials.
- Cost-aware stickiness uses `serve/cost.py::decide_switch` when the sticky
  provider has explicit `cache_read_cost`/`cache_write_cost`; provider `api_key_env`
  and env variables are supported.
- Audit records include `tenant`, `event`, `lane_changed`, `values_protected`,
  `policy_fp`, `request_sequence` and `signed`; confirmation events are
  `confirmation_requested` and `user_confirmed`.

## Results

Results were refreshed on 27 December 2026 after the hardening pass and the
SLM unknown-label fallback using taxonomy v5.1.4. Existing 27 December 2026
artifacts were produced in the DGX Spark workspace: NVIDIA DGX Spark, aarch64,
20 logical CPUs (Cortex-X925/A725), 121 GiB RAM, NVIDIA GB10 (driver
580.178.04), Linux 7.0.0-1019-nvidia, Ubuntu 24.04.5 LTS, Python 3.14.9. New runs
embed environment metadata; see
[docs/BENCHMARK.md](docs/BENCHMARK.md#environment).

| Check | Value |
|---|---|
| dev500 full default | action 0.972, strict F1 0.953, exact F1 0.959, secret full-value leak 0/136, overall row leak 0.0054 (2 rows) |
| Edge 544 rows | exact F1 0.876. Strict typed F1 0.873. Typed P@R95 0.788 |
| holdout_expanded | P 0.985 / R 0.634 / F1 0.771. 5 of 70 rows fail closed with `slm:QuoteMapError` and return no spans |
| large160 (160 new prompts, 2 to 128 KB) | action 0.869 vs OPF 0.700. Strict F1 0.925 vs 0.464. Mean 1.97 s vs 0.88 s. p95 11.35 s vs 2.63 s |
| Fast-block p95 | 0.006 s at 4 KB, 0.094 s at 64 KB, 0.186 s at 128 KB |
| PII deep path p95 | 3.416 s at 4 KB, 9.169 s at 64 KB, 15.681 s at 128 KB |
| Context prefix cache | 1.913× (2753 to 1439 ms, 575 vs 16,433 chars scanned) |
| SLM window cache | 2019.6 to 4.9 ms repeat |
| Public AI4Privacy sample | strict F1 0.320 vs OPF base 0.339. 3 rows with `slm:QuoteMapError` vs 31 before fallback |
| Public prompt injection | rules-only block rate 0% to 8%. dgate block rate 0% to 26.5% |
| ainxt 1.0.0 live check | 18/18 prompts with expected outcomes on 22 December 2026 |

The names `v5.2`, `v6` and `v57` in historical artifact files and fields are
historical; the product is dgate.

Full tables: [docs/RESULTS.md](docs/RESULTS.md),
[docs/COMPARISON.md](docs/COMPARISON.md),
[docs/DEV500-BENCHMARK.md](docs/DEV500-BENCHMARK.md) and
[docs/SCORECARD-V52.md](docs/SCORECARD-V52.md).

## Docs

| File | What |
|---|---|
| [docs/ABOUT.md](docs/ABOUT.md) | Project overview and policy model |
| [docs/USABILITY.md](docs/USABILITY.md) | Install, configure and run guide |
| [docs/ACCOUNTABILITY.md](docs/ACCOUNTABILITY.md) | Audit, provenance and accountability |
| [docs/COMPLIANCE.md](docs/COMPLIANCE.md) | Technical controls and compliance notes |
| [docs/GOVERNANCE.md](docs/GOVERNANCE.md) | Policy, change control and open data |
| [docs/SECURITY_HARDENING.md](docs/SECURITY_HARDENING.md) | Threat model and hardening controls |
| [docs/SCALABILITY.md](docs/SCALABILITY.md) | Deployment envelope, caps and measured scaling |
| [docs/BENCHMARK.md](docs/BENCHMARK.md) | Benchmark protocol, environment and reproduction |
| [docs/IMPACT.md](docs/IMPACT.md) | Measured impact and external reference lines |
| [docs/SUBMISSION.md](docs/SUBMISSION.md) | Submission-style project overview |
| [docs/AINXT.md](docs/AINXT.md) | AiNxt CLI setup, test table and live cache evidence |
| [docs/GATEWAY.md](docs/GATEWAY.md) | `.env` and JSON config, HTTP API, vault, audit, confirmation |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Pipeline, gating, caches and gateway design |
| [docs/CLI.md](docs/CLI.md) | CLI flags, scan service, benchmarks and cache API |
| [docs/RESULTS.md](docs/RESULTS.md) | Measured tables, large160 and public benchmarks and current scope |
| [docs/COMPARISON.md](docs/COMPARISON.md) | Archived versions and OPF baseline |
| [docs/DEV500-BENCHMARK.md](docs/DEV500-BENCHMARK.md) | Benchmark composition and slices |
| [docs/SCORECARD-V52.md](docs/SCORECARD-V52.md) | Measured scorecard metrics and definitions |
| [SNAPSHOT.md](SNAPSHOT.md) | Provenance and included or excluded scope |
| [docs/diagrams/](docs/diagrams/) | Three validated `.drawio` diagrams and two PNG exports (gateway.png absent) |
| [open-data/slm/](open-data/slm/) | Synthetic SLM train/val data, CC-BY-4.0 |

## Layout

| Path | What |
|---|---|
| `dgate` | CLI entry point |
| `serve/` | Scan, fusion, cascade, caches, fingerprints, adapters, gateway, vault, render, session, audit, lanes, signing, cost, org lists and display gate |
| `policy/` | Canonical type table, cost matrix, hard rules, configs and tests |
| `rules/` | Deterministic detectors and checksums |
| `slm/`, `model/` | SLM runtime, quote mapping and chunking |
| `eval/` | Taxonomy, span and action scoring, scorecard and tests |
| `data/dev500/` | Synthetic 500-row benchmark and manifest |
| `open-data/slm/` | Synthetic SLM training and validation windows, CC-BY-4.0 |
| `results/` | Compact JSON evidence, large160 and public metrics and cache or ainxt summaries |
| `scripts/` | Benchmark, large160 generator and runner, dev500 build, run, score and scorecard scripts |
| `tests/`, `serve/tests/`, `eval/tests/`, `policy/tests/`, `datagen/` | Tests and generators |

`runs/`, `models/`, `.env`, `audit/`, `data/generated/`, caches and virtual
environments are gitignored.

## Local artifacts

`pip install -e ".[dev]"` provides `pyyaml`, `numpy`, `cryptography` and
`pytest`. Model extras are `models` (`onnxruntime`, `transformers`, `gliner`)
and `slm` (`torch`, `peft`, `accelerate`). Model paths are explicit and
overridable with the same `DGATE_*` variables used by the gateway and scripts:

- GLiNER ONNX: `DGATE_GLINER_ONNX`, default `runs/m2/edge-epoch2/onnx/model.onnx`
- SLM base: `DGATE_SLM_BASE` (set explicitly; Spark path `/home/vna/models/Qwen3.5-0.8B`)
- SLM adapter: `DGATE_SLM_ADAPTER`, default `runs/slm/lora-v51-gc-2026-12-14`
- Mobert8 run: `DGATE_MOBERT8_RUN`, default `runs/m1/control-2026-12-13`

On the Spark, `runs` links to `../archive/v5.1/runs`, which is local-only. On
another machine, copy the runtime detector artifacts under `runs/` or pass
explicit paths in `.env` (gateway) or the environment (CLI and scripts). The
LoRA adapter is a local gitignored artifact and is not tracked in git; local
zip archives were deleted. The Qwen3.5-0.8B base model is installed separately
and pointed to by `DGATE_SLM_BASE`. Synthetic SLM training and validation
windows are in [open-data/slm/](open-data/slm/) under CC-BY-4.0. Missing
artifacts fail closed; use `--no-gliner --no-slm --no-mobert8` for an explicit
rules-only CLI run.

## Current scope

- Holdout F1 is 0.771. Five of 70 rows fail closed with `slm:QuoteMapError`.
  Five added PII types have recall 0.128 to 0.487.
- PII deep path p95 is 9.169 s and 15.681 s at 64/128 KB. Fast-block p95 is
  0.094/0.186 s.
- One raw dev500 SLM row fails closed with `QuoteMapError`. large160 injection
  slice action accuracy is 0.625 and benign trap action accuracy is 0.625.
- Public benchmark smoke tests: rules-only block rate is 0% to 8% on sampled
  attacks and dgate block rate is 0% to 26.5%.
- AI4Privacy sample strict F1 is 0.320 vs OPF base 0.339. dgate overlap recall
  is 0.000 on NATIONAL_ID, PASSPORT and DRIVING_LICENCE; 3 rows fail closed on
  unmappable quotes.
- Secrets always block. There is no secret-masking mode. Gateway SSE is
  buffered, not incremental. Multimodal and list content are rejected.
- The gateway rejects unknown top-level or message keys and requires tool
  arguments to be valid JSON strings.
- Mobert8 `headtail` mode adds a centred middle sample; prompts much longer
  than about three times `max_len` extend beyond the head, middle and tail
  samples. Use `window` for full token coverage.
- Not implemented: shared vault or hardware key management, key rotation,
  multi-replica sessions, OIDC or SSO, provider failover or retries,
  token-accurate cost accounting and tamper-evident audit retention.
- OPF ft2 weights are not on disk. dev500 and large160 OPF use the base
  checkpoint. The `drawio` export CLI is absent, so diagrams are validated
  XML; two PNG exports exist (architecture.png, context-cache.png) and
  gateway.png is absent.
