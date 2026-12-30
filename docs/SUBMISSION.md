# Project name: dgate

## One-line summary

dgate is a fail-closed guardrail and privacy gateway that detects PII, secrets,
prompt injection, unsafe content and confidential terms, masks PII with stable
vault-backed `<TYPE_N>` tags, hard-blocks secrets and block classes, and routes
eligible work locally under explicit policy.

## Executive summary

dgate sits between developer tools such as `ainxt-cli` and an
OpenAI-compatible upstream model. Its default stack combines deterministic
rules, GLiNER span detection, an optional Mobert8 hint gate and a gated
Qwen3.5-0.8B LoRA SLM. PII is masked with stable tags restored from an
AES-256-GCM vault bound to the authenticated principal and chat. Secrets
(including OTP and PIN), prompt injection, unsafe content and confidential
terms are hard-blocked and never reach a provider. Decisions map to
upgrade-only lanes `CLEAN < MASK < LOCAL < BLOCK`, with opt-in confirmation
before LOCAL moves.

The gateway exposes strict `/v1/chat/completions`, `/v1/models` and
`/healthz` endpoints with bearer authentication, tool/function passthrough,
buffered SSE, egress allowlists, raw-value leak checks, outbound re-scan,
signed outbound requests with committed-history verification, approved-context
and model window caches, and value-free JSONL audit records. The CLI and scan
service use the same scanning core. The current measured dgate snapshot on
dev500 is action accuracy 0.972, strict F1 0.953, exact F1 0.959, PII slice
168/170 masked, secret slice 110/110 blocked and secret full-value leak 0/136.
The test suite passes 390 tests including 53 gateway tests.

## Problem solved

Developer prompts regularly contain customer PII, credentials, tokens,
internal project names and adversarial instructions. Sending them unchanged to
a hosted model creates privacy and security exposure; simply blocking all work
removes useful assistance. dgate provides a local policy boundary that:

- identifies and masks PII before egress while keeping responses usable for the
  author;
- hard-blocks secrets and high-risk content instead of weakening policy;
- keeps routing, host allowlists, org codenames and local routing under
  explicit configuration;
- records value-free audit evidence for every decision and forwarding step;
- stays usable with existing OpenAI-compatible coding clients and tools.

## What it does

- **Detection:** deterministic rules (PII formats, checksums, secret formats,
  injection phrases, confidential terms), GLiNER spans, Mobert8 hint gate and
  gated Qwen3.5-0.8B LoRA SLM. Detector errors fail closed.
- **Policy:** cost-sensitive decision with hard rules; `allow`, `mask`,
  `route_local`, `block`; upgrade-only lanes; canonical closed type table
  (v5.1.4).
- **Masking and vault:** stable per-chat `<TYPE_N>` tags; AES-256-GCM vault
  with AAD bound to chat/tag/kind and version 2 metadata HMAC; author restore
  and conservative partials; literal tag escaping; unknown tags fail closed.
- **Hard blocks:** `SECRET` (including OTP and PIN), `INJECTION`, `UNSAFE`,
  `CONFIDENTIAL`. Secrets are never masked, routed or restored. Private IPs
  are benign by design.
- **Gateway:** bearer auth mapped to principals; strict field allowlists; tool,
  function and tool-call passthrough with JSON-safe argument restore; buffered
  SSE; org codenames; host allowlists; egress leak check and re-scan.
- **Routing controls:** optional confirmation before LOCAL with
  `--confirm-local` / `DGATE_CONFIRM_LOCAL` and
  `x-dgate-confirm: local` / `x-ainxt-confirm: local`; organization codename,
  customer and internal-host lists with `Gateway.update_org_lists`; literal-aware
  LOCAL routing for codenames/customers and always-masked internal hosts;
  `decide_switch` warm-cache-aware cost routing with optional provider cache
  pricing.
- **Accountability:** value-free JSONL audit with `tenant`, `lane_changed`,
  `values_protected`, `policy_fp` and confirmation events; signed outbound
  requests and committed-history verification; optional `display_gate`
  origin-set/structural presentation gate.
- **Caching:** approved-context prefix cache, SLM window cache, Mobert8 score
  cache and branching gateway chat-prefix cache.
- **Interfaces:** CLI `dgate`, `POST /v1/scan` scan service and OpenAI-compatible
  gateway; AiNxt CLI configuration.

## Architecture

```text
prompt / chat history
  ├─ Gateway: bearer auth, strict allowlists, branching message-prefix cache
  ├─ Approved-context cache inside the scanner (default on)
  ├─ Rules → GLiNER → fast policy decision
  │     ├─ block or error -> skip remaining detectors (fail closed)
  │     ├─ mask/route -> gated SLM (validated window cache)
  │     └─ allow -> lexical cue or Mobert8 hint -> gated SLM / skip
  ├─ Fusion: rules > GLiNER/Mobert8 > SLM; overlaps clipped to residue
  ├─ Policy: allow | mask | route_local | block; hard blocks override cost
  ├─ Lanes: CLEAN < MASK < LOCAL < BLOCK (signals only escalate)
  ├─ Stable <TYPE_N> tags + AES-256-GCM vault
  ├─ Egress: host allowlist, raw-value leak check, payload re-scan, signature
  ├─ Provider: sticky cost-aware selection; no default host/model
  └─ Inbound: author restore / conservative partials; unknown tag fails closed
```

Core modules live in `serve/` (scan, fusion, cascade, caches,
fingerprints, gateway, vault, render, session, audit, lanes, cost, signing),
`policy/` (canonical types, decision policy, cost matrix, model gates)
and `rules/` (deterministic detectors). Diagrams and pipeline details
are in [ARCHITECTURE.md](ARCHITECTURE.md) and [GATEWAY.md](GATEWAY.md).

## Accountability

- Every decision follows `serve.app.scan` and `policy/decision.py`; cost-matrix
  SHA-256 is verified at load and returned with decisions; audit events carry
  `policy_fp`.
- Audit records are value-free append-only JSONL mode `0600`. They carry
  opaque IDs, action, lane, finding types, provider, model, host, cache counts,
  status, error class, duration, plus `tenant`, `lane_changed`,
  `values_protected`, `policy_fp` and confirmation events. Forbidden keys and
  cycles are rejected; audit write errors block forwarding.
- Vault values are encrypted and authenticated; author restore is scoped to
  principal and chat; partial views reveal only conservative fragments.
- Outbound requests are HMAC-signed over the canonical masked-payload hash,
  chat, sequence, lane and committed-history digest, verified before transport
  and committed only after upstream success.
- Evaluation provenance: no sealed data read; no retraining or quantization for
  the current measured refresh; dev500 and large160 are synthetic; edge had no
  threshold tuning; holdout_expanded was used for error analysis to add five
  canonical PII types, so it is error-analysis-exposed rather than untouched;
  public samples are outside checks kept outside the repository.

## Compliance

dgate supplies technical controls commonly used in privacy and security
programs; it is not a certification or legal opinion.

- **Minimization:** PII masked before egress; only masked or clean payloads
  reach providers; secrets/OTP/PIN blocked and never masked or restored.
- **Access control:** bearer principals, chat-scoped vault, strict request
  allowlists, host allowlists, no default provider.
- **Confidentiality:** AES-256-GCM vault with AAD and metadata HMAC; partial
  restoration; atomic `0600` vault persistence; value-free audit.
- **Integrity:** verified cost matrix hash, vault metadata MAC, signed
  outbound requests with committed-history checks, fail-closed validation.
- **Purpose and routing:** upgrade-only lanes, opt-in LOCAL confirmation,
  organization codename and internal-host controls, literal-aware LOCAL
  routing.
- **Data governance:** synthetic benchmark data, no sealed data access, no
  tuning on external checks, CC-BY-4.0 synthetic SLM open data with manifest
  and verifier, no raw values in docs.
- **Deployment-owned decisions:** audit retention classification (O8) and DPDP
  timing (O9) remain with deployment owners.

## Governance

- Policy is code and versioned metadata: `eval/taxonomy.yaml` v5.1.4 and
  `policy/canonical.py` form the closed type table; `policy/decision.py` and
  `policy/costs.yaml` hold the executable decision policy and placeholder cost
  matrix; `policy/policy.yaml` documents hard rules; `serve/lanes.py` enforces
  upgrade-only lanes.
- Hard rules are settled: PII is masked; secrets/OTP/PIN, injection, unsafe
  and confidential classes hard-block; secrets are never masked, routed or
  restored; private IPs are benign by design; `route_local` follows configured
  policy and optional confirmation mode.
- Organization customer and internal-host lists use an admin list update
  method; org codenames default to `MASK` (`<ORG_N>`) or can be configured as
  `local` or `block`.
- Change control includes fail-closed behavior, explicit model paths, no
  default host/model, local-only rollback archive and test coverage.
- Open decisions reserved for product/compliance owners: O1 contract version
  mode, O3 commercial data/teacher licence, O5 degraded model mode, O7 local
  fleet endpoints/credentials/model names, O8 retention classification, O9 DPDP
  timing.

## Usability

- Install from the repository root:

  ```bash
  python3 -m venv .venv
  .venv/bin/pip install -e ".[dev]"             # tests + rules-only gateway
  .venv/bin/pip install -e ".[dev,models,slm]"   # optional full stack
  make test
  ```

- CLI scan:

  ```bash
  # from repository root
  .venv/bin/python ./dgate --text "email a@b.co" --json
  .venv/bin/python ./dgate --no-gliner --no-slm --no-mobert8 \
    --text "email a@b.co" --json
  ```

- Gateway:

  ```bash
  # from repository root
  cp .env.example .env    # set upstream, auth, vault key and model paths
  .venv/bin/python -m serve.gateway --env-file .env --host 127.0.0.1 --port 8080
  ```

- AiNxt CLI: point `[model.dgate]` at
  `http://127.0.0.1:8080/v1` with `api_backend = "chat_completions"` and set
  `AINXT_API_KEY` equal to `DGATE_AUTH_TOKEN`.
- Local routing follows `--profile local` or configured org/local routing;
  optional confirmation mode uses gateway `--confirm-local` /
  `DGATE_CONFIRM_LOCAL` with `x-dgate-confirm: local` or
  `x-ainxt-confirm: local`.
- Rules-only mode works without model artifacts. Missing artifacts fail closed.

See [USABILITY.md](USABILITY.md), [CLI.md](CLI.md), [AINXT.md](AINXT.md) and
[README.md](../README.md).

## Scalability

- Current measured long-prompt behavior on large160: action 0.869, strict F1
  0.925, leak 0.096, mean 1.97 s, p95 11.35 s across 160 prompts from 2 to
  128 KB.
- Fast-block p95 is 0.006 s at 4 KB, 0.094 s at 64 KB and 0.186 s at 128 KB;
  the PII deep path p95 is 3.416 s at 4 KB, 9.169 s at 64 KB and 15.681 s at
  128 KB.
- Context prefix cache delivers 1.913× speedup (2,753 ms to 1,439 ms) with
  96.5% of characters skipped (575 vs 16,433 scanned). SLM window cache repeat
  is 2019.6 ms → 4.9 ms.
- Gateway chat-prefix cache retains up to 8 branches; exact/append repeats
  avoid re-scanning unchanged approved prefixes while edited history rescans.
- Current process model: one gateway-wide inference lock serialises scanner
  calls; HTTP concurrency is capped (`--max-concurrent`, default 64, 503 when
  busy); request bodies have a 10 second read deadline and size limits; vault,
  session and prefix state are per-process, with no shared multi-replica state
  in this release.

## Security hardening

- Fail-closed detection, gating, policy, cache, vault, audit and egress.
- Canonical type validation; overlap residue clipping; length caps; preserved
  block findings; empty-mask block; malformed SLM and unmappable quotes block.
- Strict HTTP request validation: allowlists, size/body limits, duplicate key
  and Content-Length rejection, non-finite JSON rejection, surrogate and depth
  rejection, bounded concurrency, response connection close.
- Vault tamper detection and rollback; literal tag escaping; restore budget;
  unknown/unminted tag fail closed.
- Host allowlists; redirect disabled; token-aware raw-value leak check across
  all fields and combined view; outbound re-scan default on; signed outbound
  requests and committed-history verification; optional confirmation before
  LOCAL; `display_gate` optional origin-set/structural display gate.
- Value-free audit with forbidden-key and cycle validation; audit write errors
  block. Cache keys include content, config, model and gate fingerprints;
  malformed or unknown-label model outputs are never cached.
- Runtime dependencies limited to `pyyaml`, `numpy` and `cryptography`; model
  extras optional and explicit; `.env`, vault, audit, models and caches are
  gitignored.

See [SECURITY_HARDENING.md](SECURITY_HARDENING.md).

## Benchmark

Measured dgate values using taxonomy v5.1.4:

| Measurement | Value |
|---|---|
| dev500 (500 rows, 352 scored spans) | action 0.972; strict F1 0.953; exact F1 0.959; PII slice 168/170 masked; secret slice 110/110 blocked; secret full-value leak 0/136 |
| edge (544 rows) | exact F1 0.876; typed P@R95 0.788 |
| holdout_expanded (70 rows, 500 spans) | P 0.985 / R 0.634 / F1 0.771; 5 rows with SLM quote errors |
| large160 (160 rows, 2 to 128 KB) | action 0.869; strict F1 0.925; leak 0.096; mean 1.97 s; p95 11.35 s |
| Fast-block p95 | 0.006 s / 0.094 s / 0.186 s at 4 / 64 / 128 KB |
| PII deep-path p95 | 3.416 s / 9.169 s / 15.681 s at 4 / 64 / 128 KB |
| Context prefix cache | 1.913×; 96.5% of characters skipped |
| SLM window cache repeat | 2019.6 ms → 4.9 ms |

Measurement environment:

- NVIDIA DGX Spark, aarch64
- 20 logical CPUs (Cortex-X925/A725), 121 GiB RAM
- NVIDIA GB10, driver 580.178.04
- Linux 7.0.0-1019-nvidia, Ubuntu 24.04.5 LTS
- Python 3.14.9
- torch 2.15.0, transformers 5.22.2, onnxruntime 1.32.0
- gliner 0.2.30, peft 0.22.0
- numpy 2.5.5, cryptography 51.0.1, pytest 9.2.0

Full tables, methods and provenance are in [RESULTS.md](RESULTS.md),
[BENCHMARK.md](BENCHMARK.md) and [IMPACT.md](IMPACT.md).

## Impact

- Gives developers a drop-in OpenAI-compatible boundary that masks PII and
  blocks secrets before prompts leave the local environment.
- Keeps author responses usable through stable-tag restoration while protecting
  other views with conservative partials.
- Provides auditable policy decisions, explicit routing controls and local
  routing for sensitive organizational work under confirmation.
- Supports reproducible, synthetic evaluation and publishes synthetic SLM
  training/validation windows under CC-BY-4.0 with manifest and verifier.
- Runs on a local DGX Spark environment with rules-only fallback when model
  artifacts are absent.

## Stack

- **Language:** Python 3.12 or later.
- **Runtime dependencies:** `pyyaml`, `numpy`, `cryptography`.
- **Model extras:** `models` (`onnxruntime`, `transformers`, `gliner`);
  `slm` (`torch`, `peft`, `accelerate`).
- **Models:** GLiNER ONNX, Mobert8 runtime, Qwen3.5-0.8B LoRA adapter and
  Qwen3.5-0.8B base model, downloaded into `models/` by `./setup.sh` from
  Hugging Face; paths can be overridden with `DGATE_*` env vars.
- **Gateway and storage:** Python HTTP server; AES-256-GCM vault; value-free
  JSONL audit; JSON/env configuration.
- **Testing:** pytest; `make test`.

## Tests/CI

- 390 tests passed; 53 gateway tests.
- Thirteen tokenizer-gated corpus tests skip when the local Qwen tokenizer is
  absent.
- The local `.github/workflows/ci.yml` is not part of the public GitHub push;
  run `pip install -e ".[dev]"` then `pytest -q` (or `make test`) in CI.
- Coverage spans rule detection, fusion, policy, hierarchy, context and window
  caches, Mobert8 validation, SLM adapter, vault, restore, org matching, config
  validation, lanes, egress, audit, HTTP hardening, streaming, tool passthrough,
  prefix caching, concurrency, eval robustness and benchmark scripts.

## Deployment/adoption

- Deploy from a repository checkout or deploy bundle containing the repository root and
  local runtime model artifacts. Run `./setup.sh` or download the HF runtime
  artifacts and the Qwen3.5-0.8B base model into `models/`.
- Create `.env` locally with mode `0600`, set the upstream URL/model/key,
  auth token, principal, vault key and host allowlists. There is no default
  host or model; missing config fails closed.
- Run the gateway behind the deployment's transport security and point
  coding clients such as `ainxt-cli` at `/v1`.
- Create vault keys with 32 random bytes as 64 hex characters or URL-safe
  base64. Keep audit and vault files on the deployment host.
- Rules-only deployment is supported without local model files. Full detection
  requires the `models` and `slm` extras plus explicit artifact paths.
- The repository excludes `archive/`, model weights, `.env`, audit logs, raw
  samples and caches.

## Open data

- Synthetic SLM training and validation windows are released under
  `open-data/slm/` with a manifest, CC-BY-4.0 licence and verifier.
- Data is synthetic and contains fabricated values only. No raw values are
  included in documentation or manifests.
- Benchmark data: synthetic dev500 rows under `data/dev500/` with a
  manifest; large160 generator in `scripts/bench_large.py`; compact
  metrics in `results/`.
- No sealed data was read or used. No external evaluation set was used for
  training; holdout_expanded was used for taxonomy error analysis, not
  training or threshold tuning.

## Honest current scope

- Secrets are hard-blocked and never masked, routed or restored; secret masking
  is not implemented.
- PIN and OTP are treated as `SECRET` hard blocks. Private IPs are benign by
  design.
- Holdout_expanded reports P 0.985 / R 0.634 / F1 0.771 with 500 spans across
  70 rows; 5 of 70 rows return `slm:QuoteMapError` and are blocked by the
  fail-closed path.
- large160 reports leak 0.096 across 160 rows, action 0.869, strict F1 0.925.
- Gateway SSE is buffered, not incremental upstream streaming. Multimodal and
  list content are rejected; unknown top-level or message keys and non-string
  tool arguments return 400.
- Mobert8 `headtail` adds a centred middle sample; prompts much longer than
  about three times `max_len` can fall outside the head/middle/tail sample
  coverage, while `window` mode covers every token at higher cost.
- The gateway replaces the client-requested model with the configured provider
  model and does not verify that the two match.
- Not part of this release: shared vault or hardware key management, key
  rotation, multi-replica shared sessions, OIDC/SSO, provider failover or
  retries, token-accurate cost accounting and tamper-evident audit retention.
- Measurement results were recorded on the DGX Spark environment listed above;
  latency figures are synthetic benchmark timings rather than a production
  service-level objective.
