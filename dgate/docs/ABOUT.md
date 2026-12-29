# About dgate

dgate is a fail-closed guardrail and privacy gateway for developer prompts. It
combines deterministic rules, GLiNER span detection, an optional Mobert8 hint
gate and a gated Qwen3.5-0.8B LoRA SLM; masks PII with stable vault-backed
`<TYPE_N>` tags; hard-blocks secrets and policy block classes; and sits between
a coding CLI such as `ainxt-cli` and an OpenAI-compatible upstream model.

## What dgate does

- Scans prompts, chat history, tool arguments and forwarded metadata for PII,
  secrets, prompt injection, unsafe content and confidential terms.
- Masks PII with stable per-chat `<TYPE_N>` tags rendered through an
  AES-256-GCM vault bound to the authenticated principal and chat.
- Restores exact values for the author and conservative partials for other
  views; unknown or unminted tags fail closed.
- Blocks `SECRET` (including OTP and PIN), `INJECTION`, `UNSAFE` and
  `CONFIDENTIAL` findings. Secrets are never masked, routed or restored.
- Maps decisions to upgrade-only lanes `CLEAN < MASK < LOCAL < BLOCK`.
- Routes eligible work locally when policy allows; optional confirmation mode
  (`--confirm-local` / `DGATE_CONFIRM_LOCAL`) requires
  `x-dgate-confirm: local` or `x-ainxt-confirm: local` before LOCAL routing.
- Manages organization codenames, customers and internal hosts, with
  literal-aware LOCAL routing for codenames/customers and masking for listed
  internal hosts; lists can be updated at runtime through
  `Gateway.update_org_lists`.
- Applies an egress host allowlist, a token-aware raw-value leak check over all
  outbound payload fields, optional outbound re-scan and signed outbound
  requests with committed-history verification.
- Writes value-free JSONL audit records and supports approved-context and model
  window caches for repeat and long-prompt traffic.
- Exposes a CLI, a scan service and an OpenAI-compatible gateway
  (`/v1/chat/completions`, `/v1/models`, `/healthz`) with tool/function
  passthrough and buffered SSE.

## Policy model

dgate separates hard-block categories from maskable PII by design:

- **Hard blocks:** `SECRET` (including OTP and PIN), `INJECTION`, `UNSAFE` and
  `CONFIDENTIAL`. These block regardless of the cost matrix.
- **Masked PII:** canonical PII types such as email, phone, name, address,
  identifiers, account and card values. PII is masked before egress.
- **Private IPs:** treated as benign by design; only public IPv4 addresses are
  typed as `IP`.
- **Lanes:** decisions escalate only. `BLOCK` never calls a provider. Org
  codenames default to `MASK` with `<ORG_N>` tags and can be configured as
  `local` or `block`.
- **Fail closed:** detector, gate, policy, cache, vault, audit or egress errors
  block the request. Malformed SLM output and unmappable quotes block. Unknown
  SLM type labels become generic `PII` masks and are not cached.

## Deployment shapes

| Surface | Purpose |
|---|---|
| `dgate` CLI | Single-prompt scan with the same `serve.app.scan` used by the service |
| `serve.app.make_server` | `POST /v1/scan` and `GET /healthz` scan service |
| `serve.gateway` | OpenAI-compatible privacy gateway with vault, lanes, tools, SSE and audit |
| `ainxt-cli` | Configured as an OpenAI-compatible client pointed at the gateway |

There is no default provider host or model. Runtime paths, hosts and
credentials must be explicit and missing configuration fails closed.

## Measured snapshot

Results below are the current measured dgate values using taxonomy v5.1.4,
refreshed on 27 December 2026. Method and full tables are in
[RESULTS.md](RESULTS.md).

| Measurement | Value |
|---|---|
| dev500 (500 rows, 352 scored spans) | action 0.972, strict F1 0.953, exact F1 0.959; PII slice 168/170 masked; secret slice 110/110 blocked; secret full-value leak 0/136 |
| edge (544 rows) | exact F1 0.876; typed P@R95 0.788 |
| holdout_expanded (70 rows, 500 spans) | P 0.985 / R 0.634 / F1 0.771; 5 rows with SLM quote errors |
| large160 (160 rows, 2 to 128 KB) | action 0.869; strict F1 0.925; leak 0.096; mean 1.97 s; p95 11.35 s |
| Fast-block p95 | 0.006 s at 4 KB; 0.094 s at 64 KB; 0.186 s at 128 KB |
| PII deep-path p95 | 3.416 s at 4 KB; 9.169 s at 64 KB; 15.681 s at 128 KB |
| Context prefix cache | 1.913×; 96.5% of characters skipped (575 vs 16,433 scanned) |
| SLM window cache repeat | 2019.6 ms → 4.9 ms |
| Tests | 367 tests passed; 46 gateway tests |

## Measurement environment

Measurements were recorded on:

- NVIDIA DGX Spark, aarch64
- 20 logical CPUs (Cortex-X925/A725), 121 GiB RAM
- NVIDIA GB10, driver 580.178.04
- Linux 7.0.0-1019-nvidia, Ubuntu 24.04.5 LTS
- Python 3.14.9
- torch 2.15.0, transformers 5.22.2, onnxruntime 1.32.0
- gliner 0.2.30, peft 0.22.0
- numpy 2.5.5, cryptography 51.0.1, pytest 9.2.0

## Stack at a glance

- Python 3.12 or later.
- Runtime dependencies: `pyyaml`, `numpy`, `cryptography`.
- Optional model extras: `models` (`onnxruntime`, `transformers`, `gliner`)
  and `slm` (`torch`, `peft`, `accelerate`).
- Local model artifacts: GLiNER ONNX, Mobert8 run and Qwen3.5-0.8B LoRA
  adapter. The Qwen3.5-0.8B base model is installed separately and pointed to
  by `DGATE_SLM_BASE`.
- Synthetic SLM training and validation windows are released under
  `dgate/open-data/slm/` with a manifest, CC-BY-4.0 licence and verifier. No
  raw values appear in documentation.

## Documentation map

| Document | Contents |
|---|---|
| [README.md](../README.md) | Quick start, pipeline, layout and operational notes |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Pipeline, gating, caches, gateway and vault design |
| [GATEWAY.md](GATEWAY.md) | Gateway configuration, HTTP API, vault and audit |
| [CLI.md](CLI.md) | CLI flags, scan service, caches and benchmark scripts |
| [AINXT.md](AINXT.md) | AiNxt CLI configuration and live check |
| [RESULTS.md](RESULTS.md) | Measured tables and benchmark provenance |
| [USABILITY.md](USABILITY.md) | Install, configure and run dgate |
| [ACCOUNTABILITY.md](ACCOUNTABILITY.md) | Audit, provenance and accountability controls |
| [COMPLIANCE.md](COMPLIANCE.md) | Technical controls mapped to compliance properties |
| [GOVERNANCE.md](GOVERNANCE.md) | Policy, change control, decision rights and open data |
| [SECURITY_HARDENING.md](SECURITY_HARDENING.md) | Threat model and hardening controls |
| [SUBMISSION.md](SUBMISSION.md) | Submission-style overview of the project |
| [SNAPSHOT.md](../SNAPSHOT.md) | Included and excluded repository scope |
| [DEV500-BENCHMARK.md](DEV500-BENCHMARK.md) | Synthetic benchmark composition and slices |
| [SCORECARD-V52.md](SCORECARD-V52.md) | Metric definitions and current evidence notes |
