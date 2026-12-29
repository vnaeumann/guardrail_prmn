# Scalability and deployment envelope

Updated: 29 December 2026.

dgate exposes one OpenAI-compatible endpoint for coding CLIs, agents and
applications, with adapter boundaries around detection, policy, vault and
providers. The default deployment is a single process with in-process sessions,
caches and vault state, and one gateway-wide inference lock around scanner
calls. This file records the interface boundaries, request limits, concurrency
caveats, hostile-input bounds, org-list work and throughput placeholders.

## Environment

Every measured dgate number in this file was produced in the DGX Spark
workspace: NVIDIA DGX Spark, aarch64, 20 logical CPUs (Cortex-X925/A725),
121 GiB RAM, NVIDIA GB10, driver 580.178.04, Linux 7.0.0-1019-nvidia,
Ubuntu 24.04.5 LTS, Python 3.14.9, torch 2.15.0, transformers 5.22.2,
onnxruntime 1.32.0, gliner 0.2.30, peft 0.22.0, numpy 2.5.5,
cryptography 51.0.1, pytest 9.2.0. New Pramaan-style runs embed environment
metadata in their JSON artifact. Full versions are in
[BENCHMARK.md](BENCHMARK.md#environment).

## One endpoint and adapter boundaries

Clients use the OpenAI-compatible gateway at `POST /v1/chat/completions`,
with `/v1/models` and `/healthz` for discovery and health. `ainxt-cli` and
other OpenAI-compatible coding clients point their base URL at the gateway.
The gateway supports non-streaming responses, buffered SSE for `stream: true`,
and tool, function and tool-result passthrough. Multimodal and list content
are rejected with 400.

```text
client / ainxt-cli / OpenAI-compatible app
  -> POST /v1/chat/completions (bearer auth, strict allowlists, limits, deadline)
  -> per-chat session and branching message-prefix cache
  -> core scanner: rules -> GLiNER -> Mobert8 hint -> gated SLM
  -> policy lanes: CLEAN < MASK < LOCAL < BLOCK; secrets always block
  -> render and vault: stable <TYPE_N> tags, org codenames, partials
  -> provider adapter: allowlisted host, explicit model, no default host
  -> egress check and outbound re-scan -> value-free audit -> upstream
  -> inbound restore: author exact or conservative partial; unknown tag closes
```

| Boundary | Location | Contract |
|---|---|---|
| OpenAI-compatible HTTP gateway | `serve/gateway.py` | Auth, request validation, limits, tools, SSE buffering, lanes, vault, egress and audit |
| Core scan service | `serve/app.py` | `rules -> gliner -> slm` with cascade gate, fusion and policy; also exposes `POST /v1/scan` |
| Detector adapters | `rules/`, `serve/gliner_infer.py`, `serve/mobert8_adapter.py`, `serve/slm_adapter.py` | Explicit artifact paths; missing or malformed model output fails closed; rules-only mode is explicit |
| Policy and lanes | `policy/`, `serve/lanes.py`, `serve/cascade.py` | `allow`, `mask`, `route_local`, `block`; lanes only escalate; hard blocks are independent of custom costs |
| Render, org terms and vault | `serve/render.py`, `serve/vault.py` | Stable per-chat tags, AES-256-GCM vault, author-only restore, partials, restore budgets and org codenames |
| Provider and egress | `serve/gateway.py` | Allowlisted hosts, no default host or model, no redirects, raw-value leak check and outbound re-scan before provider call |
| Audit | `serve/audit.py` | Value-free JSONL events; audit failure stops forwarding |

## Request limits, budgets and deadlines

| Limit | Value | Behavior |
|---|---:|---|
| Scan service `MAX_TEXT_CHARS` | 200,000 characters | `POST /v1/scan` returns 413 for longer text |
| Scan service `MAX_BODY_BYTES` | 8,388,608 bytes (8 MiB) | Request body cap for the scan service |
| Gateway `DGATE_MAX_TEXT_CHARS` | 100,000 characters default | Configurable; request validation rejects text over the configured cap |
| Gateway `DGATE_MAX_BODY_BYTES` | 2,097,152 bytes (2 MiB) default | Configurable; oversized requests return 413 |
| Restore `DGATE_MAX_RESTORE_CHARS` | 262,144 characters default | Shared response budget across content, refusal and tool arguments; over-budget returns 502 |
| Restore `DGATE_MAX_RESTORE_TAGS` | 256 tags default | Shared response budget; over-budget returns 502 |
| Request body read deadline | 10 seconds total per request | Enforced while reading the body; slow or partial reads fail closed |
| Upstream timeout `DGATE_UPSTREAM_TIMEOUT` | 30 seconds default | Configurable finite positive timeout; provider errors return 502 or 503 without fallback |
| Concurrent connections `--max-concurrent` | 64 default | HTTP server cap; excess work returns 503 while busy |
| Vault limits | 256 chats, 3600 s TTL, 4096 characters per value, 4096 entries per chat | Exceeding a vault limit raises and fails closed |
| Org terms | Configured list | Cached matcher: p50 ~0.166 ms / p95 ~0.169 ms for 5,000 codenames on DGX Spark |

Configured environment and JSON values are parsed strictly. Unknown keys,
invalid providers, bad principals, non-finite costs or timeouts and malformed
booleans fail startup. `DGATE_VAULT_PATH` defaults to empty, which keeps the
vault in memory only; `DGATE_AUDIT_PATH` defaults to `audit/gateway.jsonl`.

## Concurrency, inference lock and single-replica caveats

- **Serialized scanner inference:** one gateway-wide inference lock serializes
  scanner calls across all chats. The HTTP server caps concurrent connections
  (`--max-concurrent`, default 64) and returns 503 when busy. Per-chat work is
  also resolved under a per-chat lock. A scan-heavy workload is therefore
  bounded by a single scanner lane even when 20 logical CPUs are available.
- **Upstream calls:** scanner serialization is separate from provider latency.
  Non-streaming requests wait for the upstream response; `stream: true` still
  calls upstream non-streaming, restores the full response and then emits SSE
  chunks. True incremental upstream streaming is not implemented.
- **Single-replica state:** sessions, sticky provider selection, lanes,
  branching chat prefixes (up to 8 retained branches per chat), the gateway
  `ContextCache`, SLM window cache and M1 score cache live in the process.
  Restarting the process loses non-persisted state and warms caches again.
- **Vault scope:** the encrypted vault is in memory by default. If
  `DGATE_VAULT_PATH` is set, encrypted state persists to that file with atomic
  `0600` writes, but restore remains scoped to principal, chat ID and the
  outbound payload that minted the tag. A separate replica does not share
  in-memory sessions, lanes or vault state.
- **Horizontal scaling:** multi-replica sessions, shared vault or hardware key
  management, key rotation, OIDC/SSO, provider failover or retries and
  tamper-evident audit retention are not implemented. Scaling out currently
  means separate replicas with isolated state and cold caches, plus external
  routing if a session must stay on one replica. Sticky routing, tag restore
  and cache hits require that affinity.
- **No default provider:** there is no default provider host or model. Runtime
  paths, hosts and credentials must be explicit; missing credentials or config
  fail closed.

## Hostile-input bounds

- **Authentication:** bearer tokens map to principals and are compared with
  constant-time byte comparison. Non-ASCII tokens and surrogates fail closed.
  `X-DGATE-Chat` must match its allowed character class and length.
- **Request parsing:** top-level and message fields use strict allowlists.
  Unknown keys return 400. Multimodal and list content return 400. Tool
  arguments must be strings containing valid JSON or return 400. The handler
  rejects duplicate or conflicting `Content-Length`, huge integer values,
  duplicate JSON keys, non-finite numbers, lone surrogates and deep JSON
  nesting, and enforces the 10-second body deadline. Oversized bodies and text
  return 413.
- **Scanning and policy:** detector, gate, policy, cache, vault, audit and
  egress errors fail closed to block. Unknown actions and inconsistent allow
  results with findings block. A mask or route action with no maskable findings
  blocks. Overlong model spans are rejected before policy. `INJECTION`,
  `UNSAFE`, `CONFIDENTIAL` and live `SECRET` findings always block; secrets are
  never masked, routed or restored. Malformed SLM output and unmappable quotes
  fail closed.
- **Egress and restore:** provider hosts must be allowlisted and redirects are
  not followed. The leak check is token-aware and covers the serialised
  payload, every outbound text field and a combined cross-field view, followed
  by optional outbound re-scan. Client text shaped like a gateway tag is
  escaped before egress. Inbound restore resolves only tags minted in that
  outbound payload; unknown or unminted tags return 502. Restore is bounded by
  the shared character and tag budgets.
- **Audit and vault:** audit validation walks nested mappings and lists,
  rejects cycles and forbidden keys such as text, values, tags, keys and
  headers, and never stores prompt or response content. Audit failure returns
  503 before a provider call. Vault values use AES-256-GCM with chat, tag and
  kind bound as AAD; persisted metadata is HMAC-authenticated; tamper or
  malformed load state fails closed. Persistence uses `O_NOFOLLOW`, `O_EXCL`,
  mode `0600`, fsync and atomic replace.
- **Caches:** only validated results are stored. Context cache stores only
  `allow` results with no error and re-runs full-text rules on prefix hits.
  SLM window findings are stored only after full JSON, quote, type and shape
  validation; malformed, incomplete and unknown-label outputs are not cached.
  Cache entries and bounds are validated, with TTL and LRU limits.

## Org-list matching and optimization

`find_org_spans` in `serve/render.py` matches admin codenames with
Unicode-tolerant whole-term matching: case and NFKC folding, ignored Unicode
format controls and separators, original offsets preserved and whole-term
boundaries enforced (for example, `FalconCorp` does not match `Falcon`).
Matches escalate the lane according to `org_action` (`mask`, `local` or
`block`) and receive `ORG` tags.

- **Measured cached matcher:** `results/pramaan-style-bench.json` records
  5,000-codename matching at p50 0.208 ms / p95 0.270 ms (5 trials) on the DGX
  Spark; host set lookup for 2,000 hosts is p50 0.051 ms / p95 0.064 ms. A
  separate 50-call warm check measured p50 ~0.166 ms / p95 ~0.169 ms. The
  earlier uncached spot-check was about 18.3 ms.
- **Literal routing:** codenames/customers support literal-aware LOCAL routing;
  internal hosts stay masked and receive `<ORG_HOST_N>` tags.

- **External reference, not dgate measured:** the AiNxt Pramaan submission
  reports 7,000 terms in ~0.3 ms. That figure is external and is not a dgate
  measurement.

## Measured latency and throughput inputs

Environment: NVIDIA DGX Spark, aarch64, 20 logical CPUs (Cortex-X925/A725),
121 GiB RAM, NVIDIA GB10, driver 580.178.04, Linux 7.0.0-1019-nvidia,
Ubuntu 24.04.5 LTS, Python 3.14.9, torch 2.15.0, transformers 5.22.2,
onnxruntime 1.32.0, gliner 0.2.30, peft 0.22.0, numpy 2.5.5,
cryptography 51.0.1, pytest 9.2.0.

Warm synthetic prompts use diverse benign dev500 filler plus one secret or PII
block at the end. Window caches are cleared before each timed call; models stay
warm.

| Path | 4 KB p95 | 64 KB p95 | 128 KB p95 |
|---|---:|---:|---:|
| Secret fast-block (remaining detectors skipped) | 0.006 s | 0.094 s | 0.186 s |
| PII deep path (SLM runs) | 3.416 s | 9.169 s | 15.681 s |

| Other measured input | Value |
|---|---|
| Context prefix cache | 1.913×; 2752.88 to 1439.23 ms; 47.7% lower latency; 575 chars scanned vs 16,433 (96.5% skipped) |
| SLM window cache immediate repeat | 2019.59 ms to 4.9 ms on the same 16 KB prompt |
| Org-list matcher cached | p50 ~0.166 ms / p95 ~0.169 ms for 5,000 codenames |
| Full test suite | 367 tests passed; 46 gateway tests |
| Runtime package dependencies | 3 (`pyyaml`, `numpy`, `cryptography`) plus optional `models` and `slm` extras |
| Runtime package LOC | 13,388; 35,302 lines across all `.py` files |

### Derived serialized throughput ceilings

These figures are derived arithmetic (`1 / measured p95`) for one serialized
inference lane on the synthetic fixtures. They exclude upstream model time,
network, queueing and multi-turn overhead and are not production throughput
measurements. The single inference lock makes this the relevant first-order
ceiling for scan work.

| Path | 4 KB | 64 KB | 128 KB |
|---|---:|---:|---:|
| Secret fast-block ceiling (requests/s) | 166.7 | 10.6 | 5.4 |
| PII deep path ceiling (requests/s) | 0.29 | 0.11 | 0.06 |

The PII deep path dominates long-prompt cost. The secret fast-block path skips
GLiNER, Mobert8 and the SLM; the context cache reduces repeated-prefix scan
cost; the SLM window cache reduces exact repeat cost to 4.9 ms. These are
different fixtures and must not be multiplied into one combined multiplier.

## Throughput, latency and session scaling results

Measured on the DGX Spark with `results/pramaan-style-bench.json` (seed
20261229, warm, pinned CPU 0, 5 trials):

| Measurement | p50 | p95 | Mean | Throughput |
|---|---:|---:|---:|---:|
| Rules-only scanner | 1.639 ms | 2.172 ms | 1.748 ms | 572.23 turns/s |
| Gateway + stub provider (rules-only) | 3.545 ms | 3.618 ms | 3.535 ms | 282.85 turns/s |
| Gateway overhead over rules-only | 1.842 ms | 1.920 ms | 1.788 ms | — |
| Full-stack scanner (clean prompts) | 96.435 ms | 100.879 ms | 96.756 ms | 10.34 turns/s |

Session scaling with the explicit Qwen tokenizer (20 turns, 30,000 tokens,
rules-only scanner):

| Measurement | Cache off | Cache on | Change |
|---|---:|---:|---:|
| Scanned chars | 1,846,438 | 986,049 | 46.6% lower |
| Scanned tokens | 313,993 | 167,871 | 46.5% lower |
| Skipped chars / tokens | 0 / 0 | 860,389 / 146,122 | — |
| Context cache hits | 0 | 19/20 | — |
| Gateway scanner calls | 439 | 249 | 43.3% lower |
| Gateway scanner chars | 5,524,879 | 3,856,768 | 30.2% lower |
| Gateway wall time | 6,568.6 ms | 4,560.9 ms | 30.6% lower |

No provider-invoice cost saving is claimed; the cost field is null unless
explicit price flags are supplied. The core rules-only wall time is flat
(2,080.7 vs 2,080.9 ms) because cheap rules scanning is offset by cache
overhead. The gateway prefix cache shows the larger end-to-end reduction.

Org-list scaling (`results/pramaan-style-bench.json`, DGX Spark):

| Measurement | p50 | p95 |
|---|---:|---:|
| 5,000-codename match (`find_org_spans`) | 0.208 ms | 0.270 ms |
| 2,000-host set lookup per 2,000 lookups | 0.051 ms | 0.064 ms |

External AiNxt Pramaan references for context only: p50 2 ms / p95 5 ms,
530 turns/s/core and a 20-turn 30k-token session saving 83% ($2.49 to $0.42).
These are external submission figures on different fixtures/hardware, not
dgate measurements.

## Cost-aware routing (`decide_switch`)

`decide_switch` in `serve/cost.py` uses exact `Decimal` cost arithmetic. It
compares providers over an expected session horizon, including the cold first
call (cache write or uncached input) and warm-cache turns, and keeps the
current provider unless switching is strictly cheaper. Provider rate cards
cover input, output, cache-read and cache-write rates per million tokens.
Gateway selection uses it when the sticky provider has explicit `cache_read_cost`
/ `cache_write_cost` pricing; without cache pricing, existing sticky provider
selection applies. No provider-invoice savings are measured in this repository.

## Capacity planning caveats

- Treat the measured p95 values and derived ceilings as single-replica,
  warm-model inputs. Upstream provider latency is additional.
- The gateway serializes scanner calls with one inference lock and caps
  concurrent connections at 64 by default. Size scanner capacity before
  increasing client concurrency; excess work returns 503 when busy.
- Keep sessions and tag restore on one replica, or add shared state before
  scaling out. Current state, caches and vault are replica-local.
- Buffered SSE adds full upstream generation time before the first SSE chunk is
  emitted. Incremental upstream streaming is not implemented.
- Org-list matching is cached; validate changes with
  `results/pramaan-style-bench.json` (5,000 codenames: p50 0.208 ms / p95
  0.270 ms on DGX Spark).
