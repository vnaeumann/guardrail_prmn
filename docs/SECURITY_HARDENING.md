# Security Hardening

dgate assumes prompts, gateway clients, upstream providers and local files are
untrusted boundaries. Every processing stage validates its inputs and fails
closed on error. This document describes the current security controls and the
scope of the release.

## Threat model and trust boundaries

| Boundary | Risk addressed | Control |
|---|---|---|
| Prompt and chat content | PII leakage, secrets, injection, unsafe or confidential content | Rules + GLiNER + Mobert8 hint + gated SLM; hard-block classes; PII masking |
| Gateway request | Malformed, oversized or unscanned fields | Strict allowlists, request limits, full-field scanning, JSON-safe tool arguments |
| Authenticated user/chat | Cross-user restore or vault access | Bearer-to-principal mapping, per-chat vault binding, author/partial restore |
| Upstream provider | Data leaving to an unapproved or mutated destination | Host allowlist, egress leak check, outbound re-scan, signed requests, committed history |
| Local storage | Vault tamper, audit leaks, file replacement | AES-256-GCM vault, metadata HMAC, value-free audit, atomic `0600` writes |
| Policy and model configuration | Silent policy drift or missing artifacts | SHA-256 cost matrix check, policy fingerprint, explicit model paths, fail closed |

## Detection and policy hardening

- **Single canonical type table.** `policy/canonical.py` is the one type and
  alias inventory for fusion, policy and SLM validation. Unknown detector
  labels never become mask spans. Unknown SLM type labels become generic `PII`
  masks and those model outputs are not cached.
- **Overlap and residue handling.** Fusion precedence is
  `rule:` > model > `slm:` > unknown. Lower-precedence spans are clipped to
  non-overlapping residue instead of dropped; block-class findings are always
  preserved. Model maskable spans have type-specific length caps.
- **Hard blocks.** `INJECTION`, `UNSAFE`, `CONFIDENTIAL` and live `SECRET`
  findings block independent of the severity vector and custom cost matrices.
  OTP and PIN are treated as `SECRET` and hard-blocked. Secrets are never
  masked, routed or restored.
- **Empty-mask guard.** A `mask` or `route_local` decision with no maskable
  spans fails closed to `block`.
- **Private IP policy.** Private, loopback, link-local, CGNAT, documentation
  and multicast ranges are treated as benign by design; public IPv4 can be
  typed as `IP`.
- **SLM validation.** The adapter validates JSON, quotes, types and shapes.
  Malformed or incomplete output and unmappable quotes fail closed and are
  never cached. Quotes are stripped from secret quotes, expanded to the value
  where required, type shapes are enforced and placeholders are rejected.
- **Gating.** Rules run first. A fast policy block skips GLiNER, Mobert8 and
  SLM. Mask or route findings run the gated SLM; clean prompts run SLM only on
  a lexical cue or Mobert8 signal. Mobert8 is hint-only unless explicitly
  enabled to block.

## Gateway, HTTP and request hardening

- **Authentication.** Bearer tokens map to principals with constant-time
  byte-safe comparison. Non-ASCII tokens and surrogates fail closed. Author
  restore is scoped to principal and `X-DGATE-Chat`.
- **Strict request validation.** Top-level and message fields use allowlists.
  Unknown keys, multimodal/list content, invalid tool argument JSON,
  non-string tool arguments, duplicate JSON keys, non-finite numbers, lone
  surrogates, deep nesting and duplicate or conflicting `Content-Length` are
  rejected.
- **Body and concurrency limits.** Request bodies have a byte cap, a 10 second
  read deadline and text caps. One gateway-wide inference lock serialises
  scanner calls. The HTTP server caps concurrent connections
  (`--max-concurrent`, default 64) and returns 503 when busy.
- **Full-field scanning and masking.** Every forwarded string and JSON value
  is scanned, including message names, metadata, user, tool and function
  descriptions, tool-call fields and legacy `function_call`. Tool arguments are
  parsed, scanned as JSON string keys and values, re-serialised safely and
  restored inside JSON string leaves.
- **Tag integrity.** Client text shaped like a gateway tag is encoded before
  egress and restored literally. Inbound restore resolves only tags minted for
  that outbound payload. Unknown, unminted or over-budget tags fail closed with
  502. Restoration shares one `RenderBudget` across content, refusal and tool
  arguments.
- **Streaming.** `stream: true` is accepted; upstream is called non-streaming,
  tags are restored fail-closed on the full response and validated SSE chunks
  are emitted. Invalid SSE choice indexes are rejected and responses close the
  connection after sending.
- **Provider safety.** Redirects are refused; upstream errors return 502 or
  503 without fallback. There is no default host or model.

## Vault and cryptographic hardening

- **AES-256-GCM vault.** Values are encrypted under `DGATE_VAULT_KEY`; the chat
  ID, tag and kind are bound as AAD. Version 2 vault metadata is authenticated
  with an HMAC.
- **Tamper handling.** Load-time validation rejects wrong versions, duplicate
  JSON keys, non-finite numbers, inconsistent tags or kinds, bad timestamps,
  counter errors and decryption errors. Corrupt or tampered vault state fails
  closed and blocks requests. Save errors roll back in-memory state.
- **Plaintext handling.** Plaintext lookup uses an in-memory O(1) index that is
  never serialised or logged. Tags contain no value hashes.
- **Persistence.** Random temporary files use `O_NOFOLLOW` and `O_EXCL`, mode
  `0600`, fsync and atomic replace. Limits are 256 chats, a 3600 second TTL,
  4096 characters per value and 4096 entries per chat.
- **Restore safety.** Author restore returns exact values; partial views return
  conservative partials. A single-character email local part partials to
  `***@domain`.

## Egress, routing and accountability hardening

- **Host allowlists.** Providers must match `DGATE_ALLOWED_CLOUD_HOSTS` or
  `DGATE_ALLOWED_LOCAL_HOSTS`. Provider URLs must be `http` or `https` with no
  embedded credentials. `block` is not routable.
- **Leak check and re-scan.** A token-aware raw-value check runs over the
  serialised payload, all outbound text fields and a combined cross-field view
  so split values are caught. Generated tags are stripped from the leak check.
  `DGATE_RESCAN_OUTBOUND=true` re-scans every outbound text field and combined
  view before the provider call; a finding or error blocks.
- **Upgrade-only lanes.** `CLEAN < MASK < LOCAL < BLOCK`; unknown actions and
  errors become `BLOCK`. `BLOCK` never calls a provider.
- **Optional confirmation before LOCAL.** With `--confirm-local` /
  `DGATE_CONFIRM_LOCAL`, LOCAL moves require `x-dgate-confirm: local` or
  `x-ainxt-confirm: local`; confirmation requests and confirmations are audited.
- **Organization and LOCAL routing.** Organization codenames, customers and
  internal-host lists support `Gateway.update_org_lists`. Literal-aware LOCAL
  routing applies codenames/customers; listed internal hosts are always masked.
  Org matching folds case and NFKC, ignores format controls and separators and
  preserves original offsets. Org matches default to `MASK` (`<ORG_N>`) or can
  be configured as `local` or `block`; hosts use `<ORG_HOST_N>`.
- **Signed outbound requests.** The canonical masked-payload hash, chat,
  sequence, lane and committed-history digest are bound with an HMAC, verified
  immediately before transport, and the committed-history digest advances only
  after a successful upstream response. Hashes and signatures remain in memory.
- **Warm-cache cost routing.** `decide_switch` performs exact Decimal
  warm-cache-aware cost routing with optional provider `cache_read_cost` and
  `cache_write_cost` pricing, keeping provider stickiness decisions explicit.
- **Display gate option.** `display_gate` supports origin-set and structural
  gating of restored content presentation.
- **Value-free audit.** `serve/audit.py` rejects forbidden keys, cycles and
  non-JSON values; writes are append-only mode `0600`; an audit write error
  blocks forwarding. Records include `tenant`, `lane_changed`, `values_protected`,
  `policy_fp` and confirmation events alongside opaque IDs, action, lane,
  finding types, provider, model, host, cache counts, status, error class and
  duration. No text, raw values, tags, hashes or keys are accepted.

## Cache hardening

- **Approved-context cache.** Keyed by version, profile, cost matrix SHA,
  engine fingerprint, gate marker, prefix SHA-256 and prefix length. Only
  `allow` results with no error are cached. Prefix hits run the rules detector
  over the full text and keep overlap-tail findings. Overlap is at least 128
  characters and defaults to 512. Gate presence and callable identity are part
  of the key. Detector errors fail closed and are not cached.
- **SLM window cache.** Stores validated window findings only. Malformed JSON,
  missing or ambiguous quotes, bad actions, incomplete output and unknown-label
  outputs are not cached.
- **Mobert8 score cache.** Validates strict probability shapes and finite
  values before store and return.
- **Gateway chat prefix cache.** Reuses unchanged rendered prefixes across up
  to 8 branches; edited or new messages are rescanned; blocked or error turns
  are not cached; vault generation changes invalidate cached prefixes; commit
  happens only after scan, egress, audit and upstream success.

## Supply chain and operational hardening

- Runtime dependencies are limited to `pyyaml`, `numpy` and `cryptography`;
  model extras are optional and explicit.
- Environment and JSON configuration parsing is strict; invalid costs,
  timeouts, booleans, keys, principals or providers fail startup.
- `.env`, vault files, audit logs, model weights, caches and generated prompts
  are gitignored. `.env` is created locally with mode `0600`.
- Health endpoint returns counters without values or keys; cache counters on
  `/healthz` require a valid bearer token.
- The local `.github/workflows/ci.yml` is not part of the public push; run
  `pip install -e ".[dev]"` then `pytest -q` or `make test` in CI.

## Verification and measurement environment

Tests: 390 tests passed; 53 gateway tests cover vault, restore, org matching,
config validation, lanes, egress, audit, HTTP hardening, streaming, tool
passthrough, prefix caching and concurrency. Thirteen tokenizer-gated corpus
tests skip when the local Qwen tokenizer is absent.

Current measured behavior using taxonomy v5.1.4:

| Measurement | Value |
|---|---|
| dev500 (500 rows, 352 scored spans) | action 0.972; strict F1 0.953; exact F1 0.959; PII slice 168/170 masked; secret slice 110/110 blocked; secret full-value leak 0/136 |
| edge (544 rows) | exact F1 0.876; typed P@R95 0.788 |
| holdout_expanded (70 rows, 500 spans) | P 0.985 / R 0.634 / F1 0.771; 5 rows with SLM quote errors |
| large160 (160 rows) | action 0.869; strict F1 0.925; leak 0.096; mean 1.97 s; p95 11.35 s |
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

## Current security scope

- Secrets remain hard-blocked; there is no secret-masking mode.
- SSE upstream streaming is buffered, not incremental; multimodal and list
  content are rejected; unknown fields and non-string tool arguments return
  400.
- The gateway does not verify that a client-requested model ID matches the
  configured upstream model; it replaces the model with the configured provider
  model.
- Mobert8 `headtail` adds a centred middle sample; prompts much longer than
  about three times `max_len` can fall outside the head/middle/tail sample
  coverage, while `window` covers every token at higher cost.
- Shared vault or hardware key management, key rotation, multi-replica
  sessions, OIDC/SSO, provider failover or retries, token-accurate cost
  accounting and tamper-evident audit retention are not part of this release.
