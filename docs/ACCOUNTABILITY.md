# Accountability

dgate makes guardrail decisions explicit, reproducible and reviewable. Every
request follows the same policy path, every forwarding decision can be audited
without storing prompt text or raw values, and every benchmark has a recorded
provenance.

## Decision accountability

- **Deterministic policy:** `policy/decision.py` loads the cost matrix from
  `policy/costs.yaml`, verifies its canonical SHA-256 and returns the matrix
  hash with each decision. Hard rules override expected cost.
- **Canonical taxonomy:** `policy/canonical.py` and `eval/taxonomy.yaml`
  (v5.1.4) define the closed type and alias set used by fusion, policy and SLM
  validation. Unknown detector labels do not become mask spans; unknown SLM
  labels become generic `PII` masks and those outputs are not cached.
- **Upgrade-only lanes:** `serve/lanes.py` orders
  `CLEAN < MASK < LOCAL < BLOCK`. Signals can raise the lane and cannot lower
  it. Unknown actions and errors become `BLOCK`.
- **Fail-closed behavior:** detector, gate, policy, cache, vault, audit and
  egress errors block the request. A mask or local-route decision with no
  maskable spans fails closed. Malformed SLM output and unmappable quotes
  block.
- **Hard-block classes:** `INJECTION`, `UNSAFE`, `CONFIDENTIAL` and live
  `SECRET` findings block regardless of custom cost matrices. OTP and PIN are
  handled as `SECRET` and hard-blocked. Secrets are never masked, routed or
  restored.
- **Optional local routing confirmation:** with `--confirm-local` /
  `DGATE_CONFIRM_LOCAL`, movement to LOCAL requires
  `x-dgate-confirm: local` or `x-ainxt-confirm: local`. Confirmation requests
  and confirmations are recorded in the audit stream.
- **Policy fingerprint:** audit events carry `policy_fp`, tying a decision to
  the active policy/configuration identity.

## Audit record

`serve/audit.py` writes append-only JSONL records with mode `0600`. Validation
walks nested mappings and lists, rejects cycles and rejects forbidden keys such
as `text`, `content`, `prompt`, `value`, `raw`, `tag`, `response`, `key`,
`api_key` and `authorization`. No prompt or response text, raw values, tags,
hashes or API keys are accepted. An audit write error raises and blocks
forwarding.

Record fields include:

- Core fields: `ts`, `request_id`, `principal`, `chat_id`, `action`, `lane`,
  `finding_types`, `provider`, `model`, `host`, `cache_prefix_messages`,
  `message_count`, `status`, `error_class`, `duration_ms`.
- Added accountability fields: `tenant`, `lane_changed`,
  `values_protected`, `policy_fp` and confirmation events.

`values_protected` records counts and categories, not raw values. `tenant`
scopes records for deployments serving multiple tenants. `lane_changed`
records escalation or refusal of a lane move.

## Vault and restoration accountability

- Each distinct value becomes a stable `<TYPE_N>` tag per chat. The same value
  reuses its tag; tags contain no value hashes.
- Values are encrypted with AES-256-GCM under `DGATE_VAULT_KEY`. The chat ID,
  tag and kind are bound as AAD; when origin sets are recorded they are bound
  into the AAD as well. Vault metadata is authenticated with an HMAC under
  version 2.
- Author restore returns exact values for the authenticated principal and chat.
  `X-DGATE-Partial: 1` returns conservative partials such as `a***@b.co`,
  `A***`, `***<last2>` or `<TYPE>`. Unknown or unminted tags fail closed.
- Plaintext lookup uses an in-memory O(1) index that is never serialised or
  logged. Persistence is atomic, mode `0600`, with `O_NOFOLLOW` and `O_EXCL`
  temporary files.
- Limits are 256 chats, a 3600 second TTL, 4096 characters per value and 4096
  entries per chat. Corrupt or tampered vault state fails closed.

## Outbound request accountability

- **Egress allowlist:** providers must match configured host allowlists.
  There is no default provider host or model. Redirects are disabled.
- **Leak check and re-scan:** a token-aware raw-value check runs over the
  serialised payload, all outbound text fields and a combined cross-field
  view. Optional outbound re-scan runs the same scanner over the final payload
  and is enabled by default.
- **Signed outbound requests:** each prepared outbound request is HMAC-signed
  over the canonical masked-payload hash, chat, sequence, lane and
  committed-history digest. The gateway verifies the signature immediately
  before transport and advances the committed-history digest only after a
  successful upstream response. Hashes and signatures stay in memory; raw
  values never enter the signing module.
- **Org routing controls:** organization codenames, customers and internal
  hosts are managed lists with an admin list update method; literal-aware LOCAL
  routing applies configured codenames/customers while internal hosts are
  always masked. Org matching normalizes case, NFKC, format controls and
  separators, and retains original offsets.

## Evaluation provenance

- **dev500:** 500 synthetic developer prompts with 352 scored spans, built
  under frozen v5.1.2 gold conventions and scored under taxonomy v5.1.4.
  Used for error analysis; not a clean holdout.
- **edge:** 544 rows, 312 spans, external transfer check stored in local
  archive. Not used for training or threshold tuning.
- **holdout_expanded:** 70 rows, 500 spans, external set stored in local
  archive. Used for error analysis to add five canonical PII types, so it is
  error-analysis-exposed rather than untouched; no training, rules or
  thresholds were tuned on it.
- **large160:** 160 synthetic developer prompts from 2 to 128 KB generated by
  `scripts/bench_large.py` with seed 20261227. Raw prompts stay under
  gitignored `data/generated/`; compact metrics are in `results/bench160.json`.
- **public smoke checks:** small outside samples used only as checks and kept
  outside the tree; aggregates are in `results/public-bench.json`.
- **sealed data:** no sealed data was read. No model was retrained or quantized
  for the measured refresh.
- **open data:** synthetic SLM training and validation windows are released
  under `open-data/slm/` with a manifest, CC-BY-4.0 licence and verifier.
  No raw values are included in documentation.

Reproduction scripts include `scripts/score_dev500.py`,
`scripts/compute_scorecard.py`, `scripts/bench_latency.py`,
`scripts/bench_context_cache.py` and `scripts/bench_large.py`. Full tables and
provenance are in [RESULTS.md](RESULTS.md) and
[BENCHMARK.md](BENCHMARK.md).

## Measured evidence

Current measured dgate values using taxonomy v5.1.4:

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
| Tests | 390 tests passed; 53 gateway tests |

## Measurement environment

- NVIDIA DGX Spark, aarch64
- 20 logical CPUs (Cortex-X925/A725), 121 GiB RAM
- NVIDIA GB10, driver 580.178.04
- Linux 7.0.0-1019-nvidia, Ubuntu 24.04.5 LTS
- Python 3.14.9
- torch 2.15.0, transformers 5.22.2, onnxruntime 1.32.0
- gliner 0.2.30, peft 0.22.0
- numpy 2.5.5, cryptography 51.0.1, pytest 9.2.0

## Accountability boundaries

Accountability records are value-free by construction. Deployment owners remain
responsible for environment configuration, key custody, tenant mapping, audit
retention and legal basis. The current release keeps secrets hard-blocked,
uses buffered SSE, accepts string message content, and does not implement
secret masking, shared vault or hardware key management, key rotation,
multi-replica sessions, OIDC/SSO, provider failover or retries, token-accurate
cost accounting or tamper-evident audit retention.
