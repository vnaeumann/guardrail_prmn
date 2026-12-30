# dgate architecture

dgate is a self-contained guardrail and privacy gateway derived from the
archived v5.1 baseline. Detectors produce findings, fusion resolves precedence,
and the cost policy returns `allow`, `mask`, `route_local` or `block`.
Detector, gate, policy, cache, vault, audit and egress failures fail closed to
`block`.

Diagrams are editable XML validated structurally. The `drawio` export CLI is
not installed. There are three `.drawio` files and two PNG exports
(`architecture.png`, `context-cache.png`; `gateway.png` is absent). They show
the high-level flow. The text below has the current hardening details.

- [architecture.drawio](diagrams/architecture.drawio)
- [context-cache.drawio](diagrams/context-cache.drawio)
- [gateway.drawio](diagrams/gateway.drawio)

## Core scan pipeline

`serve/app.py` (`scan` and `collect_findings`) runs detectors in order:
`rules -> gliner -> slm`, with the SLM behind `slm_gate`. A policy `block` from
the rules detector short-circuits the remaining detectors and the prompt gate.
`serve/fusion.py` merges findings and covers spans.

- Precedence: `rule:` > `mobert8:`/`m1:`/`gliner:`/`m2:` > `slm:` >
  unknown.
- Overlap: lower-precedence spans are clipped to their non-overlapping
  residue instead of being dropped, so a model secret or identifier cannot hide
  behind a rule span. Block-class findings are always preserved. Mask spans
  merge only when they strictly overlap, so adjacent email and phone spans
  keep separate tags and boundaries. Coarse GLiNER SECRET residues that are
  only a key label or an empty assignment stay in mask coverage but are not
  typed SECRET findings, so they cannot block a valid row. Token-like secret
  residues from SLM or GLiNER still block.
- Length caps: model maskable spans have type-specific length caps. An
  overlong span is rejected before typing and the policy decision, so a
  hallucinated whole-prompt span cannot produce an empty mask.
- Canonical types: `policy/canonical.py` is the single type and alias table
  for fusion, policy and SLM validation. Unknown labels from other detectors
  never become mask spans. The SLM adapter maps unknown model labels to
  generic PII before fusion. Malformed findings fail closed.
- Hard blocks: `INJECTION`, `UNSAFE`, `CONFIDENTIAL` and live `SECRET`
  findings block in `policy/decision.py`, independent of the severity vector
  and custom cost matrices. Secrets are never masked, routed or restored.
  The PIN context detector (`rule:pin_context`) maps to SECRET hard block;
  postal PIN codes are excluded.
- Private IPs: RFC1918, loopback, link-local, CGNAT, documentation and
  multicast ranges remain benign; public IPv4 can be typed as `IP`.
- Severity: injection, unsafe and confidential floor at critical. Secret
  floors at high. PII floors at medium. A prompt-level gate can raise severity
  through a monotonic mixture, and it never lowers a span finding. Mobert8 is
  hint-only by default unless `--mobert8-block` or `DGATE_MOBERT8_BLOCK=1` is
  set.
- Empty mask: a `mask` or `route_local` decision with no mask spans fails
  closed to `block`.
- Offsets: Python character offsets into the original `str`. UTF-8 bytes
  are used only for size buckets and fingerprints.

### Taxonomy

`eval/taxonomy.yaml` is v5.1.4. It adds canonical `PII`, `SSN` and
`NATIONAL_ID` types and the runtime alias inventory used by
`policy/canonical.py`. Additive changes keep existing canonical labels.

Five PII types added earlier remain canonical and maskable at runtime:
`MEDICAL_RECORD_NUMBER`, `EMPLOYEE_ID`, `SALARY`, `LOAN_REFERENCE` and
`CREDIT_SCORE`. `INJECTION`, `CONFIDENTIAL` and `UNSAFE` are row-level
classes and score as `OTHER` for spans.

Current result artifacts in `results/` use taxonomy v5.1.4; the legacy
`results/composed-v57-v3edge.json` retains its recorded v5.1.2 metadata and
paths. dev500 gold was built under the frozen v5.1.2 conventions.
See [RESULTS.md](RESULTS.md). Measurements were produced in the DGX Spark
workspace; see [BENCHMARK.md](BENCHMARK.md#environment). The names `v5.2`,
`v6` and `v57` in historical artifact files and fields are historical; the
product is dgate.

## Hierarchical gating

`serve/cascade.py` implements `decide_gate(text, fast_findings, profile, costs,
m1_severity)`. It uses the actual fast policy action from `cover` and `fuse`
instead of a severity proxy.

| Fast policy action | Mobert8 | SLM |
|---|---|---|
| `block` or policy error | skipped | skipped (`fast_block` or `fast_error`) |
| `mask` or `route_local` | skipped | runs (`fast_mask`) to catch additional PII or injection |
| `allow` with lexical injection or PII cue | skipped | runs (`lexical_hint`) |
| `allow`, no cue, Mobert8 non-`none` | runs | runs (`m1_hint`) |
| `allow`, no cue, Mobert8 `none` | runs | skipped (`m1_none`) |

Mobert8 thresholds and temperatures load from the model's `onnx/export.json`.
Thresholds may be overridden with validated finite values in `[0, 1]`. Export
files, probability shapes and cache entries are validated. Malformed output
fails closed.

Mobert8 modes:

- `headtail` is the default. For prompts longer than one window it fuses the
  head and tail into one window and adds one centred middle sample window, so
  long prompts use at most two encoder passes.
- `headtail-mid` is an explicit alias for `headtail`.
- `window` uses overlapping stride windows to cover every token at a higher
  pass cost.

Prompts much longer than about three times `max_len` can extend beyond the
head, middle sample and tail coverage. Use `window` for full token coverage.

## Caches and invalidation

| Cache | Key | Value | Store rule |
|---|---|---|---|
| `ContextCache` (`serve/context_cache.py`) | version, profile, costs SHA, engine fingerprint, gate marker, prefix SHA-256 and prefix length | approved prefix metadata and overlap tail | only `allow` with no error. TTL and LRU bounds |
| `SlmWindowCache` (`serve/window_cache.py`) | SHA-256 of SLM fingerprint and window text | validated window findings | only after full JSON, quote, type and shape validation |
| `M1ScoreCache` (`serve/window_cache.py`) | SHA-256 of Mobert8 artifact fingerprint and prompt | raw head probabilities | finite probabilities with strict shapes only |
| Gateway chat prefix (`serve/session.py`) | per-chat message role and SHA-256 of content and extras | rendered provider messages | only after scan, egress, audit and upstream success. Up to 8 branches. Edited history rescans |

`serve/fingerprints.py` builds content, model and config fingerprints. Callers
pass `engine_fingerprint(...)` explicitly to `ContextCache` or `scan_cached`,
so detector or model changes invalidate approvals.

Context-cache invariants:

1. Lookup hashes the exact candidate prefix. A mutation or rewrite does not
   match and gets a full scan.
2. Overlap must be an integer of at least 128 characters. The default is 512.
   The overlap covers detector context lookback at the boundary.
3. On a prefix hit, the rules detector runs over the full text. Open-ended and
   long-context rules such as a PEM header followed by a delayed body cannot
   be skipped when their start lies before the overlap window.
4. Model detectors run on `approved_tail[-overlap_chars:] + new_suffix`.
   Findings map back to full-text offsets. Boundary findings and findings in
   the overlap tail are kept.
5. The Mobert8 prompt gate receives the full prompt and full-offset fast
   findings.
6. Gate presence and callable identity are part of the cache key. A scan with
   a gate cannot reuse an entry approved without it.
7. Exact repeats return the cached `allow` result with zero detector calls.
8. Any detector error or malformed severity fails closed to `block` and is not
   cached.

The gateway turns on `ContextCache` by default (`DGATE_CONTEXT_CACHE=true`).
`DGATE_CONTEXT_CACHE_MAX_ENTRIES`, `DGATE_CONTEXT_CACHE_TTL` and
`DGATE_CONTEXT_CACHE_OVERLAP` tune it. Valid bearer requests get cache stats on
`/healthz`.

SLM window caching stores validated per-window findings only. Malformed JSON,
missing or ambiguous quotes, bad actions and incomplete output raise and are
never cached. The adapter strips quotes from secret quotes, expands secrets to
the value, enforces type shapes and rejects placeholders. Unknown SLM type
labels become generic PII over the mapped quote and those outputs are not
cached. Malformed JSON, invalid structure and unmappable quotes fail closed.

Window cache TTLs reject boolean, string, non-finite and negative values.
Window cache entries validate window bounds and finite non-negative scores.
M1 score cache entries validate strict head probability shapes before store
and return.

## Privacy gateway layer

`serve/gateway.py` is an outer OpenAI-compatible
`/v1/chat/completions` layer with non-streaming and buffered SSE responses,
`/v1/models` and tool or function messages. It preserves every core scan
decision. See [GATEWAY.md](GATEWAY.md) for configuration and API details.

- Authentication: bearer tokens map to principals. Author restore is
  scoped to principal and `X-DGATE-Chat`. `X-DGATE-Partial: 1` requests
  conservative partials. Token comparisons are byte-safe.
- Request validation: top-level and message fields use strict allowlists.
  Unknown keys return 400. Multimodal and list content are rejected. Tool
  arguments must be valid JSON strings. Every forwarded string and JSON value
  is scanned and masked, including message names, metadata, user, tools and
  functions descriptions, tool-call fields and legacy `function_call`.
- Lanes (`serve/lanes.py`): `CLEAN < MASK < LOCAL < BLOCK`. Actions map
  `allow -> CLEAN`, `mask -> MASK`, `route_local -> LOCAL` and `block ->
  BLOCK`. Unknown actions and errors become `BLOCK`. Signals only escalate,
  and `BLOCK` never calls a provider. Secrets stay `BLOCK`.
- Optional confirmation: `--confirm-local` / `DGATE_CONFIRM_LOCAL` requires
  `x-dgate-confirm: local` or `x-ainxt-confirm: local` before the `LOCAL`
  lane. Without it, `LOCAL` follows the configured policy. A missing header
  returns 409 `confirmation_required` (`local_confirmation_required`) and
  writes `confirmation_requested`; an accepted header writes
  `user_confirmed`. The standalone `./dgate` CLI does not have
  `--confirm-local`.
- Org lists (`serve/org_lists.py`, `serve/render.py`): codenames
  (`DGATE_ORG_CODENAMES`), customers (`DGATE_ORG_CUSTOMERS`) and internal hosts
  (`DGATE_ORG_HOSTS`). Matching folds case and NFKC, ignores format controls and
  separators, and keeps original offsets. Whole-term codename/customer matches
  escalate to `MASK` (`<ORG_N>`) by default, or to `local` or `block` per
  `org_action`. Literal rename/spell/quote tasks on a listed codename or
  customer route to `LOCAL` when allowed. Internal hosts (`<ORG_HOST_N>`,
  exact or `*.domain`) are always masked and stay masked on `LOCAL`.
  `Gateway.update_org_lists` replaces lists at runtime, clears approved
  prefixes and recomputes `policy_fp`. The matcher is cached; measured p50
  ~0.166 ms / p95 ~0.169 ms for 5,000 codenames on DGX Spark.
- Tags and vault (`serve/vault.py`): each distinct value becomes
  `<TYPE_N>` per chat, and the same value reuses its tag. Values are
  AES-256-GCM encrypted with `DGATE_VAULT_KEY`. The chat ID, tag and kind are
  bound as AAD, plus origins when provided; user-message values record the
  principal as origin. Vault metadata is authenticated with an HMAC under
  version 2. Plaintext lookup uses an in-memory O(1) index that is never
  serialised or logged. Persistence is atomic, mode `0600`, with `O_NOFOLLOW`
  and `O_EXCL` temporary files. Limits are 256 chats, 3600 second TTL, 4096
  characters per value and 4096 entries per chat. Tags contain no value
  hashes. Raw values never go to logs.
- Tag shape collisions: client text that looks like a gateway tag is
  encoded before egress and decoded literally on restore. Inbound restore only
  resolves tags minted for that outbound payload.
- Restore and partials: `render_inbound` restores exact values for the
  author, including Markdown-escaped tags. Other views get conservative
  partials such as `a***@b.co`, `A***`, `***<last2>`, or `<TYPE>` for types
  with no safe partial. A single-character email local part partials to
  `***@domain`. Response restore shares one `RenderBudget` across content,
  refusal and tool arguments, with defaults of 262144 characters and 256 tags.
  Unknown tags, unminted tags and over-budget responses fail closed to 502.
- Optional display gate (`serve/display_gate.py`): `--display-gate` /
  `DGATE_DISPLAY_GATE` releases full author values only to the originating
  principal and only on plain prose lines. Code fences, JSON/code punctuation,
  shell commands, tables and compact structured lines keep the type-safe
  partial, and tool arguments keep partials.
- Prefix cache: unchanged message prefixes reuse rendered provider text
  across up to 8 retained branches. Title-generation and compaction calls with
  different system prompts do not evict the main conversation. Edited or new
  messages are rescanned. Blocked or error turns are not cached. Vault
  generation changes invalidate cached prefixes.
- Sticky and cost-aware routing (`serve/cost.py`): the cheapest provider
  eligible for the initial lane is selected. Later turns keep the provider and
  model while eligible. When the sticky provider has explicit
  `cache_read_cost`/`cache_write_cost`, `decide_switch` performs exact Decimal
  warm-cache-aware session-cost comparison and switches only when strictly
  cheaper. No default host or model is set. Hosts must be allowlisted.
  Provider `api_key_env` and env variables are supported.
- Signed outbound requests (`serve/signing.py`): `PreparedRequest` binds the
  canonical masked payload hash, chat, sequence, lane and committed-history
  digest with an HMAC derived from the vault key (or configured signing
  material). The gateway verifies the signature before audit and again
  immediately before transport, and advances the committed-history digest only
  after a successful upstream response. Hashes and signatures stay in memory. Errors
  fail closed to 403.
- Fail-closed egress: host allowlist, token-aware raw-value leak check
  over the serialised payload, all outbound text fields and a combined
  cross-field view, plus optional outbound re-scan with the same scanner. The
  leak check strips generated tags so short values cannot match tag names. A
  finding, error or leak blocks before the provider call. Provider redirects
  and upstream errors return 502 or 503 without fallback. `stream: true` calls
  upstream non-streaming, restores the full response and emits SSE chunks.
- Concurrency and HTTP hardening: one inference lock serialises scanner
  calls. The HTTP server caps concurrent connections (`--max-concurrent`,
  default 64) and returns 503 when busy. Request body reads have a 10 second
  total deadline. Duplicate or conflicting `Content-Length`, non-finite JSON
  constants, lone surrogates, deep nesting and invalid SSE choice indexes are
  rejected. Responses close the connection after sending.
- Value-free audit (`serve/audit.py`): JSONL records carry opaque IDs,
  `tenant`, action, lane, `event`, `lane_changed`, `values_protected`,
  `policy_fp`, `request_sequence`, `signed`, finding types, provider, model,
  host, cache counts, status, error class and duration. Confirmation events are
  `confirmation_requested` and `user_confirmed`. Recursive validation rejects
  forbidden keys and cycles. No text, raw values, tags, hashes or keys are
  accepted. An audit failure blocks forwarding.
- Health: `GET /healthz` returns status, vault and chat counters. A valid
  bearer token also returns cache counters. An invalid bearer token returns
  401. No values or keys are included.

## Implemented and deferred

Implemented: canonical types, overlap residue clipping with coarse GLiNER
SECRET label-residue filtering, block finding preservation, secret hard
blocks including PIN context, monotonic severity merge, fast-block
short-circuit, stable tags, encrypted and authenticated vault with AAD-origin
binding, author-only restore and partials, literal tag escaping, egress
verification and re-scan over all outbound payloads, upgrade-only lanes, org
codenames/customers/internal hosts with admin list updates and literal-aware
LOCAL routing, optional confirmation, optional display gate, sticky cost-aware
routing with cache rates, signed outbound requests with committed-history
verification, non-streaming and buffered SSE, `/v1/models`, tool, function and
tool-result passthrough with JSON-safe argument restoration, value-free audit,
branching chat-prefix cache, gateway ContextCache, inference lock, bounded
HTTP concurrency, request deadlines, hierarchical gating, validated window and
M1 caches and strict Mobert8 validation.

Deferred: secret masking (secrets stay `BLOCK`), true incremental upstream
streaming, multimodal and list content, shared vault or hardware key
management, key rotation, multi-replica sessions, OIDC or SSO, provider
failover and retries, token-accurate costs and tamper-evident audit retention.

## Evaluation contract

`eval/taxonomy.yaml` is v5.1.4 with additive runtime aliases. `eval/score.py`,
`eval/match.py`, `eval/composed.py` and `eval/actions.py` score character
offsets and report strict, exact, partial and containment span metrics, action
confusion, leak, over-block, over-mask and indeterminate rows. `route_local`
maps to masked exposure for reporting.

Evaluation loaders validate malformed rows, spans, labels, prediction sets and
score rows. Bad rows fail closed with structured `row_errors` or explicit
error records instead of crashing. `eval/composed.py` verifies gold and
prediction text digests on ID joins, reports missing or malformed prediction
files and never treats an absent detector as clean. Result artifacts were
rescored using taxonomy v5.1.4; the legacy `composed-v57-v3edge.json` retains
its v5.1.2 metadata. dev500 gold was built under the frozen v5.1.2
conventions.
