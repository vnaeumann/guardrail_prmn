# Governance

dgate treats policy, taxonomy, model gating and evaluation data as governed
artifacts. Changes are explicit, recorded in the repository and bounded by
fail-closed behavior. Product and compliance owners retain control over
decisions that change the product contract.

## Policy hierarchy

| Layer | Artifact | Governance role |
|---|---|---|
| Canonical types | `eval/taxonomy.yaml` (v5.1.4), `policy/canonical.py` | Closed type and alias inventory used by fusion, policy and SLM validation |
| Policy metadata | `policy/policy.yaml` | Reference description of actions, outcomes and hard rules; executable behavior lives in `policy/decision.py` |
| Cost policy | `policy/costs.yaml`, `policy/decision.py` | Expected-cost decision policy with SHA-256 verified matrix; illustrative placeholder costs per 1,000 prompts |
| Hard rules | `policy/decision.py` | `SECRET`, `INJECTION`, `UNSAFE` and `CONFIDENTIAL` hard blocks; unmaskable sensitive spans block; masked spans forbid allow; secrets never routed, masked or restored |
| Lanes | `serve/lanes.py` | Upgrade-only `CLEAN < MASK < LOCAL < BLOCK` |
| Gateway policy | `serve/gateway.py`, `.env.example`, `docs/gateway.example.json` | Auth, provider allowlists, lanes, org controls, restore, egress, audit and confirmation |
| Model gates | `serve/cascade.py`, `policy/models.yaml` | Rules first; fast block skips models; Mobert8 is hint-only by default unless `--mobert8-block` or `DGATE_MOBERT8_BLOCK=1`; SLM runs through the hierarchical gate |
| Org lists | `policy/confidential.yaml`, `DGATE_ORG_CODENAMES`, admin-managed customer/internal-host lists | Organization vocabulary and routing controls with original-offset preservation and literal-aware LOCAL routing |

`policy/costs.yaml` states that its values are illustrative placeholders for
sensitivity analysis; product and compliance owners supply the real matrix.
`policy/confidential.yaml` is configuration-only and holds names, not secrets.

## Decision rights and open decisions

Settled product policy:

- PII is masked; secrets, OTP and PIN, injection, unsafe and confidential
  classes are hard-blocked.
- The mask floor is explicit; secrets are never masked, routed or restored.
- `route_local` requires the `local` profile or an explicit local route;
  optional confirmation mode can require a confirmation header before LOCAL
  movement. The local route semantics are settled.
- Private IPs are benign by design; only public IPv4 is typed as `IP`.

Decisions reserved for product, compliance or deployment owners:

| ID | Open decision |
|---|---|
| O1 | Contract v1 additive vs contract v2 nonce |
| O3 | Commercial data set and teacher licence sign-off |
| O5 | Degraded model mode when an artifact is missing |
| O7 | Local fleet endpoints, credentials and served model names |
| O8 | Retention classification |
| O9 | DPDP timing |

These decisions are not settled silently in code. Missing configuration fails
closed until the deployment owner supplies explicit values.

## Change control

- **Fail closed is a contract.** Detector, gate, policy, cache, vault, audit
  and egress errors block. A mask or local-route decision with no maskable
  spans blocks. Malformed SLM output and unmappable quotes block.
- **Taxonomy changes are explicit.** `eval/taxonomy.yaml` is versioned;
  additive aliases are mapped through `policy/canonical.py`. Unknown detector
  labels do not become mask spans. Unknown SLM labels become generic `PII`
  masks and are not cached.
- **Policy identity is visible.** `policy/costs.yaml` carries a canonical
  SHA-256 checked at load; audit events carry `policy_fp` so decisions can be
  tied to policy identity.
- **Model artifacts are explicit.** There is no default provider host or
  model. Local model paths are overridable with `DGATE_GLINER_ONNX`,
  `DGATE_SLM_BASE`, `DGATE_SLM_ADAPTER` and `DGATE_MOBERT8_RUN`. Missing
  artifacts fail closed.
- **Archive is the rollback baseline.** `archive/` is local-only and not
  edited; fixes belong in the repository root.
- **Documentation and evidence move with code.** Results are stored in
  `results/`, benchmark scripts in `scripts/` and canonical docs in
  `docs/`.

## Data and evaluation governance

- **No sealed data.** The sealed set is not read without final candidate
  sign-off.
- **No training on evaluation sets.** Training does not use dev500, edge or
  holdout sets. dev500 is synthetic and used for error analysis; edge had no
  threshold tuning; holdout_expanded was used to add five canonical PII types,
  so it is error-analysis-exposed rather than untouched and had no training,
  rule or threshold tuning; public samples are outside checks kept outside the
  repository.
- **No retraining hidden in results.** The current results refresh did not
  retrain or quantize a model.
- **Synthetic values only.** dev500 and large160 contain fabricated values.
  Raw prediction streams and generated prompts stay out of the repository;
  compact metrics are committed in `results/`.
- **Open SLM data.** Synthetic SLM training and validation windows are
  released under `open-data/slm/` with a manifest, CC-BY-4.0 licence and
  verifier. No raw values appear in documentation.
- **Test gate.** `make test` runs `pytest -q` from the repository root; 390
  tests passed with 53 gateway tests. The local `.github/workflows/ci.yml` is
  not part of the public GitHub push; run `make test` in CI instead.

## Gateway and organization controls

- **Admin list updates.** Organization customer and internal-host lists
  support an admin list update method, keeping additions and removals in
  configured policy rather than scanner code.
- **Confirmation governance.** With `--confirm-local` / `DGATE_CONFIRM_LOCAL`
  enabled, LOCAL moves require `x-dgate-confirm: local` or
  `x-ainxt-confirm: local` and emit confirmation events into the audit stream.
- **Audit fields.** `tenant`, `lane_changed`, `values_protected`, `policy_fp`
  and confirmation events make routing, escalation and protection decisions
  reviewable without storing prompt text or raw values.
- **Display gate option.** Deployments can enable `display_gate` for origin-set
  and structural gating of restored content presentation.
- **Cost routing governance.** `decide_switch` makes warm-cache-aware provider
  stickiness decisions with optional provider cache pricing
  (`cache_read_cost`, `cache_write_cost`), keeping cost policy visible and
  auditable.

## Review and reporting

The current measured evidence is recorded in [RESULTS.md](RESULTS.md) and
[BENCHMARK.md](BENCHMARK.md). The measurement environment is recorded
in [ABOUT.md](ABOUT.md), [ACCOUNTABILITY.md](ACCOUNTABILITY.md),
[SECURITY_HARDENING.md](SECURITY_HARDENING.md) and
[SUBMISSION.md](SUBMISSION.md). Open deployment decisions should be resolved
before production use where they affect lawful basis, key custody, retention or
local fleet configuration.
