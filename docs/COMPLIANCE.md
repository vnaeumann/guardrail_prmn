# Compliance

dgate provides technical privacy and security controls that deployments can use
as part of their compliance program. This document describes the controls and
their limits; it is not a certification, legal opinion or substitute for
deployment-specific obligations such as lawful basis, notice, retention
classification and DPDP timing.

## Data minimization and masking

- **PII is masked before egress.** Canonical PII spans are replaced with stable
  `<TYPE_N>` tags. Raw PII never reaches the upstream provider in the normal
  flow; egress verification blocks if a raw vault value appears in the
  outbound payload.
- **Secrets are blocked, never masked.** `SECRET`, OTP and PIN findings,
  `INJECTION`, `UNSAFE` and `CONFIDENTIAL` findings are hard blocks that do not
  depend on the cost matrix. Secrets are never routed, masked or restored.
- **Private IPs are benign by design.** RFC1918, loopback, link-local, CGNAT,
  documentation and multicast ranges are not typed as `IP`; public IPv4
  addresses can be masked as `IP`.
- **Author and partial views.** The authenticated author receives exact
  restored values; other views receive conservative partials such as
  `a***@b.co`, `***<last2>` or `<TYPE>`. Unknown or unminted tags fail closed.
- **Input minimization.** Strict request allowlists reject unknown top-level or
  message keys and non-string content instead of forwarding them unscanned.

## Purpose limitation and routing

- **No default provider.** There is no default upstream host or model.
  Configuration must be explicit, and missing providers, models or credentials
  fail closed.
- **Host allowlists.** Cloud and local providers are constrained by
  `DGATE_ALLOWED_CLOUD_HOSTS` and `DGATE_ALLOWED_LOCAL_HOSTS`. Redirects are
  disabled.
- **Lane policy.** Decisions map to upgrade-only `CLEAN < MASK < LOCAL < BLOCK`
  lanes. `BLOCK` never calls a provider. Signals can only escalate.
- **Optional confirmation before LOCAL.** With `--confirm-local` /
  `DGATE_CONFIRM_LOCAL`, LOCAL moves require `x-dgate-confirm: local` or
  `x-ainxt-confirm: local`; unconfirmed LOCAL moves do not proceed to a local
  provider. Without that mode, LOCAL routing follows configured policy.
- **Organization controls.** Organization codenames, customers and internal
  hosts (`DGATE_ORG_CODENAMES`, `DGATE_ORG_CUSTOMERS`, `DGATE_ORG_HOSTS`,
  `DGATE_ORG_ACTION`) are managed lists. Literal-aware LOCAL routing applies
  codenames/customers; listed internal hosts are always masked. Lists can be
  updated through `Gateway.update_org_lists`.

## Access control and confidentiality

- **Authentication.** Gateway bearer tokens map to principals; token
  comparisons are byte-safe and constant-time. Author restore is scoped to
  principal and `X-DGATE-Chat`.
- **Chat-scoped vault.** Values are encrypted with AES-256-GCM under
  `DGATE_VAULT_KEY`. The chat ID, tag and kind are bound as AAD. Vault metadata
  is authenticated with a version 2 HMAC. Persistence is atomic, mode `0600`,
  with `O_NOFOLLOW` and `O_EXCL` temporary files.
- **Vault limits.** Limits are 256 chats, a 3600 second TTL, 4096 characters
  per value and 4096 entries per chat. Exceeding a limit fails closed.
- **Strict configuration.** Environment and JSON parsing reject malformed
  booleans, non-finite costs, invalid principals, unknown providers and
  malformed keys. Invalid configuration fails startup.

## Integrity and auditability

- **Value-free audit.** JSONL records are append-only and mode `0600`, and
  contain only opaque IDs, actions, lanes, finding types, provider metadata,
  cache counts, status, error class and duration. Records include `tenant`,
  `lane_changed`, `values_protected`, `policy_fp` and confirmation events.
  Forbidden keys, cycles and non-JSON values are rejected. Audit write errors
  block forwarding.
- **Policy accountability.** Audit records carry `policy_fp`; policy decisions
  return the verified cost-matrix SHA-256. `policy/costs.yaml` is loaded only
  after its canonical hash matches.
- **Signed outbound requests.** Outbound requests are HMAC-signed over the
  canonical masked-payload hash, chat, sequence, lane and committed-history
  digest, verified before transport, and the history digest advances only after
  a successful upstream response.
- **Egress verification.** A token-aware raw-value leak check covers the
  serialised payload, every outbound text field and a combined cross-field
  view. Outbound re-scan is enabled by default and blocks on findings or
  errors.
- **Fail-closed controls.** Detector, gate, policy, cache, vault, audit and
  egress errors block. Malformed SLM output and unmappable quotes block.

## Data governance and evaluation

- **Synthetic benchmark data.** dev500 and large160 are synthetic and contain
  fabricated values. Raw large160 prompts stay under gitignored
  `data/generated/`; only compact metrics are committed.
- **No sealed data.** No sealed data is read, and no model was retrained or
  quantized for the current measured refresh.
- **No external training or threshold tuning.** edge had no training or
  threshold tuning. holdout_expanded was used for error analysis to add five
  canonical PII types, so it is error-analysis-exposed rather than untouched;
  no training, rules or thresholds were tuned on it. Public smoke samples were
  used only as an outside check and kept outside the repository.
- **Open data licence.** Synthetic SLM training and validation windows are
  released under `open-data/slm/` with a manifest, CC-BY-4.0 licence and
  verifier. No raw values appear in documentation or manifests.
- **Retention ownership.** Vault TTL and per-chat bounds are built in. Audit
  retention classification and retention duration are deployment-owned and
  tracked as an open governance decision.

## Technical control summary

| Property | dgate control |
|---|---|
| PII confidentiality | Stable tags, AES-256-GCM vault, AAD binding, author/partial restore, egress leak check and re-scan |
| Secret handling | Hard block for `SECRET`, OTP and PIN; no masking, routing or restoration |
| Access control | Bearer principals, chat scoping, strict request allowlists, host allowlists |
| Auditability | Value-free JSONL audit with `policy_fp`, `tenant`, `lane_changed`, `values_protected` and confirmation events |
| Routing governance | Upgrade-only lanes, opt-in LOCAL confirmation, org codename and internal-host controls, literal-aware LOCAL routing |
| Integrity | Cost-matrix SHA-256 verification, vault metadata HMAC, signed outbound requests and committed-history checks |
| Error behavior | Fail closed on detector, gate, policy, cache, vault, audit and egress errors |

## Deployment responsibilities

Deployments should:

1. Provision `DGATE_VAULT_KEY` locally with mode `0600` on `.env` and keep
   provider credentials and audit logs on the deployment host.
2. Define principal-to-user mapping, tenant identifiers, organization codenames
   and allowed hosts explicitly.
3. Decide audit retention duration and classification (open governance decision
   O8) and DPDP timing (open decision O9).
4. Terminate transport security appropriately and restrict network access to
   the gateway and local providers.
5. Review the current release scope: secrets stay blocked; SSE is buffered;
   multimodal/list content is rejected; shared vault or hardware key
   management, key rotation, multi-replica sessions, OIDC/SSO, provider
   failover/retries, token-accurate cost accounting and tamper-evident audit
   retention are not part of this release.
