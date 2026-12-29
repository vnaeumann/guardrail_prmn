"""Rule layer: deterministic detectors for restricted content.

Every finding names a type and detector from policy/labels.yaml. The rule layer
is the baseline that runs with no model loaded, and the outbound gate re-runs it
over masked text.
"""

from __future__ import annotations

from rules import confidential as confidential_rules
from rules import india, injection, secrets
from rules.types import RuleFinding

__all__ = ["RuleFinding", "detect"]

# Most specific first. A match that overlaps an accepted span is dropped, which
# is what stops PAN from claiming the middle of a GSTIN and phone from claiming
# the last ten digits of an Aadhaar. An explicit account label outranks the
# 1-in-10 Verhoeff Aadhaar shape on the same span; BOID and UAN run before the
# card and account rules that share their length.
_ORDER = (
    secrets.scan_private_key,
    secrets.scan_jwt,
    secrets.scan_db_url,
    secrets.scan_credentials,
    secrets.scan_aws,
    secrets.scan_github,
    secrets.scan_slack,
    secrets.scan_stripe,
    secrets.scan_env,
    india.scan_gstin,
    india.scan_pan,
    india.scan_ckyc,
    india.scan_boid,
    india.scan_uan,
    india.scan_passport,
    india.scan_epic,
    india.scan_driving_licence,
    india.scan_vid,
    india.scan_account,
    india.scan_aadhaar,
    india.scan_card,
    india.scan_ifsc,
    india.scan_upi,
    india.scan_email,
    india.scan_phone,
    injection.scan,
)


def detect(text: str, terms: tuple[str, ...] | None = None) -> list[RuleFinding]:
    if terms is None:
        terms = confidential_rules.load_terms()
    # Filter noisy hits before overlap resolution so a finding that will be
    # discarded (e.g. a placeholder SECRET) can never suppress a real PAN or
    # injection finding underneath it.
    from serve.rule_filter import filter_rule_findings

    accepted: list[RuleFinding] = []
    block_types = frozenset({"INJECTION", "UNSAFE", "CONFIDENTIAL"})
    for scanner in (*_ORDER, lambda t: confidential_rules.scan(t, terms)):
        raw = scanner(text)
        findings = []
        for finding in raw:
            # Keep the raw span so the gateway's later filter_rule_findings
            # pass adjusts it exactly once; only discard findings it drops.
            if filter_rule_findings(text, [finding]):
                findings.append(finding)
        for finding in findings:
            if finding.type in block_types:
                accepted.append(finding)
                continue
            if any(
                other.type not in block_types
                and finding.start < other.end
                and other.start < finding.end
                for other in accepted
            ):
                continue
            accepted.append(finding)
    return sorted(accepted, key=lambda f: (f.start, f.end))
