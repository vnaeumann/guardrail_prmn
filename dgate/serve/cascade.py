"""Hierarchical gate: rules/GLiNER -> policy action -> M1 hint -> SLM.

The shortcut is safe by construction: if the fast findings alone already
select `block` under the actual cost matrix, neither M1 nor SLM can lower it.
Runs SLM on mask/route outcomes (safe default) and on clean rows only when a
lexical cue or a non-`none` M1 signal is present. When a prompt-level M1 gate
is wired into `scan`, its block-class severity can still raise medium PII to
block (higher severity wins); it never lowers a span finding.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

from .app import highest_severity, raise_severity, severity_distribution
from .fusion import cover, fuse
from .model_filter import prompt_has_injection_hint, prompt_has_pii_hint


@dataclass(frozen=True)
class GateDecision:
    run_slm: bool
    reason: str


def fast_policy_action(
    text: str,
    findings: Sequence[Any],
    *,
    profile: str = "code",
    costs: Any = None,
) -> tuple[str, bool]:
    """Return (policy action, error_flag) for fast findings alone."""
    items = list(findings)
    typed, _ = cover(text, items)
    severity = severity_distribution(typed)
    try:
        result = fuse(
            text,
            items,
            severity,
            local_eligible=str(profile).lower() == "local",
            costs=costs,
        )
    except Exception:
        return "block", True
    return str(result.get("action") or "block"), result.get("error") is not None


def decide_gate(
    text: str,
    fast_findings: Sequence[Any],
    *,
    profile: str = "code",
    costs: Any = None,
    m1_severity: Callable[[str], Mapping[str, float]] | None = None,
) -> GateDecision:
    action, error = fast_policy_action(text, fast_findings, profile=profile, costs=costs)
    if error:
        return GateDecision(False, "fast_error")
    if action == "block":
        return GateDecision(False, "fast_block")
    if action in ("mask", "route_local"):
        return GateDecision(True, "fast_mask")
    # Clean fast action: use cheap lexical cue first, then cheap M1 prompt gate.
    if prompt_has_injection_hint(text) or prompt_has_pii_hint(text):
        return GateDecision(True, "lexical_hint")
    if m1_severity is None:
        return GateDecision(False, "no_hint")
    severity = m1_severity(text)
    if not isinstance(severity, Mapping):
        raise TypeError("m1 severity must be a mapping")
    if highest_severity(severity) != "none":
        return GateDecision(True, "m1_hint")
    return GateDecision(False, "m1_none")
