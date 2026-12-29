"""Cost-sensitive guardrail decision policy.

For each prompt the policy estimates a residual severity distribution
``P(o | x)`` over the five outcomes and picks the action with the lowest
expected cost::

    E[C(a)] = sum_o P(o | x) C(a, o)
    a* = argmin_a E[C(a)]

Masking is a per-span decision and composes with ``route_local``: a routed
prompt still returns its ``masked_spans``. ``ask`` (consent) and ``escalate``
(human review) are separate states and are deliberately not rows here.

Hard rules that override the argmin:

* a live secret is never routed, masked or allowed: it blocks;
* a sensitive span that cannot be masked blocks the prompt;
* a prompt with masked spans cannot be allowed unmasked.

The cost matrix is loaded from ``costs.yaml``. Its canonical SHA-256 is
checked at load and returned with every decision.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from numbers import Real
from pathlib import Path
from typing import Any

import yaml

from policy.canonical import (
    ALIASES,
    BLOCK_TYPES,
    MASKABLE,
    canonical_type,
    is_pii as _canonical_is_pii,
    is_secret as _canonical_is_secret,
)

ACTIONS = ("allow", "mask", "route_local", "block")
OUTCOMES = ("none", "low", "medium", "high", "critical")

# route_local implies masking has already run and adds local containment, so
# it ranks above mask. Block remains the strongest action. Used only to break
# exact expected-cost ties.
ACTION_SAFETY = {"allow": 0, "mask": 1, "route_local": 2, "block": 3}

_PII_CANONICAL = MASKABLE - {"SECRET"}
PII_TYPES = frozenset(
    _PII_CANONICAL
    | {name for name, target in ALIASES.items() if target in _PII_CANONICAL}
)
SECRET_TYPES = frozenset(
    {"SECRET"}
    | {name for name, target in ALIASES.items() if target == "SECRET"}
)


class IncoherentCostMatrix(ValueError):
    """The matrix, its hash or the winning action is not coherent."""


@dataclass(frozen=True)
class CostMatrix:
    actions: tuple[str, ...]
    outcomes: tuple[str, ...]
    costs: tuple[tuple[float, ...], ...]
    matrix_version: str
    sha256: str

    def expected_costs(self, probabilities: Sequence[float]) -> dict[str, float]:
        """Expected cost per 1,000 prompts under a categorical distribution."""
        p = _probabilities(probabilities, self.outcomes)
        return {
            action: math.fsum(prob * cost for prob, cost in zip(p, row))
            for action, row in zip(self.actions, self.costs)
        }


def matrix_sha256(
    matrix_version: str,
    actions: Sequence[str],
    outcomes: Sequence[str],
    costs: Sequence[Sequence[float]],
) -> str:
    payload = {
        "matrix_version": str(matrix_version),
        "actions": list(actions),
        "outcomes": list(outcomes),
        "costs": [list(row) for row in costs],
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def build_matrix(
    costs: Mapping[str, Sequence[float]], *, matrix_version: str = "test"
) -> CostMatrix:
    data = {
        "matrix_version": matrix_version,
        "actions": list(ACTIONS),
        "outcomes": list(OUTCOMES),
        "costs": costs,
    }
    return _from_mapping(data, check_hash=False)


def load_costs(path: str | Path | None = None) -> CostMatrix:
    source = Path(path) if path is not None else Path(__file__).with_name("costs.yaml")
    with source.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    return _from_mapping(data, check_hash=True)


def as_cost_matrix(costs: CostMatrix | Mapping[str, Any] | str | Path) -> CostMatrix:
    if isinstance(costs, CostMatrix):
        return costs
    if isinstance(costs, Mapping):
        return _from_mapping(costs, check_hash=False)
    if isinstance(costs, (str, Path)):
        return load_costs(costs)
    raise TypeError("costs must be a CostMatrix, a mapping or a YAML path")


def decide(
    findings: Sequence[Any] | None,
    context: Mapping[str, Any] | None,
    costs: CostMatrix | Mapping[str, Any] | str | Path,
) -> dict[str, Any]:
    """Return the constrained cost-minimising action for one prompt.

    ``findings`` are per-span mappings or objects with ``type``, ``severity``
    and ``confidence`` fields (``start``/``end`` are optional). ``context``
    carries ``severity_distribution`` (a categorical mapping or a five-value
    sequence summing to 1) and ``local_eligible`` (defaults to false: routing
    needs an explicit gate). Expected costs use the matrix's per-1,000-prompt
    units.
    """
    matrix = as_cost_matrix(costs)
    ctx = dict(context or {})
    items = list(findings or [])
    probabilities = _severity_distribution(ctx, items)
    expected = matrix.expected_costs(probabilities)

    # Every maskable PII/secret span is masked; confidence is recorded, not
    # used to skip masking, because a missed leak costs more than a mask here.
    masked = [
        finding
        for finding in items
        if _is_sensitive(finding) and _is_maskable(finding)
    ]
    has_secret = any(_is_secret(finding) for finding in items)
    hard_block_type = any(
        canonical_type(_field(finding, "type", "")) in BLOCK_TYPES for finding in items
    )
    unmaskable = any(
        _is_sensitive(finding) and not _is_maskable(finding) for finding in items
    )

    if unmaskable or hard_block_type or has_secret:
        # Block-class findings and live secrets are hard blocks regardless of
        # the cost matrix; a secret is never masked or routed.
        allowed = ["block"]
    else:
        allowed = list(matrix.actions)
        if masked:
            allowed = [action for action in allowed if action != "allow"]
        else:
            allowed = [action for action in allowed if action != "mask"]
        if not ctx.get("local_eligible", False):
            allowed = [action for action in allowed if action != "route_local"]

    if not allowed:
        raise IncoherentCostMatrix("no action left after the hard rules")

    best_cost = min(expected[action] for action in allowed)
    winner = max(
        (action for action in allowed if expected[action] <= best_cost + 1e-9),
        key=ACTION_SAFETY.__getitem__,
    )
    dominated_by = [
        action
        for action in allowed
        if action != winner and _dominates(matrix, action, winner)
    ]
    if dominated_by:
        raise IncoherentCostMatrix(
            f"dominated action {winner!r} won; dominated by {sorted(dominated_by)}"
        )

    return {
        "action": winner,
        "masked_spans": (
            [_span_record(finding) for finding in masked]
            if winner in ("mask", "route_local")
            else []
        ),
        "route": winner == "route_local",
        "expected_costs": expected,
        "matrix_sha256": matrix.sha256,
    }


def _from_mapping(data: Mapping[str, Any], *, check_hash: bool) -> CostMatrix:
    if not isinstance(data, Mapping):
        raise IncoherentCostMatrix("cost matrix must be a mapping")
    try:
        version = str(data["matrix_version"])
        actions = tuple(data["actions"])
        outcomes = tuple(data["outcomes"])
        raw_costs = data["costs"]
    except (KeyError, TypeError) as exc:
        raise IncoherentCostMatrix(f"invalid cost matrix field: {exc}") from None

    if not version:
        raise IncoherentCostMatrix("matrix_version must not be empty")
    if actions != ACTIONS:
        raise IncoherentCostMatrix(f"actions must be {ACTIONS}, got {actions}")
    if outcomes != OUTCOMES:
        raise IncoherentCostMatrix(f"outcomes must be {OUTCOMES}, got {outcomes}")
    if not isinstance(raw_costs, Mapping) or set(raw_costs) != set(ACTIONS):
        raise IncoherentCostMatrix(f"costs must have exactly the actions {ACTIONS}")

    rows: list[tuple[float, ...]] = []
    for action in ACTIONS:
        raw_row = raw_costs[action]
        if not isinstance(raw_row, (list, tuple)):
            raise IncoherentCostMatrix(
                f"cost row {action!r} must be a list or tuple"
            )
        values: list[float] = []
        for value in raw_row:
            if isinstance(value, bool) or not isinstance(value, Real):
                raise IncoherentCostMatrix(f"cost row {action!r} is not numeric")
            number = float(value)
            if not math.isfinite(number) or number < 0:
                raise IncoherentCostMatrix(
                    f"cost row {action!r} must be finite and non-negative"
                )
            values.append(number)
        row = tuple(values)
        if len(row) != len(OUTCOMES):
            raise IncoherentCostMatrix(
                f"cost row {action!r} has {len(row)} values, expected {len(OUTCOMES)}"
            )
        rows.append(row)

    digest = matrix_sha256(version, actions, outcomes, rows)
    if check_hash and data.get("sha256") != digest:
        raise IncoherentCostMatrix("costs.yaml sha256 does not match its contents")
    return CostMatrix(actions, outcomes, tuple(rows), version, digest)


def _probabilities(values: Sequence[float], outcomes: Sequence[str]) -> tuple[float, ...]:
    if isinstance(values, (str, bytes)):
        raise ValueError("severity probabilities must be numeric")
    try:
        raw = list(values)
    except TypeError:
        raise ValueError("severity probabilities must be numeric") from None
    probabilities: list[float] = []
    for value in raw:
        if isinstance(value, bool) or not isinstance(value, Real):
            raise ValueError("severity probabilities must be numeric")
        number = float(value)
        if not math.isfinite(number) or number < 0:
            raise ValueError("severity probabilities must be finite and non-negative")
        probabilities.append(number)
    if len(probabilities) != len(outcomes):
        raise ValueError(
            f"severity distribution has {len(probabilities)} values, expected {len(outcomes)}"
        )
    total = math.fsum(probabilities)
    if abs(total - 1.0) > 1e-6:
        raise ValueError(f"severity probabilities must sum to 1, got {total:.6f}")
    return tuple(value / total for value in probabilities)


def _severity_distribution(
    context: Mapping[str, Any], findings: Sequence[Any]
) -> tuple[float, ...]:
    raw = context.get("severity_distribution")
    if raw is None:
        index = 0
        for finding in findings:
            index = max(index, _severity_index(_field(finding, "severity", "none")))
            index = max(index, _type_floor_index(finding))
        probabilities = [0.0] * len(OUTCOMES)
        probabilities[index] = 1.0
        return tuple(probabilities)
    if isinstance(raw, Mapping):
        values = [raw.get(outcome, 0.0) for outcome in OUTCOMES]
    else:
        values = list(raw)
    return _probabilities(values, OUTCOMES)


def _type_floor_index(finding: Any) -> int:
    kind_field = str(_field(finding, "kind", "") or "").lower()
    type_name = _field(finding, "type", "")
    canonical = canonical_type(type_name)
    if canonical in BLOCK_TYPES:
        return OUTCOMES.index("critical")
    if canonical == "SECRET" or kind_field == "secret":
        return OUTCOMES.index("high")
    if canonical in MASKABLE or kind_field == "pii":
        return OUTCOMES.index("medium")
    return 0


def _severity_index(value: Any) -> int:
    try:
        return OUTCOMES.index(str(value).lower())
    except ValueError:
        raise ValueError(f"unknown severity {value!r}") from None


def _dominates(matrix: CostMatrix, better: str, worse: str) -> bool:
    better_row = matrix.costs[matrix.actions.index(better)]
    worse_row = matrix.costs[matrix.actions.index(worse)]
    strict = False
    for lhs, rhs in zip(better_row, worse_row):
        if lhs > rhs + 1e-12:
            return False
        if lhs < rhs - 1e-12:
            strict = True
    return strict


def _is_secret(finding: Any) -> bool:
    if str(_field(finding, "kind", "") or "").lower() == "secret":
        return True
    return _canonical_is_secret(_field(finding, "type", ""))


def _is_pii(finding: Any) -> bool:
    if str(_field(finding, "kind", "") or "").lower() == "pii":
        return True
    return _canonical_is_pii(_field(finding, "type", ""))


def _is_sensitive(finding: Any) -> bool:
    return _is_secret(finding) or _is_pii(finding)


def _is_maskable(finding: Any) -> bool:
    return bool(_field(finding, "maskable", True))


def _field(finding: Any, key: str, default: Any = None) -> Any:
    if isinstance(finding, Mapping):
        return finding.get(key, default)
    return getattr(finding, key, default)


def _span_record(finding: Any) -> dict[str, Any]:
    """Return a decision-record span without any raw value or quote."""
    record: dict[str, Any] = {
        "type": str(_field(finding, "type", "UNKNOWN")),
        "severity": str(_field(finding, "severity", "none")).lower(),
        "confidence": float(_field(finding, "confidence", 1.0)),
    }
    for key in ("start", "end"):
        value = _field(finding, key)
        if value is not None:
            record[key] = int(value)
    return record
