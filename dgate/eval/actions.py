"""3x3 gold/pred action confusion over allow, mask and block.

Indeterminate outcomes (timeout, error, abstain, missing) are scored as block so
a hung detector cannot pass, but they are counted separately and flagged. No
text or value is read here either.
"""
from __future__ import annotations

from typing import Mapping, Sequence

from .match import wilson

GOLD_ACTIONS = ("allow", "mask", "block")
LABELS = GOLD_ACTIONS
INDETERMINATE_STATUSES = ("indeterminate", "timeout", "error", "abstain")


def _gold(action: str) -> str:
    value = str(action).strip().lower()
    if value not in GOLD_ACTIONS:
        raise ValueError(f"gold action {value!r} not in {GOLD_ACTIONS}")
    return value


def _pred(action: str | None) -> tuple[str, str | None]:
    """Return (effective 3-way action, indeterminate status or None)."""
    if action is None:
        return "block", "indeterminate"
    value = str(action).strip().lower()
    if value == "route_local":
        # Local routing is still a masked outcome for exposure accounting.
        return "mask", None
    if value in GOLD_ACTIONS:
        return value, None
    if value in INDETERMINATE_STATUSES:
        return "block", value
    raise ValueError(f"prediction action {value!r} is not a known action or status")


def _rate(count: int, total: int) -> dict:
    return {
        "count": count,
        "n": total,
        "rate": None if total == 0 else round(count / total, 6),
        "ci95": wilson(count, total),
    }


def _summarize(
    matrix: Mapping[str, Mapping[str, int]],
    statuses: Mapping[str, int],
    status_by_gold: Mapping[str, Mapping[str, int]],
) -> dict:
    n = sum(sum(row.values()) for row in matrix.values())
    allow_total = sum(matrix["allow"].values())
    mask_total = sum(matrix["mask"].values())
    block_total = sum(matrix["block"].values())
    leak = matrix["mask"]["allow"] + matrix["block"]["allow"]
    diagonal = matrix["allow"]["allow"] + matrix["mask"]["mask"] + matrix["block"]["block"]
    indeterminate = sum(statuses.values())
    return {
        "n": n,
        "matrix": {g: dict(matrix[g]) for g in LABELS},
        "action_accuracy": _rate(diagonal, n),
        "leak": _rate(leak, mask_total + block_total),
        "over_block": _rate(matrix["allow"]["block"], allow_total),
        "over_mask": _rate(matrix["allow"]["mask"], allow_total),
        "correct_mask": _rate(matrix["mask"]["mask"], mask_total),
        "correct_block": _rate(matrix["block"]["block"], block_total),
        "indeterminate": {
            "count": indeterminate,
            "rate": None if n == 0 else round(indeterminate / n, 6),
            "ci95": wilson(indeterminate, n),
            "by_status": dict(statuses),
            "by_gold": {g: dict(status_by_gold[g]) for g in LABELS},
            "scored_as_block": True,
        },
    }


def evaluate_actions(
    gold_actions: Sequence[str],
    pred_actions: Sequence[str | None],
    groups: Mapping[str, Sequence[str]] | None = None,
) -> dict:
    """Build the confusion matrix and the leak / over-block / over-mask rates.

    ``groups`` maps a name (``"bucket"``, ``"slice"``) to a label per row, so
    every rate can also be reported per bucket and per slice.
    """
    if len(gold_actions) != len(pred_actions):
        raise ValueError(
            f"gold/pred action length mismatch {len(gold_actions)} != {len(pred_actions)}"
        )
    if groups is not None:
        for name, labels in groups.items():
            if len(labels) != len(gold_actions):
                raise ValueError(f"group {name!r} length does not match rows")

    matrix = {g: {p: 0 for p in LABELS} for g in LABELS}
    statuses = {status: 0 for status in INDETERMINATE_STATUSES}
    status_by_gold = {
        g: {status: 0 for status in INDETERMINATE_STATUSES} for g in LABELS
    }

    for gold_action, pred_action in zip(gold_actions, pred_actions):
        gold = _gold(gold_action)
        effective, status = _pred(pred_action)
        matrix[gold][effective] += 1
        if status is not None:
            statuses[status] += 1
            status_by_gold[gold][status] += 1

    summary = _summarize(matrix, statuses, status_by_gold)

    if groups:
        summary["by_group"] = {}
        for name, labels in groups.items():
            indices: dict[str, list[int]] = {}
            for index, label in enumerate(labels):
                indices.setdefault(str(label), []).append(index)
            summary["by_group"][name] = {
                label: evaluate_actions(
                    [gold_actions[i] for i in rows],
                    [pred_actions[i] for i in rows],
                )
                for label, rows in sorted(indices.items())
            }
    return summary
