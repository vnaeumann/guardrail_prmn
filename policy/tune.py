"""Joint grid search for the allow/route/block risk thresholds.

The runtime decision is ``decision.decide``; this module finds an operating
point for a thresholded route gate. The risk score is ``P(o >= low)``, so the
three thresholds form a monotone ladder:

    allow        risk <= tau_allow
    route_local  risk <= tau_route and local-eligible
    mask         risk <= tau_block
    block        otherwise

Leak counts an allowed row whose true outcome is not ``none``. Route is local
containment, not egress, so it is counted by the route-share limit instead.
``local_eligible`` is the caller's route gate: set it false for secret rows so
the search never routes them.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from itertools import product

import numpy as np

from .decision import OUTCOMES, as_cost_matrix

DEFAULT_GRID = {
    "tau_allow": (0.02, 0.05, 0.10, 0.15, 0.20, 0.30),
    "tau_route": (0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80),
    "tau_block": (0.50, 0.60, 0.70, 0.80, 0.90, 0.95),
}


class NoFeasibleThresholds(ValueError):
    """No grid point met the leak, false-block and route-share limits."""


@dataclass(frozen=True)
class TuneResult:
    tau_allow: float
    tau_route: float
    tau_block: float
    expected_cost_per_1000: float
    leak: float
    false_block: float
    route_share: float


def tune(
    probabilities,
    outcomes,
    costs,
    *,
    benign,
    local_eligible=None,
    leak_max: float = 0.01,
    false_block_max: float = 0.02,
    route_share_max: float = 0.20,
    grid: Mapping[str, Sequence[float]] | None = None,
) -> TuneResult:
    matrix = as_cost_matrix(costs)
    probs = _as_probabilities(probabilities)
    truth = _as_outcomes(outcomes, probs.shape[0])
    benign_rows = _as_mask(benign, probs.shape[0], "benign")
    # Tuning explores the route capacity; the runtime decide() gate defaults
    # to false, so eligibility must be passed explicitly there.
    local_rows = (
        np.ones(probs.shape[0], dtype=bool)
        if local_eligible is None
        else _as_mask(local_eligible, probs.shape[0], "local_eligible")
    )
    for name, value in (
        ("leak_max", leak_max),
        ("false_block_max", false_block_max),
        ("route_share_max", route_share_max),
    ):
        if not 0.0 <= value <= 1.0:
            raise ValueError(f"{name} must be in [0, 1]")

    thresholds = _grid(grid)
    none_index = OUTCOMES.index("none")
    risk = 1.0 - probs[:, none_index]
    action_cost = np.asarray(matrix.costs, dtype=np.float64)
    allow_index = matrix.actions.index("allow")
    mask_index = matrix.actions.index("mask")
    route_index = matrix.actions.index("route_local")
    block_index = matrix.actions.index("block")

    best: TuneResult | None = None
    for tau_allow, tau_route, tau_block in product(*thresholds):
        if not tau_allow <= tau_route <= tau_block:
            continue
        action = np.full(probs.shape[0], block_index, dtype=np.int64)
        action[risk <= tau_block] = mask_index
        action[(risk <= tau_route) & local_rows] = route_index
        action[risk <= tau_allow] = allow_index

        leak = float(np.mean((action == allow_index) & (truth != none_index)))
        false_block = float(np.mean((action == block_index) & benign_rows))
        route_share = float(np.mean(action == route_index))
        if (
            leak > leak_max
            or false_block > false_block_max
            or route_share > route_share_max
        ):
            continue

        expected = float(np.mean(action_cost[action, truth]) * 1000.0)
        if best is None or expected < best.expected_cost_per_1000 - 1e-12:
            best = TuneResult(
                tau_allow=tau_allow,
                tau_route=tau_route,
                tau_block=tau_block,
                expected_cost_per_1000=expected,
                leak=leak,
                false_block=false_block,
                route_share=route_share,
            )

    if best is None:
        raise NoFeasibleThresholds(
            "no threshold grid point met the leak, false-block and route-share limits"
        )
    return best


def _grid(grid: Mapping[str, Sequence[float]] | None):
    source = DEFAULT_GRID if grid is None else grid
    values = []
    for name in ("tau_allow", "tau_route", "tau_block"):
        try:
            column = tuple(float(value) for value in source[name])
        except KeyError:
            raise ValueError(f"grid is missing {name}") from None
        if not column or any(not 0.0 <= value <= 1.0 for value in column):
            raise ValueError(f"{name} must be a non-empty list in [0, 1]")
        values.append(column)
    return values


def _as_probabilities(values) -> np.ndarray:
    probs = np.asarray(values, dtype=np.float64)
    if probs.ndim != 2 or probs.shape[1] != len(OUTCOMES):
        raise ValueError(f"probabilities must be an (n, {len(OUTCOMES)}) array")
    if probs.shape[0] == 0:
        raise ValueError("probabilities must not be empty")
    if not np.isfinite(probs).all() or (probs < 0).any():
        raise ValueError("probabilities must be finite and non-negative")
    if not np.allclose(probs.sum(axis=1), 1.0, atol=1e-6):
        raise ValueError("each probability row must sum to 1")
    return probs


def _as_outcomes(values, n_rows: int) -> np.ndarray:
    outcomes = np.asarray(values)
    if outcomes.ndim != 1 or outcomes.shape[0] != n_rows:
        raise ValueError("outcomes must be 1-D with one entry per row")
    indices = []
    for value in outcomes.tolist():
        try:
            indices.append(OUTCOMES.index(str(value).lower()))
        except ValueError:
            raise ValueError(f"unknown outcome {value!r}") from None
    return np.asarray(indices, dtype=np.int64)


def _as_mask(values, n_rows: int, name: str) -> np.ndarray:
    mask = np.asarray(values)
    if mask.shape != (n_rows,):
        raise ValueError(f"{name} must be a boolean array with one entry per row")
    return mask.astype(bool)
