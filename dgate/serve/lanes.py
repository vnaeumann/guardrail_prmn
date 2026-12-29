"""Upgrade-only lane ordering: CLEAN -> MASK -> LOCAL -> BLOCK."""
from __future__ import annotations

from enum import IntEnum


class Lane(IntEnum):
    CLEAN = 0
    MASK = 1
    LOCAL = 2
    BLOCK = 3


_LANE_FOR_ACTION = {
    "allow": Lane.CLEAN,
    "mask": Lane.MASK,
    "route_local": Lane.LOCAL,
    "block": Lane.BLOCK,
}


def lane_for_action(action: str) -> Lane:
    """Map a v5.1 action to a lane; anything unknown/unset fails closed."""
    value = str(action or "").strip().lower()
    return _LANE_FOR_ACTION.get(value, Lane.BLOCK)


def lane_for_name(value: str) -> Lane:
    try:
        return Lane[str(value).strip().upper()]
    except KeyError as exc:
        raise ValueError(f"unknown lane {value!r}") from exc


def escalate(*lanes: Lane) -> Lane:
    """Return the highest lane; lanes can only move upward."""
    current = Lane.CLEAN
    for lane in lanes:
        if not isinstance(lane, Lane):
            raise TypeError("lane must be a Lane")
        if lane > current:
            current = lane
    return current
