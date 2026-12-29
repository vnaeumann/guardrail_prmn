"""Shared rule-layer types. Separate module so detectors and the resolver can
import each other without a cycle."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RuleFinding:
    type: str
    start: int
    end: int
    detector: str
    score: float = 1.0
