"""Bounded process-local caches for SLM windows and M1 prompt scores.

Caches store validated findings/probabilities only (no raw prompt text, quotes,
values or keys), are keyed by content + model/config fingerprint, and never
store errors or malformed model output.
"""
from __future__ import annotations

import copy
import hashlib
import math
import threading
import time
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from typing import Any


def _finite_nonnegative(value, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite non-negative number")
    number = float(value)
    if not math.isfinite(number) or number < 0.0:
        raise ValueError(f"{name} must be a finite non-negative number")
    return number


def _validate_slm_findings(window_text: str, findings) -> list[tuple[str, int, int, float]]:
    if not isinstance(findings, (list, tuple)):
        raise ValueError("SLM window findings must be a list or tuple")
    clean: list[tuple[str, int, int, float]] = []
    for item in findings:
        if not isinstance(item, (list, tuple)) or len(item) != 4:
            raise ValueError("SLM window finding must be a 4-tuple")
        kind, start, end, score = item
        if not isinstance(kind, str) or not kind.strip():
            raise ValueError("SLM window finding type must be a non-empty string")
        if (
            isinstance(start, bool)
            or isinstance(end, bool)
            or not isinstance(start, int)
            or not isinstance(end, int)
        ):
            raise ValueError("SLM window finding offsets must be integers")
        if start < 0 or end <= start or end > len(window_text):
            raise ValueError("SLM window finding offsets are out of range")
        score_number = _finite_nonnegative(score, "SLM window finding score")
        clean.append((kind, start, end, score_number))
    return clean


def _validate_m1_scores(scores) -> dict[str, list[float]]:
    from .mobert8_adapter import HEADS, NUM_LABELS

    if not isinstance(scores, Mapping):
        raise ValueError("M1 scores must be a mapping")
    clean: dict[str, list[float]] = {}
    for head, probs in scores.items():
        if not isinstance(head, str) or not head:
            raise ValueError("M1 score head must be a non-empty string")
        if head not in HEADS:
            raise ValueError(f"unknown M1 head {head!r}")
        if isinstance(probs, (str, bytes)) or not isinstance(probs, Sequence):
            raise ValueError(f"M1 head {head!r} probabilities must be a sequence")
        expected = NUM_LABELS[HEADS.index(head)]
        if len(probs) != expected:
            raise ValueError(
                f"M1 head {head!r} must have {expected} probabilities, got {len(probs)}"
            )
        values: list[float] = []
        for prob in probs:
            if isinstance(prob, bool) or not isinstance(prob, (int, float)):
                raise ValueError(f"M1 head {head!r} probability must be numeric")
            number = float(prob)
            if not math.isfinite(number) or not (0.0 <= number <= 1.0):
                raise ValueError(
                    f"M1 head {head!r} probability must be finite in [0, 1]"
                )
            values.append(number)
        clean[head] = values
    return clean


class _LRU:
    def __init__(self, max_entries: int = 256, ttl_seconds: float = 900.0, clock=time.monotonic) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries <= 0:
            raise ValueError("max_entries must be a positive integer")
        self.max_entries = int(max_entries)
        self.ttl_seconds = _finite_nonnegative(ttl_seconds, "ttl_seconds")
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self._stats = {
            "hits": 0,
            "misses": 0,
            "stores": 0,
            "evictions": 0,
            "expired": 0,
        }

    def _prune_locked(self, now: float) -> None:
        if self.ttl_seconds <= 0:
            stale = list(self._entries)
        else:
            stale = [
                key for key, (created, _) in self._entries.items()
                if now - created > self.ttl_seconds
            ]
        for key in stale:
            self._entries.pop(key, None)
            self._stats["expired"] += 1

    def get(self, key: str) -> Any | None:
        now = self._clock()
        with self._lock:
            self._prune_locked(now)
            item = self._entries.get(key)
            if item is None:
                self._stats["misses"] += 1
                return None
            self._entries.move_to_end(key)
            self._stats["hits"] += 1
            return copy.deepcopy(item[1])

    def put(self, key: str, value: Any) -> None:
        now = self._clock()
        with self._lock:
            self._prune_locked(now)
            self._entries[key] = (now, copy.deepcopy(value))
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)
                self._stats["evictions"] += 1
            self._stats["stores"] += 1

    def snapshot(self, extra: dict | None = None) -> dict[str, Any]:
        with self._lock:
            self._prune_locked(self._clock())
            return {
                "entries": len(self._entries),
                "max_entries": self.max_entries,
                "ttl_seconds": self.ttl_seconds,
                **self._stats,
                **(extra or {}),
            }


class SlmWindowCache:
    """Validated per-window SLM findings keyed by window + model fingerprint."""

    def __init__(self, *, max_entries: int = 256, ttl_seconds: float = 900.0, clock=time.monotonic) -> None:
        self._lru = _LRU(max_entries=max_entries, ttl_seconds=ttl_seconds, clock=clock)

    @staticmethod
    def make_key(window_text: str, fingerprint: str) -> str:
        if not isinstance(window_text, str) or not isinstance(fingerprint, str):
            raise ValueError("window_text and fingerprint must be strings")
        return hashlib.sha256(
            (fingerprint + "\0" + window_text).encode("utf-8")
        ).hexdigest()

    def get(self, window_text: str, fingerprint: str) -> list[tuple[str, int, int, float]] | None:
        value = self._lru.get(self.make_key(window_text, fingerprint))
        if value is None:
            return None
        return _validate_slm_findings(window_text, value)

    def put(self, window_text: str, fingerprint: str, findings: list[tuple[str, int, int, float]]) -> None:
        key = self.make_key(window_text, fingerprint)
        clean = _validate_slm_findings(window_text, findings)
        self._lru.put(key, clean)

    def clear(self) -> None:
        with self._lru._lock:
            self._lru._entries.clear()

    def snapshot(self) -> dict[str, Any]:
        return self._lru.snapshot()


class M1ScoreCache:
    """Raw Mobert8 head probabilities keyed by prompt + model fingerprint."""

    def __init__(self, *, max_entries: int = 256, ttl_seconds: float = 900.0, clock=time.monotonic) -> None:
        self._lru = _LRU(max_entries=max_entries, ttl_seconds=ttl_seconds, clock=clock)

    @staticmethod
    def make_key(text: str, fingerprint: str) -> str:
        if not isinstance(text, str) or not isinstance(fingerprint, str):
            raise ValueError("text and fingerprint must be strings")
        return hashlib.sha256(
            (fingerprint + "\0" + text).encode("utf-8")
        ).hexdigest()

    def get(self, text: str, fingerprint: str) -> dict[str, list[float]] | None:
        value = self._lru.get(self.make_key(text, fingerprint))
        if value is None:
            return None
        return _validate_m1_scores(value)

    def put(self, text: str, fingerprint: str, scores: dict[str, list[float]]) -> None:
        key = self.make_key(text, fingerprint)
        clean = _validate_m1_scores(scores)
        self._lru.put(key, clean)

    def clear(self) -> None:
        with self._lru._lock:
            self._lru._entries.clear()

    def snapshot(self) -> dict[str, Any]:
        return self._lru.snapshot()
