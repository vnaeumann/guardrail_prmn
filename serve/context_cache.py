"""Approved-context prefix cache for incremental developer conversations.

Once a context has been approved (action ``allow``), the next prompt that
starts with the exact same context only scans the newly appended suffix plus a
bounded overlap tail. The cached prefix bytes are never sent to detectors or
rewritten; the tail exists only to catch findings that straddle the boundary
(e.g. ``DB_PASSWORD=`` at the end of the approved prefix + a value in the new
suffix).

Safety properties:
- Content-addressed: SHA-256 of the exact prefix (UTF-8 bytes) + length; a
  mutated/rewritten prefix is a cache miss and gets a full scan.
- Only ``allow`` results with no error are stored. Masked/blocked/error rows
  are never approved.
- Version, profile, cost-matrix hash and engine fingerprint are part of the
  lookup key; cache entries expire by TTL and are bounded LRU. Callers pass an
  engine_fingerprint covering active detectors/models/gate thresholds; a
  mismatch bypasses the cache.
- Exact repeat returns the allow decision with no detector calls.
- Boundary findings and findings in the overlap tail are kept and mapped back
  to full text offsets (suffix context can make a tail span real).
- The rules detector is re-run over the full text on a prefix hit so open-ended
  or long-context rules (e.g. PEM header + delayed body) cannot be missed when
  their start lies before the overlap window.
- Gate presence/callable identity is part of the key so a scan with a gate never
  reuses an entry approved without it (and vice versa).
- Fail closed: any detector error or malformed/invalid severity from the delta
  scan returns a block and is not cached.

The API is additive: ``serve.app.scan(..., context_cache=ContextCache(engine_fingerprint=fp))``
or ``make_server(..., context_cache=...)``. An explicit engine fingerprint is
required so a cache cannot be reused across detector/gate revisions.
"""
from __future__ import annotations

import hashlib
import math
import threading
import time
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .app import (
    DetectorSet,
    _blocked,
    _collect_findings,
    _validate_findings,
    _valid_unicode,
    fast_findings_block,
    highest_severity,
    prompt_gate_severity,
    severity_distribution,
)
from .fusion import cover, fuse

CACHE_VERSION = "v5.1-context-cache-2"
MIN_OVERLAP_CHARS = 128
_DEFAULT_COSTS = Path(__file__).resolve().parents[1] / "policy" / "costs.yaml"


def _costs_sha(costs: Any) -> str | None:
    try:
        from policy.decision import as_cost_matrix

        source = _DEFAULT_COSTS if costs is None else costs
        return as_cost_matrix(source).sha256
    except Exception:
        return None


def _prefix_sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class CacheEntry:
    prefix_hash: str
    prefix_chars: int
    tail: str
    profile: str
    costs_sha: str
    created: float
    engine_fingerprint: str = CACHE_VERSION
    version: str = CACHE_VERSION
    gate_marker: str = ""


class ContextCache:
    """Bounded in-memory LRU of approved prefixes with overlap tails."""

    def __init__(
        self,
        *,
        max_entries: int = 128,
        ttl_seconds: float = 900.0,
        overlap_chars: int = 512,
        version: str = CACHE_VERSION,
        engine_fingerprint: str,
        clock=time.monotonic,
    ) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries <= 0:
            raise ValueError("max_entries must be a positive integer")
        if isinstance(ttl_seconds, bool):
            raise ValueError("ttl_seconds must be a finite non-negative number")
        try:
            ttl = float(ttl_seconds)
        except (TypeError, ValueError):
            raise ValueError("ttl_seconds must be a finite non-negative number") from None
        if not math.isfinite(ttl) or ttl < 0:
            raise ValueError("ttl_seconds must be a finite non-negative number")
        if (
            isinstance(overlap_chars, bool)
            or not isinstance(overlap_chars, int)
            or overlap_chars < MIN_OVERLAP_CHARS
        ):
            raise ValueError(
                f"overlap_chars must be an integer >= {MIN_OVERLAP_CHARS} "
                "(detector context lookback)"
            )
        if not isinstance(engine_fingerprint, str) or not engine_fingerprint.strip():
            raise ValueError("engine_fingerprint must be a non-empty string")
        self.max_entries = max_entries
        self.ttl_seconds = ttl
        self.overlap_chars = overlap_chars
        self.version = str(version)
        self.engine_fingerprint = str(engine_fingerprint)
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: OrderedDict[
            tuple[str, str, str, str, str, int, str], CacheEntry
        ] = OrderedDict()
        self._stats = {
            "lookups": 0,
            "exact_hits": 0,
            "prefix_hits": 0,
            "misses": 0,
            "stores": 0,
            "evictions": 0,
            "expired": 0,
            "prefix_chars_skipped": 0,
            "overlap_chars_scanned": 0,
            "new_chars_scanned": 0,
            "scanned_chars": 0,
        }

    @staticmethod
    def _key(entry: CacheEntry) -> tuple[str, str, str, str, str, int, str]:
        return (
            entry.version,
            entry.profile,
            entry.costs_sha,
            entry.engine_fingerprint,
            entry.prefix_hash,
            entry.prefix_chars,
            entry.gate_marker,
        )

    def _prune_locked(self, now: float) -> None:
        if self.ttl_seconds <= 0:
            stale = list(self._entries)
        else:
            stale = [
                key
                for key, entry in self._entries.items()
                if now - entry.created > self.ttl_seconds
            ]
        for key in stale:
            self._entries.pop(key, None)
            self._stats["expired"] += 1

    def lookup(
        self,
        text: str,
        profile: str,
        costs_sha: str,
        engine_fingerprint: str | None = None,
        gate_marker: str = "",
    ) -> CacheEntry | None:
        now = self._clock()
        norm_profile = str(profile).lower()
        fingerprint = str(self.engine_fingerprint if engine_fingerprint is None else engine_fingerprint)
        with self._lock:
            self._prune_locked(now)
            self._stats["lookups"] += 1
            candidates = [
                entry
                for entry in self._entries.values()
                if entry.version == self.version
                and entry.profile == norm_profile
                and entry.costs_sha == costs_sha
                and entry.engine_fingerprint == fingerprint
                and entry.gate_marker == gate_marker
                and entry.prefix_chars <= len(text)
            ]
            candidates.sort(key=lambda entry: entry.prefix_chars, reverse=True)
            for entry in candidates:
                if _prefix_sha(text[: entry.prefix_chars]) != entry.prefix_hash:
                    continue
                key = self._key(entry)
                self._entries.move_to_end(key)
                if entry.prefix_chars == len(text):
                    self._stats["exact_hits"] += 1
                else:
                    self._stats["prefix_hits"] += 1
                return entry
            self._stats["misses"] += 1
            return None

    def store(
        self,
        text: str,
        profile: str,
        costs_sha: str,
        engine_fingerprint: str | None = None,
        gate_marker: str = "",
    ) -> None:
        if not text:
            return
        norm_profile = str(profile).lower()
        fingerprint = str(self.engine_fingerprint if engine_fingerprint is None else engine_fingerprint)
        tail = text[-self.overlap_chars:] if self.overlap_chars else ""
        entry = CacheEntry(
            prefix_hash=_prefix_sha(text),
            prefix_chars=len(text),
            tail=tail,
            profile=norm_profile,
            costs_sha=costs_sha,
            created=self._clock(),
            engine_fingerprint=fingerprint,
            version=self.version,
            gate_marker=gate_marker,
        )
        key = self._key(entry)
        with self._lock:
            self._prune_locked(entry.created)
            existing = self._entries.pop(key, None)
            if existing is not None:
                entry = CacheEntry(
                    prefix_hash=existing.prefix_hash,
                    prefix_chars=existing.prefix_chars,
                    tail=tail,
                    profile=existing.profile,
                    costs_sha=existing.costs_sha,
                    created=self._clock(),
                    engine_fingerprint=existing.engine_fingerprint,
                    version=self.version,
                    gate_marker=existing.gate_marker,
                )
            self._entries[key] = entry
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)
                self._stats["evictions"] += 1
            self._stats["stores"] += 1

    def record_scan(
        self,
        *,
        prefix_chars: int,
        overlap_chars: int,
        new_chars: int,
        scanned_chars: int,
    ) -> None:
        with self._lock:
            self._stats["prefix_chars_skipped"] += max(0, prefix_chars - overlap_chars)
            self._stats["overlap_chars_scanned"] += overlap_chars
            self._stats["new_chars_scanned"] += new_chars
            self._stats["scanned_chars"] += scanned_chars

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            self._prune_locked(self._clock())
            lookups = self._stats["lookups"]
            hits = self._stats["exact_hits"] + self._stats["prefix_hits"]
            return {
                "version": self.version,
                "engine_fingerprint": self.engine_fingerprint,
                "entries": len(self._entries),
                "max_entries": self.max_entries,
                "ttl_seconds": self.ttl_seconds,
                "overlap_chars": self.overlap_chars,
                **self._stats,
                "hit_rate": round(hits / lookups, 6) if lookups else 0.0,
            }


def _allow_result(
    text: str, profile: str, costs: Any, *, exact: bool, prefix_chars: int
) -> dict[str, Any]:
    severity = {"none": 1.0, "low": 0.0, "medium": 0.0, "high": 0.0, "critical": 0.0}
    result = fuse(
        text,
        [],
        severity,
        local_eligible=str(profile).lower() == "local",
        costs=costs,
    )
    result["severity"] = severity
    result["severity_raised"] = False
    result.setdefault("error", None)
    result["cache"] = {
        "hit": True,
        "exact": exact,
        "prefix_chars": prefix_chars,
        "overlap_chars": 0,
        "new_chars": 0,
        "scanned_chars": 0,
        "skipped_chars": prefix_chars,
    }
    return result


def _callable_marker(fn: Any) -> str:
    if fn is None:
        return "none"
    module = getattr(fn, "__module__", "")
    qualname = getattr(fn, "__qualname__", getattr(fn, "__name__", type(fn).__name__))
    return f"{id(fn)}:{module}.{qualname}"


def scan_cached(
    text: str,
    profile: str,
    detectors: Any,
    cache: ContextCache,
    *,
    costs: Any = None,
    prompt_severity=None,
    slm_gate=None,
    engine_fingerprint: str | None = None,
) -> dict[str, Any]:
    """Scan the appended suffix of an approved prefix (plus safe verification)."""
    from .app import scan as plain_scan

    if not isinstance(text, str) or not _valid_unicode(text):
        return _blocked("text:invalid-unicode")
    costs_sha = _costs_sha(costs)
    if costs_sha is None:
        # Invalid/missing policy matrix: let the normal path fail closed.
        return plain_scan(
            text,
            profile,
            detectors,
            costs=costs,
            prompt_severity=prompt_severity,
            slm_gate=slm_gate,
        )

    fingerprint = str(cache.engine_fingerprint if engine_fingerprint is None else engine_fingerprint)
    if fingerprint != cache.engine_fingerprint:
        # Never reuse or pollute a cache across a different engine/config stamp.
        return plain_scan(
            text,
            profile,
            detectors,
            costs=costs,
            prompt_severity=prompt_severity,
            slm_gate=slm_gate,
        )
    gate_marker = (
        f"prompt_severity={_callable_marker(prompt_severity)}|"
        f"slm_gate={_callable_marker(slm_gate)}"
    )
    entry = cache.lookup(text, profile, costs_sha, fingerprint, gate_marker)
    if entry is not None:
        prefix_chars = entry.prefix_chars
        if prefix_chars == len(text):
            cache.record_scan(
                prefix_chars=prefix_chars,
                overlap_chars=0,
                new_chars=0,
                scanned_chars=0,
            )
            return _allow_result(text, profile, costs, exact=True, prefix_chars=prefix_chars)
        tail = entry.tail
        tail_chars = len(tail)
        if tail_chars > prefix_chars or text[prefix_chars - tail_chars : prefix_chars] != tail:
            # Should be impossible after the prefix hash check; fail safe by
            # treating it as a miss.
            entry = None
        else:
            window = tail + text[prefix_chars:]
            window_start = prefix_chars - tail_chars
            new_chars = len(text) - prefix_chars
            cache_meta = {
                "hit": True,
                "exact": False,
                "prefix_chars": prefix_chars,
                "overlap_chars": tail_chars,
                "new_chars": new_chars,
                "scanned_chars": len(window),
                "skipped_chars": window_start,
            }

            def record() -> None:
                cache.record_scan(
                    prefix_chars=prefix_chars,
                    overlap_chars=tail_chars,
                    new_chars=new_chars,
                    scanned_chars=len(window),
                )

            def map_findings(items: Sequence[Any]) -> list[dict[str, Any]]:
                out: list[dict[str, Any]] = []
                for finding in items:
                    if not isinstance(finding, Mapping):
                        continue
                    start, end = finding.get("start"), finding.get("end")
                    if isinstance(start, bool) or isinstance(end, bool):
                        continue
                    if not isinstance(start, int) or not isinstance(end, int):
                        continue
                    if start < 0 or end <= start:
                        continue
                    out.append({
                        **dict(finding),
                        "start": start + window_start,
                        "end": end + window_start,
                    })
                return out

            # Cheap full-text rules verification: open-ended/context rules can
            # match from a prefix start through the appended suffix (e.g. PEM
            # header + delayed base64 body) and miss a bounded overlap window.
            full_rules_findings: list[dict[str, Any]] = []
            if detectors.rules is not None:
                try:
                    raw_full = detectors.rules(text)
                except Exception as exc:
                    blocked = _blocked(f"rules:{type(exc).__name__}")
                    blocked["cache"] = cache_meta
                    record()
                    return blocked
                cleaned_full, full_error = _validate_findings(
                    text, raw_full, "rules"
                )
                if full_error is not None:
                    blocked = _blocked(full_error)
                    blocked["cache"] = cache_meta
                    record()
                    return blocked
                full_rules_findings = cleaned_full

            if full_rules_findings and fast_findings_block(
                text, full_rules_findings, costs=costs, profile=profile
            ):
                skipped = [
                    name for name, _ in detectors.items() if name != "rules"
                ]
                typed, _ = cover(text, full_rules_findings)
                severity = severity_distribution(typed)
                result = fuse(
                    text,
                    full_rules_findings,
                    severity,
                    local_eligible=str(profile).lower() == "local",
                    costs=costs,
                )
                result["severity"] = severity
                result["severity_raised"] = False
                if skipped:
                    result["skipped_detectors"] = skipped
                result.setdefault("error", None)
                result["cache"] = cache_meta
                record()
                return result

            remaining = DetectorSet(
                rules=None,
                gliner=getattr(detectors, "gliner", None),
                slm=getattr(detectors, "slm", None),
            )

            def gate_on_full(prompt: str, fast_findings) -> bool:
                if slm_gate is None:
                    return True
                combined_fast = full_rules_findings + map_findings(fast_findings)
                return slm_gate(text, combined_fast)

            collection = _collect_findings(
                window,
                remaining,
                gate_on_full if slm_gate is not None else None,
                costs=costs,
                profile=profile,
            )
            if collection.error is not None:
                blocked = _blocked(collection.error)
                blocked["cache"] = cache_meta
                record()
                return blocked
            mapped = full_rules_findings + map_findings(collection.findings)
            combined_fast_block = bool(mapped) and fast_findings_block(
                text, mapped, costs=costs, profile=profile
            )
            typed, _ = cover(text, mapped)
            severity = severity_distribution(typed)
            severity_raised = False
            if not collection.fast_blocked and not combined_fast_block:
                severity, severity_raised, gate_error = prompt_gate_severity(
                    text, severity, prompt_severity
                )
                if gate_error is not None:
                    blocked = _blocked(gate_error)
                    blocked["cache"] = cache_meta
                    record()
                    return blocked
            result = fuse(
                text,
                mapped,
                severity,
                local_eligible=str(profile).lower() == "local",
                costs=costs,
            )
            result["severity"] = severity
            result["severity_raised"] = severity_raised
            if collection.skipped:
                result["skipped_detectors"] = collection.skipped
            result.setdefault("error", None)
            result["cache"] = cache_meta
            record()
            if result.get("action") == "allow" and result.get("error") is None:
                cache.store(text, profile, costs_sha, fingerprint, gate_marker)
            return result

    result = plain_scan(
        text,
        profile,
        detectors,
        costs=costs,
        prompt_severity=prompt_severity,
        slm_gate=slm_gate,
    )
    if result.get("action") == "allow" and result.get("error") is None:
        cache.store(text, profile, costs_sha, fingerprint, gate_marker)
    result["cache"] = {
        "hit": False,
        "exact": False,
        "prefix_chars": 0,
        "overlap_chars": 0,
        "new_chars": len(text),
        "scanned_chars": len(text),
        "skipped_chars": 0,
    }
    cache.record_scan(
        prefix_chars=0,
        overlap_chars=0,
        new_chars=len(text),
        scanned_chars=len(text),
    )
    return result
