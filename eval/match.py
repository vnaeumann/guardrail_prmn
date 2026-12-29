"""Four span matchers over UTF-8 character offsets, plus the frozen taxonomy loader.

Everything here works on ``(type, start, end)`` only. No span text or value is
read, stored or logged. Offsets are character offsets into the original text,
so ``text.encode()[start:end]`` is the only legal extraction.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence

import yaml

OTHER = "OTHER"
MATCHERS = ("strict", "exact", "partial", "containment")
TAXONOMY_PATH = Path(__file__).with_name("taxonomy.yaml")
PARTIAL_THRESHOLD = 0.5
Z95 = 1.959963984540054
_HEX64 = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, order=True)
class Span:
    """A typed span on UTF-8 character offsets. ``end`` is exclusive."""

    type: str
    start: int
    end: int

    def __post_init__(self) -> None:
        if not isinstance(self.type, str) or not self.type:
            raise ValueError("span type must be a non-empty string")
        if not isinstance(self.start, int) or not isinstance(self.end, int):
            raise ValueError("span offsets must be integers")
        if self.start < 0 or self.end <= self.start:
            raise ValueError(f"invalid span offsets {self.start}:{self.end}")


def taxonomy_sha256(tax: Mapping) -> str:
    """Hash the taxonomy contents, excluding the self-referential hash field."""
    payload = {
        key: value
        for key, value in tax.items()
        if key not in ("sha256", "sha256_declared", "_map")
    }
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def load_taxonomy(path: str | Path = TAXONOMY_PATH) -> dict:
    """Load and validate ``taxonomy.yaml``; return it with ``_map`` and hash."""
    path = Path(path)
    with path.open(encoding="utf-8") as handle:
        tax = yaml.safe_load(handle)
    if not isinstance(tax, dict):
        raise ValueError(f"{path}: taxonomy must be a mapping")

    canonical = list(tax.get("canonical_types") or [])
    if not canonical or len(set(canonical)) != len(canonical):
        raise ValueError("taxonomy canonical_types must be non-empty and distinct")
    if tax.get("other") != OTHER:
        raise ValueError(f"taxonomy other must be {OTHER!r}")
    if OTHER not in canonical:
        raise ValueError(f"taxonomy canonical_types must include {OTHER!r}")

    source_maps = tax.get("maps")
    if not isinstance(source_maps, dict) or not source_maps:
        raise ValueError("taxonomy maps must be a non-empty mapping")
    combined: dict[str, str] = {}
    for source, mapping in source_maps.items():
        if not isinstance(mapping, dict):
            raise ValueError(f"taxonomy map {source!r} must be a mapping")
        for label, target in mapping.items():
            if target not in canonical and target != OTHER:
                raise ValueError(f"taxonomy map {source!r}: {label!r} -> unknown type")
            key = str(label).strip().upper()
            if not key:
                raise ValueError(f"taxonomy map {source!r}: empty label")
            previous = combined.get(key)
            if previous is not None and previous != target:
                raise ValueError(
                    f"taxonomy label {key!r} maps to both {previous} and {target}"
                )
            combined[key] = target

    declared = str(tax.get("sha256") or "")
    digest = taxonomy_sha256(tax)
    if declared not in ("", "PLACEHOLDER"):
        if not _HEX64.fullmatch(declared) or declared != digest:
            raise ValueError("taxonomy sha256 does not match its contents")

    tax["sha256"] = digest
    tax["_map"] = combined
    return tax


def canonical_type(label: str, tax: Mapping) -> str:
    """Map any detector label into the frozen canonical taxonomy.

    OPF prediction keys sometimes carry ``": value"``; only the label part is
    used. Unknown labels go to OTHER and cannot earn a typed true positive.
    """
    key = str(label).split(":", 1)[0].strip().upper()
    return tax["_map"].get(key, OTHER)


def require_types(tax: Mapping, required: Sequence[str]) -> None:
    """Fail unless every required canonical type exists and a label reaches it.

    The scorecard calls this with the types it intends to report, so a taxonomy
    edit that drops AADHAAR, PAN or CARD stops the run instead of printing an
    empty row. Names are case-insensitive.
    """
    if isinstance(required, str):
        required = [required]
    wanted = {str(name).strip().upper() for name in required if str(name).strip()}
    canonical = set(tax["canonical_types"])
    reachable = set(tax["_map"].values())
    missing = sorted(wanted - canonical)
    unreachable = sorted((wanted & canonical) - reachable)
    problems = []
    if missing:
        problems.append("missing: " + ", ".join(missing))
    if unreachable:
        problems.append("unreachable: " + ", ".join(unreachable))
    if problems:
        raise ValueError(
            "taxonomy does not satisfy required types (" + "; ".join(problems) + ")"
        )


def wilson(k: int, n: int, z: float = Z95) -> list[float | None]:
    """Wilson score interval for k successes out of n. Null when n == 0."""
    if n == 0:
        return [None, None]
    p = k / n
    denominator = 1.0 + z * z / n
    centre = (p + z * z / (2 * n)) / denominator
    half = (
        z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denominator
    )
    return [round(max(0.0, centre - half), 6), round(min(1.0, centre + half), 6)]


def _ratio(k: int, n: int) -> float | None:
    return None if n == 0 else round(k / n, 6)


def _f1(precision: float | None, recall: float | None) -> float | None:
    if precision is None or recall is None or precision + recall == 0:
        return None
    return round(2 * precision * recall / (precision + recall), 6)


def dedupe_spans(spans: Sequence[Span]) -> list[Span]:
    """Drop byte-identical duplicate spans within one document."""
    seen: set[tuple[str, int, int]] = set()
    unique: list[Span] = []
    for span in spans:
        key = (span.type, span.start, span.end)
        if key not in seen:
            seen.add(key)
            unique.append(span)
    return unique


def _greedy(gold: Sequence[Span], pred: Sequence[Span], valid) -> list[tuple[int, int]]:
    candidates: list[tuple[int, int, int, int]] = []
    for gi, g in enumerate(gold):
        for pi, p in enumerate(pred):
            if not valid(g, p):
                continue
            overlap = max(0, min(g.end, p.end) - max(g.start, p.start))
            length_delta = abs((g.end - g.start) - (p.end - p.start))
            candidates.append((-overlap, length_delta, gi, pi))
    candidates.sort()
    used_gold: set[int] = set()
    used_pred: set[int] = set()
    pairs: list[tuple[int, int]] = []
    for _, _, gi, pi in candidates:
        if gi in used_gold or pi in used_pred:
            continue
        used_gold.add(gi)
        used_pred.add(pi)
        pairs.append((gi, pi))
    return pairs


def _micro(
    matcher: str,
    n_gold: int,
    n_pred: int,
    tp_p: int,
    tp_r: int,
    recalled: int,
    exact_boundary: int,
) -> dict:
    precision = _ratio(tp_p, n_pred)
    recall = _ratio(tp_r, n_gold)
    return {
        "matcher": matcher,
        "typed": matcher in ("strict", "partial"),
        "gold": n_gold,
        "pred": n_pred,
        "tp_p": tp_p,
        "tp_r": tp_r,
        "precision": precision,
        "recall": recall,
        "f1": _f1(precision, recall),
        "precision_ci": wilson(tp_p, n_pred),
        "recall_ci": wilson(tp_r, n_gold),
        "recalled": recalled,
        "exact_boundary": exact_boundary,
        "exact_boundary_rate": _ratio(exact_boundary, recalled),
    }


def aggregate_matches(
    results: Sequence[Mapping], matcher: str | None = None
) -> dict:
    """Sum per-document matcher results into one micro result.

    Offsets are document-local, so spans from different rows must never be
    matched against each other. ``score_rows`` calls a matcher per row and
    aggregates here.
    """
    if not results:
        raise ValueError("no per-document matcher results to aggregate")
    keys = ("gold", "pred", "tp_p", "tp_r", "recalled", "exact_boundary")
    totals = {key: sum(int(result[key]) for result in results) for key in keys}
    return _micro(
        matcher or str(results[0]["matcher"]),
        totals["gold"],
        totals["pred"],
        totals["tp_p"],
        totals["tp_r"],
        totals["recalled"],
        totals["exact_boundary"],
    )


def match_spans(gold: Sequence[Span], pred: Sequence[Span], matcher: str) -> dict:
    """Score one span set with one matcher.

    strict      same canonical type and identical boundaries (typed headline)
    exact       identical boundaries, any type
    partial     same canonical type and intersection / shorter >= 0.5
    containment pred inside gold for precision, gold inside pred for recall

    Gold spans canonicalised to OTHER are excluded. Predictions canonicalised
    to OTHER stay in the denominator and can only match in the untyped matchers.
    Spans are taken as given; ``score_rows`` dedupes identical predictions per
    document before calling.
    """
    if matcher not in MATCHERS:
        raise ValueError(f"unknown matcher {matcher!r}; expected one of {MATCHERS}")

    gold = [span for span in gold if span.type != OTHER]
    pred = list(pred)

    if matcher == "containment":
        # Precision counts predictions inside a gold span; recall counts gold
        # spans inside a prediction. The two directions are independent.
        tp_p = sum(
            1
            for p in pred
            if any(g.start <= p.start and p.end <= g.end for g in gold)
        )
        exact_boundary = 0
        recalled = 0
        for g in gold:
            outer = [p for p in pred if p.start <= g.start and g.end <= p.end]
            if not outer:
                continue
            recalled += 1
            best = min(
                outer,
                key=lambda p: (
                    not (p.start == g.start and p.end == g.end),
                    (p.end - p.start) - (g.end - g.start),
                    p.type != g.type,
                    p.start,
                    p.end,
                ),
            )
            if best.start == g.start and best.end == g.end:
                exact_boundary += 1
        return _micro(
            matcher,
            len(gold),
            len(pred),
            tp_p,
            recalled,
            recalled,
            exact_boundary,
        )

    if matcher == "strict":
        valid = lambda g, p: (
            g.type == p.type and g.start == p.start and g.end == p.end
        )
    elif matcher == "exact":
        valid = lambda g, p: g.start == p.start and g.end == p.end
    else:

        def valid(g: Span, p: Span) -> bool:
            if g.type != p.type:
                return False
            overlap = min(g.end, p.end) - max(g.start, p.start)
            if overlap <= 0:
                return False
            shorter = min(g.end - g.start, p.end - p.start)
            return overlap / shorter >= PARTIAL_THRESHOLD

    pairs = _greedy(gold, pred, valid)
    exact_boundary = sum(
        1
        for gi, pi in pairs
        if gold[gi].start == pred[pi].start and gold[gi].end == pred[pi].end
    )
    return _micro(
        matcher,
        len(gold),
        len(pred),
        len(pairs),
        len(pairs),
        len(pairs),
        exact_boundary,
    )


def macro_summary(by_type: Mapping[str, Mapping]) -> dict:
    """Macro-average over canonical types with gold support.

    Undefined class precision/recall/F1 count as 0.0 here (the micro number
    stays null when its denominator is zero). Types with no gold are excluded.
    """
    types = sorted(t for t, value in by_type.items() if value["gold"] > 0)
    if not types:
        return {"precision": None, "recall": None, "f1": None, "types": 0}

    def mean(key: str) -> float:
        values = [
            0.0 if by_type[t][key] is None else by_type[t][key] for t in types
        ]
        return round(sum(values) / len(values), 6)

    return {
        "precision": mean("precision"),
        "recall": mean("recall"),
        "f1": mean("f1"),
        "types": len(types),
    }
