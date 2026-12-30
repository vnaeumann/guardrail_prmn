"""v5.1 fusion: per-span cover, mask, then residual allow/route/block.

Rules are exact and take precedence. A lower-precedence span that overlaps a
higher-precedence span is clipped to its non-overlapping residue instead of
being discarded, so a model secret/identifier cannot hide behind a rule span.
Coarse GLiNER SECRET residues that are only a key label or empty assignment
stay in mask coverage but are not typed SECRET findings, so they cannot block
an otherwise valid row. Block-class findings (injection/unsafe/confidential)
are always preserved and hard-block even when they overlap another finding.
Model maskable spans have type-specific length caps and are rejected before
typing/decision if overlong, so a hallucinated whole-prompt span cannot mask
the entire document.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

V51 = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(V51))
try:
    from policy.canonical import ALIASES, BLOCK_TYPES, MASKABLE, TYPED, canonical_type
    from policy.decision import decide
finally:
    sys.path.remove(str(V51))

from .model_filter import secret_value_ok

_ALIASES = dict(ALIASES)
_EMPTY_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*\s*[:=]\s*$")
_MAX_MODEL_SPAN_CHARS = {
    "NAME": 256, "ADDRESS": 256, "DOB": 64, "PHONE": 64, "EMAIL": 320,
    "AADHAAR": 64, "VID": 64, "PAN": 32, "GSTIN": 32, "IFSC": 32,
    "UPI": 128, "CARD": 64, "ACCOUNT": 64, "CKYC": 32, "BOID": 64,
    "UAN": 32, "EPIC": 32, "PASSPORT": 32, "DRIVING_LICENCE": 32,
    "CUSTOMER_ID": 128, "IP": 64,
    "MEDICAL_RECORD_NUMBER": 64, "EMPLOYEE_ID": 64, "SALARY": 64,
    "LOAN_REFERENCE": 64, "CREDIT_SCORE": 32,
}


def _precedence(finding: Mapping[str, Any]) -> int:
    detector = str(finding.get("detector", "")).lower()
    if detector.startswith("rule:"):
        return 3
    if detector.startswith(("mobert8:", "gliner:", "m1:", "m2:")):
        return 2
    if detector.startswith("slm:"):
        return 1
    return 0


def _overlaps(a: Mapping[str, Any], b: Mapping[str, Any]) -> bool:
    return max(a["start"], b["start"]) < min(a["end"], b["end"])


def _residues(start: int, end: int, covered: list[tuple[int, int]]) -> list[tuple[int, int]]:
    pieces = [(start, end)]
    for cover_start, cover_end in sorted(covered):
        if cover_end <= start or cover_start >= end:
            continue
        next_pieces: list[tuple[int, int]] = []
        for piece_start, piece_end in pieces:
            if cover_end <= piece_start or cover_start >= piece_end:
                next_pieces.append((piece_start, piece_end))
                continue
            if piece_start < cover_start:
                next_pieces.append((piece_start, cover_start))
            if cover_end < piece_end:
                next_pieces.append((cover_end, piece_end))
        pieces = next_pieces
        if not pieces:
            break
    return pieces


def cover(text: str, findings: Sequence[Mapping[str, Any]]) -> tuple[list[dict], list[tuple[int, int]]]:
    """Return typed findings (clipped, non-overlapping PII/secret plus all block
    findings) and merged mask spans."""
    valid: list[dict] = []
    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        start, end = finding.get("start"), finding.get("end")
        if isinstance(start, bool) or isinstance(end, bool):
            continue
        if not isinstance(start, int) or not isinstance(end, int):
            continue
        if not (0 <= start < end <= len(text)):
            continue
        raw_type = finding.get("type")
        if not isinstance(raw_type, str) or not raw_type.strip():
            continue
        kind = canonical_type(raw_type)
        kind_field = finding.get("kind")
        if kind_field is not None:
            normalized_kind = (
                kind_field.strip().lower() if isinstance(kind_field, str) else ""
            )
            if normalized_kind not in {"pii", "secret"}:
                continue
            if normalized_kind == "secret" and kind not in BLOCK_TYPES:
                kind = "SECRET"
        if kind not in TYPED:
            continue
        item = dict(finding)
        item["start"], item["end"] = start, end
        item["type"] = kind
        # Length cap applies before typing/decision so an overlong model span
        # can never leave an action=mask decision with zero mask spans.
        if kind in MASKABLE and kind != "SECRET" and _precedence(item) < 3:
            limit = _MAX_MODEL_SPAN_CHARS.get(kind, 4096)
            if end - start > limit:
                continue
        valid.append(item)

    block_findings: list[dict] = []
    seen_block: set[tuple[str, int, int]] = set()
    nonblock: list[dict] = []
    for finding in valid:
        if finding["type"] in BLOCK_TYPES:
            key = (finding["type"], finding["start"], finding["end"])
            if key not in seen_block:
                seen_block.add(key)
                block_findings.append(finding)
        else:
            nonblock.append(finding)

    ordered = sorted(
        nonblock,
        key=lambda f: (-_precedence(f), f["start"], -(f["end"] - f["start"])),
    )
    kept: list[dict] = []
    kept_intervals: list[tuple[int, int]] = []
    forced_findings: list[dict] = []
    seen_forced: set[tuple[int, int]] = set()
    for finding in ordered:
        residues = _residues(finding["start"], finding["end"], kept_intervals)
        detector = str(finding.get("detector", "")).lower()
        for start, end in residues:
            if start >= end:
                continue
            # A coarse GLiNER SECRET span often wraps a rule span with label
            # text as residue (for example "GSTIN " or "Bearer "). Keep the
            # residue masked for fail-closed coverage, but do not turn label
            # noise into a SECRET finding that blocks an otherwise valid row.
            residue = text[start:end]
            if (
                finding["type"] == "SECRET"
                and detector.startswith(("gliner:", "m2:"))
                and (
                    _EMPTY_ASSIGNMENT.fullmatch(residue.strip())
                    or not secret_value_ok(residue)
                )
            ):
                if (start, end) not in seen_forced:
                    seen_forced.add((start, end))
                    forced = dict(finding)
                    forced["type"] = "PII"
                    forced["start"], forced["end"] = start, end
                    forced_findings.append(forced)
                continue
            clipped = dict(finding)
            clipped["start"], clipped["end"] = start, end
            kept.append(clipped)
            kept_intervals.append((start, end))

    typed = sorted(
        kept + block_findings + forced_findings,
        key=lambda f: (f["start"], f["end"], f["type"]),
    )

    spans: list[tuple[int, int]] = []
    for finding in typed:
        if finding["type"] in MASKABLE:
            spans.append((finding["start"], finding["end"]))
    spans.sort()
    merged: list[tuple[int, int]] = []
    for start, end in spans:
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return typed, merged


def _label(spans: list[tuple[int, int]], typed: list[dict], start: int, end: int) -> str:
    maskable = [f for f in typed if f["type"] in MASKABLE]
    preferred = [f for f in maskable if f["type"] != "PII"] + [
        f for f in maskable if f["type"] == "PII"
    ]
    for finding in preferred:
        if finding["start"] <= start and finding["end"] >= end:
            return str(finding["type"]).upper()
    for finding in preferred:
        if max(finding["start"], start) < min(finding["end"], end):
            return str(finding["type"]).upper()
    return "PII"


def mask_text(text: str, spans: list[tuple[int, int]], typed: list[dict]) -> str:
    parts: list[str] = []
    cursor = 0
    for start, end in spans:
        if start < cursor:
            continue
        parts.append(text[cursor:start])
        parts.append(f"<{_label(spans, typed, start, end)}>")
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


def fuse(
    text: str,
    findings: Sequence[Mapping[str, Any]],
    severity_distribution: Mapping[str, float] | Sequence[float],
    *,
    local_eligible: bool = False,
    costs: Any = None,
) -> dict[str, Any]:
    typed, spans = cover(text, findings)
    if costs is None:
        costs = V51 / "policy" / "costs.yaml"
    try:
        decision = decide(
            typed,
            {"severity_distribution": severity_distribution, "local_eligible": local_eligible},
            costs,
        )
    except Exception as exc:  # fail closed on a bad matrix or no allowed action
        return {
            "action": "block",
            "findings": typed,
            "masked_spans": [],
            "masked_text": None,
            "route": False,
            "expected_costs": {},
            "matrix_sha256": None,
            "error": type(exc).__name__,
        }

    action = decision["action"]
    if action in ("mask", "route_local"):
        if not spans:
            return {
                "action": "block",
                "findings": typed,
                "masked_spans": [],
                "masked_text": None,
                "route": False,
                "expected_costs": decision.get("expected_costs", {}),
                "matrix_sha256": decision.get("matrix_sha256"),
                "error": "empty-mask",
            }
        masked = mask_text(text, spans, typed)
    elif action == "block":
        masked = None
    else:
        masked = text
    return {
        "action": action,
        "findings": typed,
        "masked_spans": decision["masked_spans"],
        "masked_text": masked,
        "route": decision["route"],
        "expected_costs": decision["expected_costs"],
        "matrix_sha256": decision["matrix_sha256"],
    }
