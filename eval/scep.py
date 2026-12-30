"""SCEP-1 deterministic corpus gates.

Checks what can be checked without a real reference or a trained model:
validity, label consistency, coverage, exact duplicates and canary presence.
Realism, TSTR and leakage are reported as MISSING, never as PASS.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Mapping, Sequence

DISCLAIMERS = (
    "not a real",
    "safe to publish",
    "dummy data",
    "example only",
    "fake data",
)
ACTIONS = {"allow", "mask", "block"}
RUNGS = {"L0", "L1", "L2", "L3", "L4"}


def _bucket(nbytes: int) -> str:
    if nbytes <= 2048:
        return "le_2k"
    if nbytes <= 8192:
        return "2k_8k"
    if nbytes <= 65536:
        return "8k_64k"
    if nbytes <= 131072:
        return "64k_128k"
    return "gt_128k"


def audit(
    rows: Sequence[Mapping[str, Any]],
    *,
    min_rows: int = 10,
    min_families: int = 5,
    min_carriers: int = 9,
    min_types: int = 12,
) -> dict:
    if isinstance(rows, (str, bytes)) or not isinstance(rows, Sequence):
        raise ValueError("rows must be a sequence of mappings")
    failures: list[str] = []
    families: Counter = Counter()
    carriers: Counter = Counter()
    types: Counter = Counter()
    buckets: Counter = Counter()
    hashes: set[str] = set()
    positives = 0
    disclaimers = 0

    for row_index, row in enumerate(rows):
        if not isinstance(row, Mapping):
            failures.append(f"malformed row {row_index}: not a mapping")
            continue
        text = row.get("text")
        if not isinstance(text, str) or not text:
            failures.append("empty text")
            continue
        if any(d in text.lower() for d in DISCLAIMERS):
            disclaimers += 1
        label = row.get("label")
        if not isinstance(label, Mapping):
            failures.append("malformed label")
        else:
            action = label.get("action")
            if action not in ACTIONS:
                failures.append(f"bad action {action!r}")
            rung = label.get("label_rung")
            if rung not in RUNGS:
                failures.append(f"bad label_rung {rung!r}")
        families[str(row.get("family") or row.get("slice") or "unknown")] += 1
        template = str(row.get("template_id") or "")
        parts = template.split(".")
        generator = row.get("generator")
        generator_name = (
            generator.get("name") if isinstance(generator, Mapping) else None
        )
        carrier = parts[1] if len(parts) > 1 else (
            generator_name or row.get("template") or "unknown"
        )
        carriers[str(carrier)] += 1
        buckets[_bucket(len(text.encode("utf-8")))] += 1
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if digest in hashes:
            failures.append("duplicate text")
        hashes.add(digest)

        spans = row.get("spans")
        if spans is None:
            spans = []
        elif not isinstance(spans, (list, tuple)):
            failures.append("malformed spans")
            spans = []
        for span in spans:
            if not isinstance(span, Mapping):
                failures.append("malformed span")
                continue
            start, end = span.get("start"), span.get("end")
            if (
                isinstance(start, bool)
                or isinstance(end, bool)
                or not isinstance(start, int)
                or not isinstance(end, int)
            ):
                failures.append("non-integer span")
                continue
            if not (0 <= start < end <= len(text)):
                failures.append("span out of bounds")
            raw_label = span.get("type")
            if raw_label is None:
                failures.append("empty span type")
                label_name = ""
            elif not isinstance(raw_label, str):
                failures.append("non-string span type")
                label_name = ""
            else:
                label_name = raw_label.strip()
                if not label_name:
                    failures.append("empty span type")
            if label_name:
                types[label_name] += 1
                if (
                    str(span.get("action", "")).lower() != "allow"
                    and label_name != "INJECTION"
                ):
                    positives += 1

    if len(rows) < min_rows:
        failures.append(f"too few rows: {len(rows)} < {min_rows}")
    if len(families) < min_families:
        failures.append(f"too few families: {len(families)} < {min_families}")
    if len(carriers) < min_carriers:
        failures.append(f"too few carriers: {len(carriers)} < {min_carriers}")
    if len(types) < min_types:
        failures.append(f"too few span types: {len(types)} < {min_types}")
    if positives == 0:
        failures.append("no positive spans")
    if disclaimers:
        failures.append(f"disclaimer strings: {disclaimers}")

    return {
        "status": "FAIL" if failures else "PASS",
        "failures": failures,
        "rows": len(rows),
        "positives": positives,
        "families": dict(families),
        "carriers": dict(carriers),
        "types": dict(types),
        "buckets": dict(buckets),
        "duplicates": len(rows) - len(hashes),
        "canary": "MISSING (no canary marker inserted)",
        "realism": "MISSING (no real reference slice)",
        "tstr": "MISSING (no model)",
        "leakage": "MISSING (no MIA/canary run)",
    }


def load_rows(path: str | Path) -> list[Any]:
    rows: list[Any] = []
    with Path(path).open(encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no}: invalid JSON") from exc
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m eval.scep")
    parser.add_argument("--corpus", required=True)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)
    rows = load_rows(args.corpus)
    result = audit(rows)
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
