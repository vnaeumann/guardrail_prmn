"""Compose detector prediction sets into one fused v5.1 edge score.

    cd v5.1 && ../.venv/bin/python -m eval.composed \\
        --edge data/edge/edge.jsonl \\
        --pred results/gliner-edge.jsonl [--pred results/slm-edge.jsonl ...] \\
        --out results/composed-edge.json

Every prediction file contributes findings for the same prompt. Rows join on
``id`` (``row_id`` and ``info.id`` accepted) and fall back to the SHA-256 of
``text`` when a file carries no IDs, because the GLiNER runner writes ``id: null``.
The findings merge and go through ``serve.fusion.fuse``, so detector precedence
is the service's: ``rule:`` > ``mobert8:``/``gliner:`` > ``slm:``. Overlapping
lower-precedence spans that would expand the mask over a rule span are dropped.

An optional Mobert8 score file adds a prompt-level severity gate: it can raise
severity when its block-class score exceeds the span-derived severity (e.g.
medium PII plus injection becomes block) and never lowers a span finding.
The fused action is scored against the gold ``action`` and the fused typed
spans against the gold ``spans`` via ``eval.score.score_rows``. Only rows that
at least one prediction set covers are scored; the rest are reported as
unscored. A prediction file that does not exist is reported as absent and the
run continues. Output holds types, offsets, ids and counts only: no text, value,
hash of a value or mask surface.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any, Mapping, Sequence

from .match import OTHER, Span, canonical_type, load_taxonomy
from .score import (
    EVAL_VERSION,
    GOLD_FIELDS,
    PRED_FIELDS,
    _drop_out_of_bounds,
    load_jsonl,
    parse_spans,
    score_rows,
    size_bucket,
)
from serve.app import raise_severity, severity_distribution, highest_severity
from serve.fusion import cover, fuse
from serve.mobert8_adapter import (
    mobert8_severity,
    validate_probabilities,
    validate_threshold_overrides,
)

DETECTOR_FAMILIES = ("rule", "mobert8", "gliner", "slm")
_FAMILY_ALIASES = {"m1": "mobert8", "m2": "gliner"}
REPORT_MATCHERS = ("strict", "exact", "containment")
_PREFIXES = tuple(name + ":" for name in ("rule", "mobert8", "gliner", "slm", "m1", "m2"))


def _container(row: Mapping, name: str) -> Mapping | None:
    value = row.get(name)
    return value if isinstance(value, Mapping) else None


def keys_for(row: Mapping) -> list[str]:
    """Join keys in priority order: ``id:`` first, then ``text:<sha256>``."""
    keys: list[str] = []
    for container in (row, _container(row, "info")):
        if not isinstance(container, Mapping):
            continue
        for name in ("id", "row_id", "example_id"):
            value = container.get(name)
            if value is not None and str(value).strip():
                keys.append(f"id:{value}")
                break
    text = row.get("text")
    if isinstance(text, str) and text:
        keys.append("text:" + hashlib.sha256(text.encode("utf-8")).hexdigest())
    return keys


def row_key(row: Mapping) -> str:
    """Primary join key; empty when the row carries neither an ID nor text."""
    keys = keys_for(row)
    return keys[0] if keys else ""


def _field(row: Mapping, names: Sequence[str]):
    for name in names:
        value = row.get(name)
        if value is not None:
            return value
    return None


def _gold_action(row: Mapping):
    value = row.get("action")
    if value is None:
        info = _container(row, "info")
        value = info.get("action") if info else None
    if value is None:
        label = _container(row, "label")
        value = label.get("action") if label else None
    return None if value is None else str(value)


def _slice(row: Mapping) -> str:
    info = _container(row, "info")
    value = info.get("slice") if info else None
    value = value if value is not None else row.get("slice")
    value = value if value is not None else row.get("family")
    if value is None:
        template = row.get("template_id")
        value = template.split(".")[1] if isinstance(template, str) and "." in template else None
    return str(value) if value is not None else "unknown"


def _family(path: Path) -> str:
    head = path.stem.split("-")[0].lower()
    head = _FAMILY_ALIASES.get(head, head)
    return head if head in DETECTOR_FAMILIES else "model"


def load_prediction_set(path: str | Path) -> dict:
    """Read one prediction JSONL into ``{key: [finding, ...]}``; never raises."""
    source = Path(path)
    entry: dict[str, Any] = {
        "path": str(source),
        "rows": 0,
        "findings": {},
        "detectors": {},
        "invalid_spans": 0,
        "matched": 0,
        "unmatched": 0,
        "failed": set(),
        "text_digests": {},
        "text_mismatch": 0,
        "error": None,
        "row_errors": [],
        "invalid_rows": 0,
    }
    try:
        rows = load_jsonl(source)
    except FileNotFoundError:
        entry["error"] = "missing"
        return entry
    except Exception as exc:
        entry["error"] = type(exc).__name__
        return entry

    family = _family(source)
    default = f"{family}:{source.stem}"
    detectors: Counter[str] = Counter()
    for index, row in enumerate(rows):
        key = row_key(row) or f"row-{index:06d}"
        text = row.get("text")
        if isinstance(text, str) and text:
            entry["text_digests"][key] = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if row.get("error"):
            entry["failed"].add(key)
            entry["findings"].setdefault(key, [])
        raw_findings = _field(row, PRED_FIELDS)
        if raw_findings is None:
            raw_findings = []
        if not isinstance(raw_findings, (list, tuple)):
            entry["row_errors"].append(
                {"row": index, "key": key, "error": "findings_not_list"}
            )
            entry["invalid_rows"] += 1
            entry["failed"].add(key)
            entry["findings"].setdefault(key, [])
            continue
        found: list[dict] = []
        for item in raw_findings:
            if not isinstance(item, Mapping):
                entry["invalid_spans"] += 1
                continue
            start, end = item.get("start"), item.get("end")
            if isinstance(start, bool) or isinstance(end, bool):
                entry["invalid_spans"] += 1
                continue
            if not isinstance(start, int) or not isinstance(end, int) or start < 0 or end <= start:
                entry["invalid_spans"] += 1
                continue
            label = str(item.get("detector") or default)
            prefix, _, rest = label.partition(":")
            prefix = _FAMILY_ALIASES.get(prefix.lower(), prefix)
            label = f"{prefix}:{rest}" if rest else f"{family}:{label}"
            if not label.lower().startswith(_PREFIXES):
                label = f"{family}:{label}"
            detectors[label.split(":", 1)[0]] += 1
            found.append(
                {
                    "type": str(item.get("type") or ""),
                    "start": start,
                    "end": end,
                    "detector": label,
                }
            )
        if found:
            entry["findings"].setdefault(key, []).extend(found)
        else:
            entry["findings"].setdefault(key, [])
    entry["rows"] = len(rows)
    entry["detectors"] = dict(sorted(detectors.items()))
    return entry


def load_mobert8_scores(path: str | Path) -> tuple[dict[str, dict], dict]:
    """Read prompt-head scores keyed like prediction rows; never raises."""
    source = Path(path)
    info: dict[str, Any] = {
        "path": str(source),
        "rows": 0,
        "matched": 0,
        "error": None,
        "row_errors": [],
        "invalid_rows": 0,
    }
    if not source.exists():
        info["error"] = "missing"
        return {}, info
    scores: dict[str, dict] = {}
    try:
        rows = load_jsonl(source)
    except Exception as exc:
        info["error"] = type(exc).__name__
        return {}, info
    for index, row in enumerate(rows):
        key = row_key(row)
        if not key:
            continue
        value = row.get("scores")
        if value is None:
            value = row.get("heads")
        if value is None:
            continue
        if not isinstance(value, Mapping):
            info["row_errors"].append(
                {"row": index, "key": key, "error": "scores_not_mapping"}
            )
            info["invalid_rows"] += 1
            continue
        try:
            cleaned = validate_probabilities(value)
        except (ValueError, TypeError, AttributeError) as exc:
            info["row_errors"].append(
                {"row": index, "key": key, "error": str(exc)}
            )
            info["invalid_rows"] += 1
            continue
        scores[key] = cleaned
    info["rows"] = len(rows)
    info["scored_rows"] = len(scores)
    return scores, info


def compose(
    gold_rows: Sequence[Mapping],
    prediction_sets: Sequence[Mapping],
    tax: Mapping,
    mobert8_scores: Mapping[str, Mapping] | None = None,
    mobert8_thresholds: Mapping[str, float] | None = None,
) -> tuple[list[dict], dict]:
    """Fuse every prediction set per row. Returns (records, summary)."""
    for index, row in enumerate(gold_rows):
        if not isinstance(row, Mapping):
            raise ValueError(f"gold row {index} must be a mapping")
    if mobert8_scores is not None and not isinstance(mobert8_scores, Mapping):
        raise ValueError("mobert8_scores must be a mapping")
    if mobert8_thresholds is not None:
        mobert8_thresholds = validate_threshold_overrides(mobert8_thresholds)
    by_key: dict[str, int] = {}
    for index, row in enumerate(gold_rows):
        for key in keys_for(row):
            by_key.setdefault(key, index)
    mobert8_by_index: dict[int, Mapping | Any] = {}
    for key, scores in (mobert8_scores or {}).items():
        index = by_key.get(key)
        if index is not None:
            mobert8_by_index[index] = scores

    merged: dict[int, list[dict]] = {}
    failed_indices: set[int] = set()
    matched_kinds: set[str] = set()
    row_errors: list[dict] = []
    for entry in prediction_sets:
        if not isinstance(entry, Mapping):
            row_errors.append({"source": None, "error": "prediction_set_not_mapping"})
            continue
        source_path = entry.get("path")
        entry_errors = entry.get("row_errors") or []
        if isinstance(entry_errors, (list, tuple)):
            for row_error in entry_errors:
                if isinstance(row_error, Mapping):
                    row_errors.append({"source": source_path, **dict(row_error)})
        if entry.get("error"):
            continue
        failed = entry.get("failed") or set()
        if not isinstance(failed, (set, list, tuple)):
            failed = ()
        for key in failed:
            if not isinstance(key, str):
                row_errors.append(
                    {"source": source_path, "error": "failed_key_not_string"}
                )
                continue
            index = by_key.get(key)
            if index is not None:
                failed_indices.add(index)
                merged.setdefault(index, [])
        raw_findings_map = entry.get("findings")
        if not isinstance(raw_findings_map, Mapping):
            row_errors.append(
                {"source": source_path, "error": "findings_not_mapping"}
            )
            continue
        digests = entry.get("text_digests") or {}
        if not isinstance(digests, Mapping):
            digests = {}
        for key, findings in raw_findings_map.items():
            index = by_key.get(key)
            if index is None:
                entry["unmatched"] = entry.get("unmatched", 0) + 1
                continue
            if not isinstance(findings, (list, tuple)):
                row_errors.append(
                    {
                        "source": source_path,
                        "key": str(key),
                        "error": "findings_not_list",
                    }
                )
                failed_indices.add(index)
                merged.setdefault(index, [])
                continue
            pred_digest = digests.get(key)
            gold_text = gold_rows[index].get("text")
            if (
                isinstance(pred_digest, str) and isinstance(gold_text, str) and gold_text
                and hashlib.sha256(gold_text.encode("utf-8")).hexdigest() != pred_digest
            ):
                entry["text_mismatch"] = entry.get("text_mismatch", 0) + 1
                continue
            entry["matched"] = entry.get("matched", 0) + 1
            matched_kinds.add(key.split(":", 1)[0])
            merged.setdefault(index, []).extend(findings)

    records: list[dict] = []
    severities: Counter[str] = Counter()
    merged_findings = 0
    mobert8_raised = 0
    for index in sorted(merged):
        row = gold_rows[index]
        text = str(row.get("text") or "")
        findings = merged[index]
        merged_findings += len(findings)
        surface = text
        typed, covers = cover(surface, findings)
        base_distribution = severity_distribution(typed)
        distribution = base_distribution
        raised = False
        explicit = row.get("id") or row.get("row_id")
        row_id = str(explicit) if explicit is not None else f"row-{index:06d}"
        if index in mobert8_by_index:
            try:
                mobert8_output = mobert8_severity(
                    mobert8_by_index[index], mobert8_thresholds
                )
            except (ValueError, TypeError, AttributeError) as exc:
                row_errors.append(
                    {"source": "mobert8", "key": row_id, "error": str(exc)}
                )
                mobert8_output = None
            if mobert8_output is not None:
                distribution = raise_severity(base_distribution, mobert8_output)
                raised = distribution != base_distribution
                mobert8_raised += int(raised)
        severities[highest_severity(distribution)] += 1
        result = fuse(surface, findings, distribution)

        # INJECTION/CONFIDENTIAL/UNSAFE are row actions, not span classes.
        # They drive `result["action"]`, but they are not span predictions.
        pred = [
            Span(kind, finding["start"], finding["end"])
            for finding in result["findings"]
            if (kind := canonical_type(finding["type"], tax)) != OTHER
        ]
        gold_spans, invalid_gold = parse_spans(_field(row, GOLD_FIELDS), tax)
        gold_spans, dropped_gold = _drop_out_of_bounds(gold_spans, len(text))
        invalid_gold += dropped_gold
        template = row.get("template_id")
        records.append(
            {
                "id": row_id,
                "gold": gold_spans,
                "pred": pred,
                "bucket": size_bucket(len(text.encode("utf-8"))),
                "slice": _slice(row),
                "cluster": str(template or row_id),
                "action_gold": _gold_action(row),
                "action_pred": "block" if index in failed_indices else result["action"],
                "invalid_gold": invalid_gold,
                "invalid_pred": sum(
                    1 for finding in findings
                    if not isinstance(finding, Mapping)
                    or not isinstance(finding.get("start"), int)
                    or not isinstance(finding.get("end"), int)
                    or not (0 <= finding["start"] < finding["end"] <= len(text))
                ),
                "masked_spans": [(start, end) for start, end in covers],
                "mobert8_raised": raised,
            }
        )

    kinds = sorted(matched_kinds)
    if len(kinds) > 1:
        mode = "mixed"
    elif kinds:
        mode = {"id": "id", "text": "text_sha256"}.get(kinds[0], kinds[0])
    else:
        mode = "none"
    summary = {
        "join": {
            "mode": mode,
            "gold_rows": len(gold_rows),
            "scored_rows": len(records),
            "unscored_gold_rows": len(gold_rows) - len(records),
        },
        "severity_rows": dict(severities),
        "merged_findings": merged_findings,
        "masked_spans": sum(len(record["masked_spans"]) for record in records),
        "failed_rows": len(failed_indices),
        "mobert8_rows": len(mobert8_by_index),
        "mobert8_raised": mobert8_raised,
        "row_errors": row_errors,
    }
    return records, summary


def _rates(actions: Mapping | None) -> dict:
    if not actions:
        return {}
    return {
        name: actions[name]
        for name in ("n", "action_accuracy", "leak", "over_block", "over_mask")
    }


def _slice_rows(records: Sequence[Mapping], tax: Mapping) -> list[dict]:
    rows: list[dict] = []
    for name in sorted({record["slice"] for record in records}):
        subset = [record for record in records if record["slice"] == name]
        block = score_rows(subset, tax, bootstrap=0)
        rows.append(
            {
                "slice": name,
                "rows": len(subset),
                "mobert8_raised": sum(1 for record in subset if record.get("mobert8_raised")),
                "actions": _rates(block["actions"]),
                "spans": {
                    matcher: {
                        key: block["spans"][matcher]["micro"][key]
                        for key in ("precision", "recall", "f1")
                    }
                    for matcher in REPORT_MATCHERS
                },
            }
        )
    return rows


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edge", required=True, help="gold edge JSONL")
    parser.add_argument(
        "--pred",
        action="append",
        required=True,
        help="prediction JSONL; repeat for more detector sets",
    )
    parser.add_argument("--out", help="write JSON here instead of stdout")
    parser.add_argument("--taxonomy", default=None, help="taxonomy.yaml path")
    parser.add_argument("--bootstrap", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--indent", type=int, default=2)
    parser.add_argument("--mobert8", "--m1", dest="mobert8", default=None, help="Mobert8 prompt-head scores JSONL")
    parser.add_argument("--mobert8-injection-threshold", "--m1-injection-threshold", dest="mobert8_injection_threshold", type=float, default=0.45)
    parser.add_argument("--mobert8-safety-threshold", "--m1-safety-threshold", dest="mobert8_safety_threshold", type=float, default=0.56)
    parser.add_argument("--mobert8-confidential-threshold", "--m1-confidential-threshold", dest="mobert8_confidential_threshold", type=float, default=0.05)
    args = parser.parse_args(argv)

    tax = load_taxonomy(args.taxonomy) if args.taxonomy else load_taxonomy()
    gold_rows = load_jsonl(args.edge)
    sets = [load_prediction_set(path) for path in args.pred]
    mobert8_scores, mobert8_info = ({}, None)
    thresholds = {
        "injection": args.mobert8_injection_threshold,
        "safety": args.mobert8_safety_threshold,
        "confidential": args.mobert8_confidential_threshold,
    }
    try:
        thresholds = validate_threshold_overrides(thresholds)
    except ValueError as exc:
        parser.error(str(exc))
    if args.mobert8:
        mobert8_scores, mobert8_info = load_mobert8_scores(args.mobert8)
    records, summary = compose(gold_rows, sets, tax, mobert8_scores, thresholds)
    if not records:
        parser.error("no gold row matched a prediction row by id or text")

    output = score_rows(records, tax, bootstrap=args.bootstrap, seed=args.seed)
    output["params"] = {
        "join": summary["join"]["mode"],
        "bootstrap": args.bootstrap,
        "seed": args.seed,
    }
    output["edge"] = str(args.edge)
    output["join"] = summary["join"]
    output["prediction_sets"] = [
        {
            "path": entry["path"],
            "rows": entry["rows"],
            "matched": entry.get("matched", 0),
            "unmatched": entry.get("unmatched", 0),
            "invalid_spans": entry.get("invalid_spans", 0),
            "detectors": entry.get("detectors", {}),
            "failed_rows": len(entry.get("failed", set())),
            "text_mismatch": entry.get("text_mismatch", 0),
            "error": entry.get("error"),
            "invalid_rows": entry.get("invalid_rows", 0),
            "row_errors": entry.get("row_errors", []),
        }
        for entry in sets
    ]
    absent = sorted(
        name
        for name in DETECTOR_FAMILIES
        if not any(
            entry.get("error") is None and name in entry.get("detectors", {})
            for entry in sets
        )
    )
    if mobert8_info is None or mobert8_info.get("error"):
        if "mobert8" not in absent:
            absent.append("mobert8")
    else:
        absent = [name for name in absent if name != "mobert8"]
        mobert8_info["matched"] = summary["mobert8_rows"]
        mobert8_info["raised"] = summary["mobert8_raised"]
        mobert8_info["thresholds"] = thresholds
    output["absent_prediction_sets"] = absent
    output["mobert8"] = mobert8_info
    output["severity_rows"] = summary["severity_rows"]
    output["counts"]["merged_findings"] = summary["merged_findings"]
    output["counts"]["masked_spans"] = summary["masked_spans"]
    output["counts"]["failed_rows"] = summary["failed_rows"]
    output["counts"]["mobert8_rows"] = summary["mobert8_rows"]
    output["counts"]["mobert8_raised"] = summary["mobert8_raised"]
    output["counts"]["row_errors"] = len(summary["row_errors"])
    output["row_errors"] = summary["row_errors"]
    output["slices"] = _slice_rows(records, tax)
    output["notes"] = [
        "spans are fused typed spans, not raw detector output: a span that loses the "
        "precedence overlap is masked but not scored",
        "absent prediction sets were not supplied, so they are absent, not zero-detection: "
        + ", ".join(absent or ["none"]),
        "only rows covered by at least one prediction set are scored",
    ]

    rendered = json.dumps(output, indent=args.indent, sort_keys=True, ensure_ascii=False)
    if args.out:
        path = Path(args.out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
