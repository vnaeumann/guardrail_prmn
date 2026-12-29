"""Score a prediction JSONL through the v5.1 evaluation contract.

The scorer never reads raw text into its output. It reads ``text`` only to
verify row alignment and to compute the UTF-8 byte length for the size bucket;
spans are matched on Python character offsets into the original ``str``.

Two input modes::

    # separate gold and prediction files (OPF predictions.jsonl shape works)
    cd v5.1 && ../.venv/bin/python -m eval.score \\
        --gold v5oai/runs/.../edge_mapped.jsonl \\
        --pred v5oai/runs/.../edge_mapped.predictions.jsonl \\
        --out results/edge.score.json

    # one file per row with gold ``spans`` and predicted ``predicted_spans``
    cd v5.1 && ../.venv/bin/python -m eval.score --rows rows.jsonl --out score.json
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Mapping, Sequence

import numpy as np

from .actions import evaluate_actions
from .match import (
    MATCHERS,
    OTHER,
    Span,
    aggregate_matches,
    canonical_type,
    dedupe_spans,
    load_taxonomy,
    macro_summary,
    match_spans,
    require_types,
    taxonomy_sha256,
)

EVAL_VERSION = "5.1.2"
BUCKETS = (
    ("le_2k", 2048),
    ("2k_8k", 8192),
    ("8k_64k", 65536),
    ("64k_128k", 131072),
)
BUCKET_NAMES = tuple(name for name, _ in BUCKETS) + ("gt_128k",)
GOLD_FIELDS = ("spans", "gold_spans", "gold")
PRED_FIELDS = ("predicted_spans", "findings", "predictions")
MAX_ERROR_IDS = 20


def size_bucket(nbytes: int) -> str:
    for name, upper in BUCKETS:
        if nbytes <= upper:
            return name
    return "gt_128k"


def load_jsonl(path: str | Path) -> list[dict]:
    rows: list[dict] = []
    with Path(path).open(encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no}: invalid JSON") from exc
            if not isinstance(row, dict):
                raise ValueError(f"{path}:{line_no}: row must be an object")
            rows.append(row)
    return rows


def _field(row: Mapping, names: Sequence[str]):
    for name in names:
        value = row.get(name)
        if value is not None:
            return value
    return None


def _text(row: Mapping) -> str:
    for key in ("text", "prompt", "content"):
        value = row.get(key)
        if isinstance(value, str):
            return value
    return ""


def _nested(row: Mapping, dotted: str):
    value = row
    for part in dotted.split("."):
        if not isinstance(value, Mapping):
            return None
        value = value.get(part)
    return value


def _explicit_id(row: Mapping) -> str | None:
    for container, keys in (
        (row.get("info"), ("id", "example_id")),
        (row, ("id", "example_id")),
    ):
        if not isinstance(container, Mapping):
            continue
        for key in keys:
            value = container.get(key)
            if value is not None:
                return str(value)
    return None


def _gold_action(row: Mapping):
    value = row.get("action")
    if value is None:
        info = row.get("info")
        value = info.get("action") if isinstance(info, Mapping) else None
    if value is None:
        label = row.get("label")
        value = label.get("action") if isinstance(label, Mapping) else None
    return value


def _pred_action(row: Mapping, single: bool):
    if single:
        return row.get("predicted_action")
    value = row.get("predicted_action")
    return row.get("action") if value is None else value


def _slice(row: Mapping) -> str:
    info = row.get("info")
    value = info.get("slice") if isinstance(info, Mapping) else None
    value = value if value is not None else row.get("slice")
    return str(value) if value is not None else "unknown"


def _coerce_span(item, label=None):
    """Return (label, start, end) or None. Never touches the span surface."""
    if isinstance(item, Mapping) and "start" in item and "end" in item:
        start, end = item["start"], item["end"]
        if label is None:
            label = item.get("type") or item.get("label") or item.get("tag")
    elif isinstance(item, (list, tuple)) and len(item) == 2:
        start, end = item
    elif isinstance(item, (list, tuple)) and len(item) == 3:
        label, start, end = item
    else:
        return None

    if label is None or not str(label).strip():
        return None
    if isinstance(start, bool) or isinstance(end, bool):
        return None
    if not isinstance(start, int) or not isinstance(end, int):
        return None
    if start < 0 or end <= start:
        return None
    return str(label), start, end


def _is_allow_span(item) -> bool:
    return (
        isinstance(item, Mapping)
        and str(item.get("action", "")).lower() == "allow"
    )


def _parse_span_groups(value) -> tuple[list[tuple[str, int, int]], int]:
    groups: list[tuple[str, int, int]] = []
    invalid = 0
    if value is None:
        return groups, 0
    if isinstance(value, Mapping):
        for label, offsets in value.items():
            if offsets is None:
                continue
            if isinstance(offsets, Mapping):
                offsets = [offsets]
            if not isinstance(offsets, (list, tuple)):
                invalid += 1
                continue
            for item in offsets:
                if _is_allow_span(item):
                    continue
                span = _coerce_span(item, label=label)
                if span is None:
                    invalid += 1
                else:
                    groups.append(span)
    elif isinstance(value, (list, tuple)):
        for item in value:
            if _is_allow_span(item):
                continue
            span = _coerce_span(item)
            if span is None:
                invalid += 1
            else:
                groups.append(span)
    else:
        invalid += 1
    return groups, invalid


def parse_spans(value, tax: Mapping) -> tuple[list[Span], int]:
    """Parse a spans field into canonical ``Span`` objects.

    Returns (spans, invalid_count). A malformed span is counted and skipped;
    its label or value is never included in an error message.
    """
    groups, invalid = _parse_span_groups(value)
    spans = [Span(canonical_type(label, tax), start, end) for label, start, end in groups]
    return spans, invalid


def _drop_out_of_bounds(spans: Sequence[Span], nchars: int) -> tuple[list[Span], int]:
    kept = [span for span in spans if span.end <= nchars]
    return kept, len(spans) - len(kept)


def _texts_compatible(gold_rows: Sequence[Mapping], pred_rows: Sequence[Mapping]) -> bool:
    for gold, pred in zip(gold_rows, pred_rows):
        left, right = _text(gold), _text(pred)
        # Without both texts, equal row count is not enough to align positionally.
        if not left or not right or left != right:
            return False
    return True


def _new_errors() -> dict[str, list[str]]:
    return {
        "missing_predictions": [],
        "extra_predictions": [],
        "text_mismatch": [],
        "duplicate_ids": [],
    }


def _align(
    gold_rows: Sequence[Mapping],
    pred_rows: Sequence[Mapping],
    single: bool,
) -> tuple[list[tuple[Mapping, Mapping]], str, dict[str, list[str]]]:
    errors = _new_errors()
    if single:
        return [(row, row) for row in gold_rows], "single", errors

    if len(gold_rows) == len(pred_rows) and _texts_compatible(gold_rows, pred_rows):
        return list(zip(gold_rows, pred_rows)), "positional", errors

    gold_ids = [_explicit_id(row) for row in gold_rows]
    pred_ids = [_explicit_id(row) for row in pred_rows]
    if not (all(gold_ids) and all(pred_ids)):
        raise ValueError(
            f"cannot align {len(gold_rows)} gold rows with {len(pred_rows)} "
            "prediction rows: no usable IDs and the texts differ"
        )

    pred_index: dict[str, int] = {}
    for index, row_id in enumerate(pred_ids):
        if row_id in pred_index:
            errors["duplicate_ids"].append(row_id)
            continue
        pred_index[row_id] = index

    pairs: list[tuple[Mapping, Mapping]] = []
    seen: set[str] = set()
    for gold, row_id in zip(gold_rows, gold_ids):
        if row_id in seen:
            errors["duplicate_ids"].append(row_id)
            continue
        seen.add(row_id)
        pred_index_for_row = pred_index.get(row_id)
        if pred_index_for_row is None:
            errors["missing_predictions"].append(row_id)
            pairs.append((gold, {}))
            continue
        pred = pred_rows[pred_index_for_row]
        left, right = _text(gold), _text(pred)
        if left and right and left != right:
            errors["text_mismatch"].append(row_id)
            continue
        pairs.append((gold, pred))

    errors["extra_predictions"].extend(
        row_id for row_id in pred_ids if row_id not in seen
    )
    if gold_rows and pred_rows and not any(pred for _, pred in pairs):
        raise ValueError(
            f"no gold row matched a prediction row by ID "
            f"({len(gold_rows)} gold, {len(pred_rows)} pred)"
        )
    return pairs, "id", errors


def _choose_cluster_field(
    pairs: Sequence[tuple[Mapping, Mapping]], explicit: str | None
) -> str:
    if explicit:
        return explicit
    for field in (
        "info.cluster",
        "info.template",
        "info.family",
        "info.source",
        "info.slice",
        "template",
        "cluster",
        "slice",
    ):
        if all(
            _nested(gold, field) is not None or _nested(pred, field) is not None
            for gold, pred in pairs
        ):
            return field
    return "row"


def _valid_bucket(value) -> str | None:
    return value if value in BUCKET_NAMES else None


def build_records(
    gold_rows: Sequence[Mapping],
    pred_rows: Sequence[Mapping],
    tax: Mapping,
    *,
    single: bool = False,
    cluster_field: str | None = None,
) -> tuple[list[dict], dict, dict]:
    """Align rows and parse spans. Returns (records, alignment meta, errors)."""
    pairs, mode, errors = _align(gold_rows, pred_rows, single)
    field = _choose_cluster_field(pairs, cluster_field)
    records: list[dict] = []
    for index, (gold, pred) in enumerate(pairs):
        gold_spans, gold_invalid = parse_spans(_field(gold, GOLD_FIELDS), tax)
        pred_value = _field(
            pred, PRED_FIELDS if single else (*PRED_FIELDS, "spans")
        )
        pred_spans, pred_invalid = parse_spans(pred_value, tax)

        text = _text(gold) or _text(pred)
        nbytes = len(text.encode("utf-8"))
        # Bounds are always enforced, including when text is missing/empty.
        gold_spans, dropped = _drop_out_of_bounds(gold_spans, len(text))
        gold_invalid += dropped
        pred_spans, dropped = _drop_out_of_bounds(pred_spans, len(text))
        pred_invalid += dropped

        row_id = _explicit_id(gold) or _explicit_id(pred) or f"row-{index}"
        bucket = (
            _valid_bucket(_nested(gold, "info.bucket"))
            or _valid_bucket(_nested(gold, "info.size_bucket"))
            or _valid_bucket(gold.get("bucket"))
            or size_bucket(len(text.encode("utf-8")))
        )
        if field == "row":
            cluster = row_id
        else:
            cluster = _nested(gold, field) or _nested(pred, field) or row_id

        records.append(
            {
                "id": row_id,
                "text_bytes": nbytes,
                "gold": gold_spans,
                "pred": pred_spans,
                "bucket": bucket,
                "slice": _slice(gold),
                "cluster": str(cluster),
                "action_gold": _gold_action(gold),
                "action_pred": _pred_action(pred, single),
                "invalid_gold": gold_invalid,
                "invalid_pred": pred_invalid,
            }
        )

    capped = {
        name: {"count": len(ids), "ids": ids[:MAX_ERROR_IDS]}
        for name, ids in errors.items()
    }
    return records, {"join": mode, "cluster_field": field}, capped


def _type_block(
    pairs: Sequence[tuple[Sequence[Span], Sequence[Span]]],
    matcher: str,
    *,
    include_by_type: bool = True,
) -> dict:
    # One matcher call per document: offsets are document-local.
    micro = aggregate_matches(
        [match_spans(gold, pred, matcher) for gold, pred in pairs], matcher
    )

    # Per-type slices fix the canonical type on both sides. For the untyped
    # exact matcher this makes the slice equal to strict; label confusion is
    # visible in the overall micro number, not inside a type slice.
    types = {span.type for gold, _ in pairs for span in gold if span.type != OTHER}
    types |= {span.type for _, pred in pairs for span in pred if span.type != OTHER}
    by_type = {}
    for kind in sorted(types):
        by_type[kind] = aggregate_matches(
            [
                match_spans(
                    [span for span in gold if span.type == kind],
                    [span for span in pred if span.type == kind],
                    matcher,
                )
                for gold, pred in pairs
            ],
            matcher,
        )
    block = {"micro": micro, "macro": macro_summary(by_type)}
    if include_by_type:
        block["by_type"] = by_type
    return block


def _bucket_blocks(
    records: Sequence[Mapping], matcher: str
) -> dict:
    blocks: dict[str, dict] = {}
    for name in BUCKET_NAMES:
        subset = [row for row in records if row["bucket"] == name]
        if not subset:
            continue
        block = _type_block(
            [(row["gold"], row["pred"]) for row in subset],
            matcher,
            include_by_type=False,
        )
        blocks[name] = {"rows": len(subset), **block}
    return blocks


def _counts(records: Sequence[Mapping]) -> dict:
    return {
        "rows": len(records),
        "rows_with_gold": sum(1 for row in records if row["gold"]),
        "rows_with_pred": sum(1 for row in records if row["pred"]),
        "gold_spans": sum(len(row["gold"]) for row in records),
        "pred_spans": sum(len(row["pred"]) for row in records),
        "gold_other": sum(
            1 for row in records for span in row["gold"] if span.type == OTHER
        ),
        "pred_other": sum(
            1 for row in records for span in row["pred"] if span.type == OTHER
        ),
        "invalid_gold_spans": sum(row.get("invalid_gold", 0) for row in records),
        "invalid_pred_spans": sum(row.get("invalid_pred", 0) for row in records),
        "duplicate_pred_spans": sum(row.get("duplicate_pred", 0) for row in records),
        "rows_with_gold_action": sum(
            1 for row in records if row.get("action_gold") is not None
        ),
        "rows_with_pred_action": sum(
            1 for row in records if row.get("action_pred") is not None
        ),
    }


def _actions(records: Sequence[Mapping]) -> dict | None:
    rows = [
        row for row in records if row.get("action_gold") is not None
    ]
    if not rows:
        return None
    return evaluate_actions(
        [str(row["action_gold"]) for row in rows],
        [row.get("action_pred") for row in rows],
        groups={
            "bucket": [row["bucket"] for row in rows],
            "slice": [row["slice"] for row in rows],
        },
    )


def cluster_bootstrap_f1(
    records: Sequence[Mapping], *, n_boot: int = 1000, seed: int = 0
) -> dict | None:
    """Paired cluster bootstrap of strict typed micro F1.

    Clusters are resampled with replacement; rows inside a cluster stay
    together. Percentile 95% interval. Null when fewer than two clusters.
    """
    if n_boot <= 0:
        return None

    clusters: dict[str, list[int]] = {}
    for index, row in enumerate(records):
        clusters.setdefault(str(row.get("cluster") or row["id"]), []).append(index)
    cluster_count = len(clusters)

    row_tp: list[int] = []
    row_pred: list[int] = []
    row_gold: list[int] = []
    for row in records:
        gold = Counter(
            (span.type, span.start, span.end)
            for span in row["gold"]
            if span.type != OTHER
        )
        pred = Counter((span.type, span.start, span.end) for span in row["pred"])
        row_tp.append(sum((gold & pred).values()))
        row_pred.append(sum(pred.values()))
        row_gold.append(sum(gold.values()))

    def f1(tp: int, n_pred: int, n_gold: int) -> float | None:
        if n_pred == 0 or n_gold == 0:
            return None
        precision = tp / n_pred
        recall = tp / n_gold
        if precision + recall == 0:
            return None
        return 2 * precision * recall / (precision + recall)

    point = f1(sum(row_tp), sum(row_pred), sum(row_gold))

    ordered = sorted(clusters)
    cluster_tp = [sum(row_tp[i] for i in clusters[key]) for key in ordered]
    cluster_pred = [sum(row_pred[i] for i in clusters[key]) for key in ordered]
    cluster_gold = [sum(row_gold[i] for i in clusters[key]) for key in ordered]

    result = {
        "statistic": "strict_typed_micro_f1",
        "matcher": "strict",
        "typed": True,
        "point": None if point is None else round(point, 6),
        "n_boot": n_boot,
        "seed": seed,
        "clusters": cluster_count,
        "ci95": None,
        "resamples_used": 0,
        "resamples_skipped": 0,
    }
    if cluster_count < 2:
        result["reason"] = "fewer than 2 clusters"
        return result

    rng = np.random.default_rng(seed)
    values: list[float] = []
    skipped = 0
    for _ in range(n_boot):
        pick = rng.integers(0, cluster_count, cluster_count)
        score = f1(
            sum(cluster_tp[int(i)] for i in pick),
            sum(cluster_pred[int(i)] for i in pick),
            sum(cluster_gold[int(i)] for i in pick),
        )
        if score is None:
            skipped += 1
        else:
            values.append(score)

    result["resamples_skipped"] = skipped
    result["resamples_used"] = len(values)
    if values:
        low, high = np.percentile(values, [2.5, 97.5])
        result["ci95"] = [round(float(low), 6), round(float(high), 6)]
    else:
        result["reason"] = "no resample had a defined F1"
    return result


def _dedupe_rows(records: Sequence[Mapping]) -> list[dict]:
    """Dedupe identical predictions inside each document, never across rows."""
    cleaned: list[dict] = []
    for row in records:
        copy = dict(row)
        copy["pred"] = dedupe_spans(row["pred"])
        copy["duplicate_pred"] = len(row["pred"]) - len(copy["pred"])
        cleaned.append(copy)
    return cleaned


def score_rows(
    records: Sequence[Mapping],
    tax: Mapping,
    *,
    bootstrap: int = 1000,
    seed: int = 0,
) -> dict:
    """Score already-aligned rows. Each row needs gold/pred Span lists."""
    if not records:
        raise ValueError("no rows to score")
    records = _dedupe_rows(records)

    pairs = [(row["gold"], row["pred"]) for row in records]
    spans: dict[str, dict] = {}
    for matcher in MATCHERS:
        block = _type_block(pairs, matcher)
        block["by_bucket"] = _bucket_blocks(records, matcher)
        spans[matcher] = block

    return {
        "eval_version": EVAL_VERSION,
        "taxonomy": {
            "version": tax["taxonomy_version"],
            "sha256": tax["sha256"],
            "other": OTHER,
        },
        "n_rows": len(records),
        "spans": spans,
        "actions": _actions(records),
        "bootstrap": cluster_bootstrap_f1(records, n_boot=bootstrap, seed=seed),
        "counts": _counts(records),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--rows", help="one JSONL with gold and predicted spans")
    source.add_argument("--gold", help="gold JSONL")
    parser.add_argument("--pred", help="prediction JSONL (required with --gold)")
    parser.add_argument("--out", help="write JSON here instead of stdout")
    parser.add_argument("--taxonomy", default=None, help="taxonomy.yaml path")
    parser.add_argument("--cluster-key", default=None, help="dotted cluster field")
    parser.add_argument(
        "--bootstrap", type=int, default=1000, help="cluster bootstrap resamples"
    )
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument(
        "--require-types",
        default=None,
        metavar="AADHAAR,PAN,...",
        help="comma-separated canonical types that must exist and be reachable",
    )
    parser.add_argument("--indent", type=int, default=2)
    args = parser.parse_args(argv)

    tax = load_taxonomy(args.taxonomy) if args.taxonomy else load_taxonomy()
    if args.require_types:
        required = [name.strip() for name in args.require_types.split(",") if name.strip()]
        try:
            require_types(tax, required)
        except ValueError as exc:
            parser.error(str(exc))

    if args.rows:
        if args.pred:
            parser.error("--pred cannot be combined with --rows")
        gold_rows = load_jsonl(args.rows)
        pred_rows = gold_rows
        single = True
    else:
        if not args.pred:
            parser.error("--pred is required with --gold")
        gold_rows = load_jsonl(args.gold)
        pred_rows = load_jsonl(args.pred)
        single = False

    records, meta, errors = build_records(
        gold_rows,
        pred_rows,
        tax,
        single=single,
        cluster_field=args.cluster_key,
    )
    output = score_rows(records, tax, bootstrap=args.bootstrap, seed=args.seed)
    output["params"] = {
        "join": meta["join"],
        "cluster_field": meta["cluster_field"],
        "bootstrap": args.bootstrap,
        "seed": args.seed,
        "taxonomy_sha256": taxonomy_sha256(tax),
    }
    output["errors"] = errors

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
