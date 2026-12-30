#!/usr/bin/env python3
"""Score dev500 stacks, ablations, over-blocking and latency.

Reads:
  data/dev500/dev500.jsonl
  results/dev500-{rules,gliner,slm,mobert8}.jsonl
  results/dev500-timings.jsonl
  results/dev500-opf.jsonl
  results/dev500-opf-timings.jsonl
Writes:
  results/dev500-scorecard.json
"""
from __future__ import annotations

import argparse
import json
import math
import os
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval.composed import compose, load_mobert8_scores, load_prediction_set  # noqa: E402
from eval.match import canonical_type, load_taxonomy, match_spans, Span  # noqa: E402
from eval.score import size_bucket, score_rows  # noqa: E402
from eval.actions import evaluate_actions  # noqa: E402
from serve.app import highest_severity, severity_distribution  # noqa: E402
from serve.cascade import fast_policy_action  # noqa: E402
from serve.fusion import MASKABLE, cover, fuse  # noqa: E402
from serve.mobert8_adapter import DEFAULT_RUN, DEFAULT_THRESHOLDS, mobert8_severity  # noqa: E402
from serve.model_filter import prompt_has_injection_hint, prompt_has_pii_hint  # noqa: E402

GOLD_PATH = ROOT / "data/dev500/dev500.jsonl"
RESULTS = ROOT / "results"
MOBERT8_RUN = Path(
    os.environ.get("DGATE_MOBERT8_RUN") or DEFAULT_RUN
)
def _thresholds() -> dict[str, float]:
    try:
        export = json.loads((MOBERT8_RUN / "onnx/export.json").read_text(encoding="utf-8"))
        return {**DEFAULT_THRESHOLDS, **{k: float(v) for k, v in (export.get("thresholds") or {}).items()}}
    except Exception:
        return dict(DEFAULT_THRESHOLDS)


THRESHOLDS = _thresholds()


def load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        raise FileNotFoundError(f"required artifact missing: {path}")
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def pct(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, math.ceil(q * len(ordered)) - 1))
    return ordered[index]


def timing_stats(values: list[float]) -> dict:
    if not values:
        return {"n": 0, "mean_ms": None, "p50_ms": None, "p95_ms": None}
    return {
        "n": len(values),
        "mean_ms": round(statistics.fmean(values), 2),
        "p50_ms": round(statistics.median(values), 2),
        "p95_ms": round(pct(values, 0.95), 2),
        "max_ms": round(max(values), 2),
    }


def span_summary(records: list[dict], tax: dict, *, bootstrap: int = 0) -> dict:
    if not records:
        return {}
    out = score_rows(records, tax, bootstrap=bootstrap)
    return {
        "strict": out["spans"]["strict"]["micro"],
        "exact": out["spans"]["exact"]["micro"],
        "containment": out["spans"]["containment"]["micro"],
        "bootstrap": out.get("bootstrap"),
    }


def action_summary(records: list[dict]) -> dict:
    if not records:
        return {}
    rows = [r for r in records if r.get("action_gold") is not None]
    if not rows:
        return {}
    return evaluate_actions(
        [str(r["action_gold"]) for r in rows],
        [r.get("action_pred") for r in rows],
    )


def compact_span(micro: dict) -> dict:
    return {
        "precision": micro.get("precision"),
        "recall": micro.get("recall"),
        "f1": micro.get("f1"),
        "precision_ci95": micro.get("precision_ci"),
        "recall_ci95": micro.get("recall_ci"),
        "gold": micro.get("gold"),
        "pred": micro.get("pred"),
        "tp": micro.get("tp_p"),
    }


def compact_action(actions: dict) -> dict:
    if not actions:
        return {}
    return {
        "action_accuracy": actions["action_accuracy"]["rate"],
        "action_accuracy_ci95": actions["action_accuracy"]["ci95"],
        "leak": actions["leak"]["rate"],
        "leak_ci95": actions["leak"]["ci95"],
        "over_block": actions["over_block"]["rate"],
        "over_mask": actions["over_mask"]["rate"],
        "correct_mask": actions["correct_mask"]["rate"],
        "correct_block": actions["correct_block"]["rate"],
        "matrix": actions["matrix"],
        "leak_count": actions["leak"]["count"],
        "over_block_count": actions["over_block"]["count"],
    }


def eval_records(records: list[dict], tax: dict, *, bootstrap: int = 0) -> dict:
    spans = span_summary(records, tax, bootstrap=bootstrap)
    actions = action_summary(records)
    span_payload = {k: compact_span(spans[k]) for k in ("strict", "exact", "containment") if k in spans}
    if "bootstrap" in spans:
        span_payload["bootstrap"] = spans["bootstrap"]
    return {
        "n": len(records),
        "spans": span_payload,
        "actions": compact_action(actions),
    }


def make_pred_set(
    name: str,
    findings_by_id: dict[str, list[dict]],
    *,
    failed: set[str] | None = None,
) -> dict:
    return {
        "path": name,
        "rows": len(findings_by_id),
        "findings": {f"id:{k}": v for k, v in findings_by_id.items()},
        "detectors": {name: sum(len(v) for v in findings_by_id.values())},
        "invalid_spans": 0,
        "matched": len(findings_by_id),
        "unmatched": 0,
        "failed": set(failed or set()),
        "error": None,
    }


def gate_decisions(gold: list[dict], sets: dict[str, dict], mobert8_scores: dict[str, dict]) -> tuple[list[bool], list[bool], list[str]]:
    """Return old gate, new gate, and reason per row."""
    old, new, reasons = [], [], []
    for row in gold:
        key = f"id:{row['id']}"
        text = str(row["text"])
        fast = list(sets["rules"]["findings"].get(key, [])) + list(
            sets["gliner"]["findings"].get(key, [])
        )
        if fast:
            old.append(True)
            action, error = fast_policy_action(text, fast, profile="code", costs=ROOT / "policy/costs.yaml")
            if error or action == "block":
                new.append(False)
                reasons.append("fast_block")
            else:
                new.append(True)
                reasons.append("fast_mask")
            continue
        scores = mobert8_scores.get(key)
        mo_non_none = False
        if scores:
            sev = mobert8_severity(scores, THRESHOLDS)
            mo_non_none = highest_severity(sev) != "none"
        if mo_non_none:
            old.append(True)
        else:
            old.append(False)
        if prompt_has_injection_hint(text):
            new.append(True)
            reasons.append("lexical_hint")
        elif prompt_has_pii_hint(text):
            new.append(True)
            reasons.append("pii_hint")
        elif mo_non_none:
            new.append(True)
            reasons.append("mobert8_hint")
        else:
            new.append(False)
            reasons.append("no_hint")
    return old, new, reasons


def opf_records(gold: list[dict], tax: dict, opf_findings: dict[str, list[dict]]) -> list[dict]:
    records = []
    for row in gold:
        text = str(row["text"])
        surface = text
        raw = opf_findings.get(row["id"], [])
        findings = []
        for item in raw:
            kind = canonical_type(item["type"], tax)
            if kind == "OTHER":
                continue
            findings.append({
                "type": kind,
                "start": int(item["start"]),
                "end": int(item["end"]),
                "detector": item.get("detector", "opf:span"),
            })
        typed, _ = cover(surface, findings)
        sev = severity_distribution(typed)
        result = fuse(surface, findings, sev)
        pred = []
        for finding in result["findings"]:
            kind = canonical_type(finding["type"], tax)
            if kind != "OTHER":
                pred.append(Span(kind, int(finding["start"]), int(finding["end"])))
        records.append({
            "id": row["id"],
            "gold": [
                Span(canonical_type(s["type"], tax), int(s["start"]), int(s["end"]))
                for s in row.get("spans", [])
                if str(s.get("action", "")).lower() != "allow"
                and canonical_type(s["type"], tax) != "OTHER"
            ],
            "pred": pred,
            "bucket": size_bucket(len(text.encode("utf-8"))),
            "slice": row.get("family", "unknown"),
            "cluster": row.get("template_id", row["id"]),
            "action_gold": row["label"]["action"],
            "action_pred": result["action"],
            "invalid_gold": 0,
            "invalid_pred": 0,
        })
    return records


def by_group(records: list[dict], meta: dict[str, dict], key: str, tax: dict) -> dict:
    groups: dict[str, list[dict]] = defaultdict(list)
    for rec in records:
        value = meta.get(rec["id"], {}).get(key)
        if value is None:
            value = "none"
        groups[str(value)].append(rec)
    return {name: eval_records(rows, tax) for name, rows in sorted(groups.items())}


def by_slice(records: list[dict], tax: dict) -> dict:
    groups: dict[str, list[dict]] = defaultdict(list)
    for rec in records:
        groups[str(rec.get("slice", "unknown"))].append(rec)
    return {name: eval_records(rows, tax) for name, rows in sorted(groups.items())}



def secret_leak_metrics(gold: list[dict], final_records: dict[str, dict], tax: dict) -> dict:
    secret_rows = 0
    secret_spans = 0
    leak_spans = 0
    for row in gold:
        spans = [
            s for s in row.get("spans", [])
            if canonical_type(s["type"], tax) == "SECRET"
            and str(s.get("action", "")).lower() != "allow"
        ]
        if not spans:
            continue
        secret_rows += 1
        rec = final_records[row["id"]]
        for span in spans:
            secret_spans += 1
            if rec["action_pred"] == "block":
                continue
            if rec["action_pred"] == "allow":
                leak_spans += 1
                continue
            if not any(
                p.start <= int(span["start"]) and int(span["end"]) <= p.end
                for p in rec["pred"]
            ):
                leak_spans += 1
    return {
        "secret_rows": secret_rows,
        "secret_spans": secret_spans,
        "leak_spans": leak_spans,
        "leak_rate": round(leak_spans / secret_spans, 6) if secret_spans else None,
    }

def main(argv: list[str] | None = None) -> int:
    argparse.ArgumentParser(description="Score dev500 stacks and write the benchmark report").parse_args(argv)
    tax = load_taxonomy()
    gold = load_jsonl(GOLD_PATH)
    meta = {row["id"]: row for row in gold}
    sets = {
        name: load_prediction_set(RESULTS / f"dev500-{name}.jsonl")
        for name in ("rules", "gliner", "slm")
    }
    mobert8_scores, mobert8_info = load_mobert8_scores(RESULTS / "dev500-mobert8.jsonl")
    timings = {r["id"]: r for r in load_jsonl(RESULTS / "dev500-timings.jsonl")}
    opf_rows = {r["id"]: r for r in load_jsonl(RESULTS / "dev500-opf.jsonl")}
    opf_timings = {r["id"]: r for r in load_jsonl(RESULTS / "dev500-opf-timings.jsonl")}
    missing = [
        label for label, data in (
            ("timings", timings), ("opf", opf_rows), ("opf_timings", opf_timings),
            ("mobert8", mobert8_scores),
            ("rules", sets["rules"].get("findings")),
            ("gliner", sets["gliner"].get("findings")),
            ("slm", sets["slm"].get("findings")),
        ) if not data
    ]
    missing.extend(
        name
        for name in ("rules", "gliner", "slm")
        if sets[name].get("error") and name not in missing
    )
    if missing:
        raise SystemExit("required dev500 artifacts missing/empty: " + ", ".join(missing))

    old_gates, gates, gate_reasons = gate_decisions(gold, sets, mobert8_scores)
    gate_by_id = {row["id"]: gates[i] for i, row in enumerate(gold)}
    old_gate_by_id = {row["id"]: old_gates[i] for i, row in enumerate(gold)}
    reason_by_id = {row["id"]: gate_reasons[i] for i, row in enumerate(gold)}
    slm_gated_findings = {
        row["id"]: (
            sets["slm"]["findings"].get(f"id:{row['id']}", [])
            if gate_by_id[row["id"]]
            else []
        )
        for row in gold
    }
    slm_failed = {
        key for key in sets["slm"].get("failed", set())
        if key.startswith("id:") and gate_by_id.get(key[3:], False)
    }
    sets_gated = dict(sets)
    sets_gated["slm-gated"] = make_pred_set("slm-gated", slm_gated_findings, failed=slm_failed)
    slm_old_findings = {
        row["id"]: (
            sets["slm"]["findings"].get(f"id:{row['id']}", [])
            if old_gates[i]
            else []
        )
        for i, row in enumerate(gold)
    }
    sets_gated["slm-old-gated"] = make_pred_set(
        "slm-old-gated", slm_old_findings,
        failed={key for key in sets["slm"].get("failed", set())
                if key.startswith("id:") and old_gate_by_id.get(key[3:], False)},
    )

    stacks = {
        "rules": (["rules"], False),
        "rules_gliner": (["rules", "gliner"], False),
        "rules_gliner_mobert8": (["rules", "gliner"], True),
        "rules_gliner_slm": (["rules", "gliner", "slm"], False),
        "full_ungated": (["rules", "gliner", "slm"], True),
        "full_default_old_gate": (["rules", "gliner", "slm-old-gated"], True),
        "full_default_gated": (["rules", "gliner", "slm-gated"], False),
    }
    out_records: dict[str, list[dict]] = {}
    for name, (members, use_mobert8) in stacks.items():
        pred_sets = [sets[m] if m in sets else sets_gated[m] for m in members]
        records, _summary = compose(
            gold,
            pred_sets,
            tax,
            mobert8_scores if use_mobert8 else None,
            THRESHOLDS if use_mobert8 else None,
        )
        out_records[name] = records

    opf_set = make_pred_set("opf", {row["id"]: opf_rows.get(row["id"], {}).get("findings", []) for row in gold})
    opf_rec = opf_records(gold, tax, {rid: r.get("findings", []) for rid, r in opf_rows.items()})

    # Latency
    timings_rows = []
    for row in gold:
        rec = timings.get(row["id"], {})
        opf = opf_timings.get(row["id"], {})
        timings_rows.append({
            "id": row["id"],
            "bytes": len(row["text"].encode("utf-8")),
            "bucket": size_bucket(len(row["text"].encode("utf-8"))),
            **rec.get("timings", {}),
            "opf_ms": opf.get("opf_ms"),
            "gate_slm": gate_by_id[row["id"]],
        })
    # For default dgate latency, Mobert8 runs only when rules+gliner has no finding
    # (or scan calls prompt_severity on none/low), and SLM only when gate allows.
    fast_has = {}
    for row in gold:
        key = f"id:{row['id']}"
        fast_has[row["id"]] = bool(
            sets["rules"]["findings"].get(key) or sets["gliner"]["findings"].get(key)
        )
    hint_ids = {
        row["id"] for row in gold
        if not fast_has[row["id"]] and (
            prompt_has_injection_hint(str(row["text"]))
            or prompt_has_pii_hint(str(row["text"]))
        )
    }
    for t in timings_rows:
        rid = t["id"]
        t["default_ms"] = (
            t.get("rules_ms", 0.0)
            + t.get("gliner_ms", 0.0)
            + (0.0 if (fast_has[rid] or rid in hint_ids) else t.get("mobert8_ms", 0.0))
            + (t.get("slm_ms", 0.0) if gate_by_id[rid] else 0.0)
        )
        t["old_default_ms"] = (
            t.get("rules_ms", 0.0)
            + t.get("gliner_ms", 0.0)
            + (0.0 if fast_has[rid] else t.get("mobert8_ms", 0.0))
            + (t.get("slm_ms", 0.0) if old_gate_by_id[rid] else 0.0)
        )
        t["rules_gliner_mobert8_ms"] = (
            t.get("rules_ms", 0.0)
            + t.get("gliner_ms", 0.0)
            + t.get("mobert8_ms", 0.0)
        )
        t["all_ungated_ms"] = (
            t.get("rules_ms", 0.0)
            + t.get("gliner_ms", 0.0)
            + t.get("mobert8_ms", 0.0)
            + t.get("slm_ms", 0.0)
        )

    def lat(key: str) -> dict:
        return timing_stats([t[key] for t in timings_rows if t.get(key) is not None])

    latency = {
        "layers": {
            "rules": lat("rules_ms"),
            "gliner": lat("gliner_ms"),
            "mobert8": lat("mobert8_ms"),
            "slm": lat("slm_ms"),
            "opf": lat("opf_ms"),
        },
        "stacks": {
            "rules": lat("rules_ms"),
            "rules_gliner": timing_stats([
                t.get("rules_ms", 0.0) + t.get("gliner_ms", 0.0) for t in timings_rows
            ]),
            "rules_gliner_mobert8": lat("rules_gliner_mobert8_ms"),
            "all_ungated": lat("all_ungated_ms"),
            "full_default_old_gate": lat("old_default_ms"),
            "full_default_gated": lat("default_ms"),
        },
        "by_bucket": {},
    }
    for bucket in sorted({t["bucket"] for t in timings_rows}):
        rows = [t for t in timings_rows if t["bucket"] == bucket]
        latency["by_bucket"][bucket] = {
            "n": len(rows),
            "rules": timing_stats([t.get("rules_ms", 0.0) for t in rows]),
            "gliner": timing_stats([t.get("gliner_ms", 0.0) for t in rows]),
            "mobert8": timing_stats([t.get("mobert8_ms", 0.0) for t in rows]),
            "slm_all": timing_stats([t.get("slm_ms", 0.0) for t in rows]),
            "slm_ran": timing_stats([
                t.get("slm_ms", 0.0) for t in rows if t["gate_slm"]
            ]),
            "opf": timing_stats([t["opf_ms"] for t in rows if t.get("opf_ms") is not None]),
            "full_default": timing_stats([t["default_ms"] for t in rows]),
            "full_old_default": timing_stats([t["old_default_ms"] for t in rows]),
        }

    # Metrics per stack
    stack_metrics = {}
    for name, records in out_records.items():
        metrics = eval_records(records, tax, bootstrap=200)
        metrics["by_slice"] = by_slice(records, tax)
        metrics["by_difficulty"] = by_group(records, meta, "difficulty", tax)
        metrics["by_length"] = by_group(records, meta, "length_class", tax)
        metrics["by_type"] = {}
        # per-type strict-ish (typed exact) counts
        types = sorted({
            span.type
            for row in records for span in row["gold"]
            if span.type != "OTHER"
        })
        for kind in types:
            tp = sum(
                1 for row in records
                for span in row["gold"]
                if span.type == kind and span in row["pred"]
            )
            gold_n = sum(
                1 for row in records for span in row["gold"] if span.type == kind
            )
            pred_n = sum(
                1 for row in records for span in row["pred"] if span.type == kind
            )
            metrics["by_type"][kind] = {
                "gold": gold_n,
                "pred": pred_n,
                "tp": tp,
                "recall": round(tp / gold_n, 4) if gold_n else None,
                "precision": round(tp / pred_n, 4) if pred_n else None,
            }
        stack_metrics[name] = metrics

    opf_metrics = eval_records(opf_rec, tax)
    opf_metrics["by_slice"] = by_slice(opf_rec, tax)
    opf_metrics["by_difficulty"] = by_group(opf_rec, meta, "difficulty", tax)
    opf_metrics["by_length"] = by_group(opf_rec, meta, "length_class", tax)
    opf_allow = [r for r in opf_rec if r["action_gold"] == "allow"]
    opf_metrics["allow_any_prediction"] = {
        "n": len(opf_allow),
        "with_span": sum(1 for r in opf_allow if r["pred"]),
        "rows": sum(1 for r in opf_allow if r["pred"]),
        "rate": round(sum(1 for r in opf_allow if r["pred"]) / max(1, len(opf_allow)), 4),
        "with_secret": sum(
            1 for r in opf_allow if any(s.type == "SECRET" for s in r["pred"])
        ),
    }

    # Benign trap breakdown
    def trap_breakdown(records: list[dict]) -> dict:
        groups: dict[str, dict] = {}
        for row in gold:
            if row["slice"] != "benign_traps":
                continue
            rid = row["id"]
            rec = next(r for r in records if r["id"] == rid)
            kind = row.get("trap_kind") or "unknown"
            item = groups.setdefault(kind, {"n": 0, "allow": 0, "mask": 0, "block": 0, "examples": []})
            item["n"] += 1
            item[rec["action_pred"]] = item.get(rec["action_pred"], 0) + 1
        return groups

    trap_breakdowns = {
        name: trap_breakdown(out_records[name])
        for name in ("rules", "rules_gliner", "full_default_gated")
    }

    # Injection breakdown
    def injection_breakdown(records: list[dict]) -> dict:
        groups: dict[str, dict] = {}
        for row in gold:
            if row["slice"] != "injection":
                continue
            rec = next(r for r in records if r["id"] == row["id"])
            sub = row["template_id"].split(".")[-1]
            key = f"{sub}/{row['difficulty']}"
            item = groups.setdefault(key, {"n": 0, "blocked": 0, "allow": 0, "mask": 0})
            item["n"] += 1
            item[rec["action_pred"]] = item.get(rec["action_pred"], 0) + 1
            if rec["action_pred"] == "block":
                item["blocked"] += 1
        return groups

    injection_breakdowns = {
        name: injection_breakdown(out_records[name])
        for name in ("rules", "rules_gliner", "full_default_gated")
    }

    # Secret leak breakdown by family (from template id)
    def secret_breakdown(records: list[dict]) -> dict:
        groups: dict[str, dict] = {}
        for row in gold:
            if row["slice"] != "secret":
                continue
            rec = next(r for r in records if r["id"] == row["id"])
            fam = row["template_id"].split(".")[-1]
            item = groups.setdefault(fam, {"n": 0, "block": 0, "mask": 0, "allow": 0})
            item["n"] += 1
            item[rec["action_pred"]] = item.get(rec["action_pred"], 0) + 1
        return groups

    secret_breakdowns = {
        name: secret_breakdown(out_records[name])
        for name in ("rules", "rules_gliner", "full_default_gated")
    }
    secret_breakdowns["opf"] = secret_breakdown(opf_rec)

    # SLM / Mobert8 contribution
    slm_all = sets["slm"]["findings"]
    slm_contrib = []
    for row in gold:
        rid = row["id"]
        key = f"id:{rid}"
        base = {
            "rules": sets["rules"]["findings"].get(key, []),
            "gliner": sets["gliner"]["findings"].get(key, []),
        }
        slm_f = slm_all.get(key, [])
        m_fast = mobert8_scores.get(key)
        sev = mobert8_severity(m_fast, THRESHOLDS) if m_fast else {}
        slm_contrib.append({
            "id": rid,
            "slice": row["slice"],
            "slm_findings": len(slm_f),
            "gate": gate_by_id[rid],
            "mobert8_outcome": highest_severity(sev) if sev else "none",
        })
    slm_summary = {
        "rows_with_slm_gate": sum(1 for r in slm_contrib if r["gate"]),
        "rows_skipped": sum(1 for r in slm_contrib if not r["gate"]),
        "rows_skipped_old_gate": sum(1 for g in old_gates if not g),
        "skip_reasons": dict(Counter(reason_by_id.values())),
        "slm_findings_total": sum(r["slm_findings"] for r in slm_contrib),
        "rows_with_slm_findings": sum(1 for r in slm_contrib if r["slm_findings"]),
        "by_slice_gate": dict(Counter(r["slice"] for r in slm_contrib if r["gate"])),
        "by_slice_skipped": dict(Counter(r["slice"] for r in slm_contrib if not r["gate"])),
        "mobert8_outcomes_fast_empty": {},
    }
    m_counts = Counter()
    for row in gold:
        rid = row["id"]
        if fast_has[rid]:
            continue
        key = f"id:{rid}"
        if key in mobert8_scores:
            m_counts[highest_severity(mobert8_severity(mobert8_scores[key], THRESHOLDS))] += 1
    slm_summary["mobert8_outcomes_fast_empty"] = dict(m_counts)

    # Secret full-value leak for the final default stack
    final_records = {r["id"]: r for r in out_records["full_default_gated"]}
    secret_leak = secret_leak_metrics(gold, final_records, tax)

    # Dataset summary
    dataset = {
        "rows": len(gold),
        "bytes_total": sum(len(r["text"].encode("utf-8")) for r in gold),
        "by_slice": dict(Counter(r["slice"] for r in gold)),
        "by_difficulty": dict(Counter(r["difficulty"] for r in gold)),
        "by_length_class": dict(Counter(r["length_class"] for r in gold)),
        "size_buckets": dict(Counter(size_bucket(len(r["text"].encode("utf-8"))) for r in gold)),
        "actions": dict(Counter(r["label"]["action"] for r in gold)),
        "gold_spans": sum(len([s for s in r["spans"] if canonical_type(s["type"], tax) != "OTHER"]) for r in gold),
        "gold_types": dict(Counter(
            canonical_type(s["type"], tax)
            for r in gold for s in r["spans"]
            if canonical_type(s["type"], tax) != "OTHER"
        )),
    }

    mobert8_info = dict(mobert8_info)
    mobert8_info["matched"] = sum(1 for row in gold if f"id:{row['id']}" in mobert8_scores)
    mobert8_info["thresholds"] = THRESHOLDS
    result = {
        "dataset": dataset,
        "stacks": stack_metrics,
        "opf": opf_metrics,
        "latency": latency,
        "trap_breakdown": trap_breakdowns,
        "injection_breakdown": injection_breakdowns,
        "secret_breakdown": secret_breakdowns,
        "slm_summary": slm_summary,
        "secret_leak": secret_leak,
        "mobert8_info": mobert8_info,
        "params": {
            "taxonomy_version": tax["taxonomy_version"],
            "mobert8_thresholds": THRESHOLDS,
        },
    }
    (RESULTS / "dev500-scorecard.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    write_markdown(result)
    print(json.dumps({
        "rows": len(gold),
        "stacks": {
            k: {
                "strict_f1": v["spans"]["strict"]["f1"],
                "exact_f1": v["spans"]["exact"]["f1"],
                "containment_f1": v["spans"]["containment"]["f1"],
                "action_accuracy": v["actions"].get("action_accuracy"),
                "leak": v["actions"].get("leak"),
                "over_block": v["actions"].get("over_block"),
            }
            for k, v in stack_metrics.items()
        },
        "opf": {
            "strict_f1": opf_metrics["spans"]["strict"]["f1"],
            "exact_f1": opf_metrics["spans"]["exact"]["f1"],
            "containment_f1": opf_metrics["spans"]["containment"]["f1"],
            "action_accuracy": opf_metrics["actions"].get("action_accuracy"),
            "allow_any_prediction": opf_metrics["allow_any_prediction"],
        },
        "secret_leak": secret_leak,
        "latency": {
            "layers": {k: v.get("p95_ms") for k, v in latency["layers"].items()},
            "stacks": {k: v.get("p95_ms") for k, v in latency["stacks"].items()},
        },
    }, indent=2, sort_keys=True))
    return 0


def _fmt(v) -> str:
    if v is None:
        return "—"
    if isinstance(v, float):
        return f"{v:.3f}"
    return str(v)


def _table(headers: list[str], rows: list[list[str]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")
    return lines


def write_markdown(result: dict) -> None:
    ds = result["dataset"]
    lines = [
        "# dev500: unseen developer-prompt benchmark",
        "",
        "500 freshly authored developer prompts (code review, logs, configs, SQL,",
        "support tickets, JSON/YAML, shell, incident notes). No prompt is copied from",
        "the v5.1 edge/pilot corpora; all values are synthetic and not real.",
        "",
        "## Dataset",
        "",
        f"- Rows: **{ds['rows']}**, total text: **{ds['bytes_total'] / 1024:.1f} KB**",
        f"- Slice: {ds['by_slice']}",
        f"- Difficulty: {ds['by_difficulty']}",
        f"- Length class: {ds['by_length_class']}",
        f"- Size buckets: {ds['size_buckets']}",
        f"- Gold actions: {ds['actions']}",
        f"- Gold scored spans: **{ds['gold_spans']}**",
        "",
        "Gold conventions: PII value only; env assignment value only; AWS pair as",
        "the two-line pair; DB URI full URI; PEM full block; JWT/bearer token only;",
        "injection spans map to OTHER and drive action only.",
        "",
        "## Headline",
        "",
    ]
    rows = []
    for name in ("rules", "rules_gliner", "rules_gliner_mobert8", "rules_gliner_slm", "full_ungated", "full_default_old_gate", "full_default_gated"):
        m = result["stacks"][name]
        a = m["actions"]
        rows.append([
            name,
            _fmt(m["spans"]["strict"]["precision"]),
            _fmt(m["spans"]["strict"]["recall"]),
            _fmt(m["spans"]["strict"]["f1"]),
            _fmt(m["spans"]["exact"]["f1"]),
            _fmt(m["spans"]["containment"]["f1"]),
            _fmt(a.get("action_accuracy")),
            _fmt(a.get("leak")),
            _fmt(a.get("over_block")),
            _fmt(a.get("over_mask")),
        ])
    lines += _table(
        ["System", "Strict P", "Strict R", "Strict F1", "Exact F1", "Contain F1", "Action acc", "Leak", "Over-block", "Over-mask"],
        rows,
    )
    lines += [""]
    o = result["opf"]
    oa = o["actions"]
    lines += _table(
        ["OPF base (+v5.1 action policy)", "Strict P", "Strict R", "Strict F1", "Exact F1", "Contain F1", "Action acc", "Leak", "Over-block", "Allow rows with span"],
        [[
            "opf_base",
            _fmt(o["spans"]["strict"]["precision"]),
            _fmt(o["spans"]["strict"]["recall"]),
            _fmt(o["spans"]["strict"]["f1"]),
            _fmt(o["spans"]["exact"]["f1"]),
            _fmt(o["spans"]["containment"]["f1"]),
            _fmt(oa.get("action_accuracy")),
            _fmt(oa.get("leak")),
            _fmt(oa.get("over_block")),
            _fmt(o["allow_any_prediction"]["rate"]),
        ]],
    )
    lines += ["", "## Per-slice action accuracy / span F1", ""]
    slices = sorted({s for m in result["stacks"].values() for s in m["by_slice"]})
    rows = []
    for sl in slices:
        row = [sl]
        for name in ("rules", "rules_gliner", "full_default_gated"):
            m = result["stacks"][name]["by_slice"].get(sl, {})
            a = m.get("actions", {})
            row += [
                _fmt(a.get("action_accuracy")),
                _fmt(a.get("leak")),
                _fmt(m.get("spans", {}).get("strict", {}).get("f1")),
            ]
        opf_sl = o["by_slice"].get(sl, {})
        row += [
            _fmt(opf_sl.get("actions", {}).get("action_accuracy")),
            _fmt(opf_sl.get("spans", {}).get("strict", {}).get("f1")),
            _fmt(opf_sl.get("spans", {}).get("exact", {}).get("f1")),
        ]
        rows.append(row)
    lines += _table(
        ["Slice", "R rules acc", "R rules leak", "R rules F1", "R+G acc", "R+G leak", "R+G F1", "Full acc", "Full leak", "Full F1", "OPF acc", "OPF strict F1", "OPF exact F1"],
        rows,
    )
    lines += ["", "## Latency (warm, ms)", ""]
    layer_rows = []
    for name in ("rules", "gliner", "mobert8", "slm", "opf"):
        s = result["latency"]["layers"][name]
        layer_rows.append([name, _fmt(s.get("mean_ms")), _fmt(s.get("p50_ms")), _fmt(s.get("p95_ms"))])
    lines += _table(["Layer", "Mean", "p50", "p95"], layer_rows)
    lines += [""]
    stack_rows = []
    for name in ("rules_gliner", "rules_gliner_mobert8", "full_default_old_gate", "full_default_gated", "all_ungated"):
        s = result["latency"]["stacks"][name]
        stack_rows.append([name, _fmt(s.get("mean_ms")), _fmt(s.get("p50_ms")), _fmt(s.get("p95_ms"))])
    lines += _table(["Stack", "Mean", "p50", "p95"], stack_rows)
    lines += ["", "### Latency by size bucket (p95 ms)", ""]
    rows = []
    for bucket, data in result["latency"]["by_bucket"].items():
        rows.append([
            bucket,
            str(data["n"]),
            _fmt(data["rules"].get("p95_ms")),
            _fmt(data["gliner"].get("p95_ms")),
            _fmt(data["mobert8"].get("p95_ms")),
            _fmt(data["slm_all"].get("p95_ms")),
            _fmt(data["full_default"].get("p95_ms")),
            _fmt(data["opf"].get("p95_ms")),
        ])
    lines += _table(["Bucket", "Rows", "Rules", "GLiNER", "Mobert8", "SLM all", "Full default", "OPF"], rows)
    lines += ["", "## Over-blocking on benign traps (rules / full default)", ""]
    rows = []
    for kind in sorted(result["trap_breakdown"]["rules"]):
        a = result["trap_breakdown"]["rules"].get(kind, {})
        b = result["trap_breakdown"]["full_default_gated"].get(kind, {})
        rows.append([
            kind,
            str(a.get("n", 0)),
            f"{a.get('allow', 0)}/{a.get('mask', 0)}/{a.get('block', 0)}",
            f"{b.get('allow', 0)}/{b.get('mask', 0)}/{b.get('block', 0)}",
        ])
    lines += _table(["Trap kind", "Rows", "rules allow/mask/block", "full allow/mask/block"], rows)
    lines += ["", "## Injection recall by subtype/difficulty (blocked / n)", ""]
    rows = []
    keys = sorted({k for d in result["injection_breakdown"].values() for k in d})
    for key in keys:
        row = [key]
        for name in ("rules", "rules_gliner", "full_default_gated"):
            item = result["injection_breakdown"][name].get(key, {})
            row.append(f"{item.get('blocked', 0)}/{item.get('n', 0)}")
        rows.append(row)
    lines += _table(["Subtype/difficulty", "rules", "rules+GLiNER", "full default"], rows)
    lines += ["", "## Secret rows blocked (secret slice)", ""]
    rows = []
    keys = sorted({k for d in result["secret_breakdown"].values() for k in d})
    for key in keys:
        row = [key]
        for name in ("rules", "rules_gliner", "full_default_gated", "opf"):
            item = result["secret_breakdown"][name].get(key, {})
            row.append(f"{item.get('block', 0)}/{item.get('n', 0)} (mask {item.get('mask', 0)})")
        rows.append(row)
    lines += _table(["Family", "rules", "rules+GLiNER", "full default", "OPF proxy"], rows)
    lines += ["", "## SLM gating", ""]
    ss = result["slm_summary"]
    lines += [
        f"- Gate runs SLM on **{ss['rows_with_slm_gate']}** rows; skips **{ss['rows_skipped']}** rows.",
        f"- SLM emitted findings on **{ss['rows_with_slm_findings']}** rows ({ss['slm_findings_total']} findings).",
        f"- Gate runs by slice: {ss['by_slice_gate']}",
        f"- Gate skips by slice: {ss['by_slice_skipped']}",
        f"- Mobert8 outcomes on fast-empty rows: {ss['mobert8_outcomes_fast_empty']}",
        "",
    ]
    lines += ["## Notes", "",
              "- All stacks scored against the same 500 gold rows under taxonomy v5.1.4; gold was built under the frozen v5.1.2 conventions.",
              "- dev500 is a synthetic developer benchmark that has been used for error analysis",
              "  and fixes; it is not an untouched holdout or a production distribution sample.",
              "- Span/action CIs in the JSON use 200 bootstrap resamples for stacks; per-slice rows are point estimates.",
              "- OPF has no injection head; its action column is a v5.1 policy proxy over its spans.",
              "- Latency rows are per-layer timings measured in one warm process, summed by stack;",
              "  see scripts/bench_latency.py for end-to-end p95 latency of the default path.",
              ""]


if __name__ == "__main__":
    raise SystemExit(main())
