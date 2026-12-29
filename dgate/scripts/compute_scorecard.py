#!/usr/bin/env python3
"""Compute the v6 scorecard from measured dev500/edge/latency artifacts."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eval.scorecard import evaluate, render  # noqa: E402


def load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def main(argv: list[str] | None = None) -> int:
    argparse.ArgumentParser(description="Compute the scorecard from measured artifacts").parse_args(argv)
    dev = load(ROOT / "results/dev500-scorecard.json")
    edge = load(ROOT / "results/edge-typed-r95.json")
    edge_legacy = load(ROOT / "results/composed-v57-v3edge.json")
    holdout = load(ROOT / "results/holdout-expanded-dgate.json")
    lat = load(ROOT / "results/latency-dgate-secret.json")
    metrics = {
        "edge_exact_f1": None,
        "edge_typed_p_at_r95": None,
        "holdout_f1": None,
        "dev_f1": None,
        "hard_negative_overmask": None,
        "hard_negative_overblock": None,
        "secret_type_accuracy": None,
        "secret_leak": None,
        "p95_64kb_s": None,
        "p95_128kb_s": None,
    }
    if edge:
        metrics["edge_exact_f1"] = edge.get("default_exact_untyped", {}).get("f1")
        p_at_r95 = edge.get("edge_typed_p_at_r95")
        if p_at_r95 is None and edge.get("edge_typed_p_at_r95_achieved") is False:
            # Measured, not missing: no threshold point reaches recall>=0.95.
            p_at_r95 = 0.0
        metrics["edge_typed_p_at_r95"] = p_at_r95
    elif edge_legacy:
        metrics["edge_exact_f1"] = edge_legacy.get("spans", {}).get("exact", {}).get("micro", {}).get("f1")
    if holdout:
        metrics["holdout_f1"] = holdout.get("overall", {}).get("f1")
    if dev:
        full = dev["stacks"]["full_default_gated"]
        strict = full["spans"]["strict"]
        metrics["dev_f1"] = strict.get("f1")
        traps = full["by_slice"].get("benign_traps", {}).get("actions", {})
        metrics["hard_negative_overmask"] = traps.get("over_mask")
        metrics["hard_negative_overblock"] = traps.get("over_block")
        secret = full.get("by_type", {}).get("SECRET", {})
        precision, recall = secret.get("precision"), secret.get("recall")
        if precision is not None and recall is not None and precision + recall > 0:
            metrics["secret_type_accuracy"] = round(
                2 * precision * recall / (precision + recall), 6
            )
        metrics["secret_leak"] = dev.get("secret_leak", {}).get("leak_rate")
    if lat:
        default = lat.get("systems", {}).get("default_gated", {})
        for key, size in (("p95_64kb_s", "64"), ("p95_128kb_s", "128")):
            item = default.get(size, {})
            if item.get("p95_ms") is not None:
                metrics[key] = round(item["p95_ms"] / 1000.0, 4)
    edge_note = "edge_exact_f1: v3/v4.5 edge 544-row set"
    if edge:
        edge_note += f" (dgate default exact untyped F1 {metrics['edge_exact_f1']})"
    edge_p_note = "edge_typed_p_at_r95: MISSING"
    if edge and edge.get("p_at_r95_operating_point"):
        op = edge["p_at_r95_operating_point"]
        edge_p_note = (
            "edge_typed_p_at_r95: strict typed exact-boundary max precision at recall>=0.95 "
            f"= {edge.get('edge_typed_p_at_r95')} at GLiNER threshold {op.get('threshold')} "
            f"(recall {op.get('recall')}, F1 {op.get('f1')}); sweep of results/edge-typed-r95.json."
        )
    elif edge and edge.get("edge_typed_p_at_r95_achieved") is False:
        edge_p_note = (
            "edge_typed_p_at_r95: no tested GLiNER threshold reaches strict typed recall>=0.95 "
            f"(max recall {edge.get('max_typed_recall')}); recorded as 0.0 (FAIL), not MISSING."
        )
    holdout_note = "holdout_f1: MISSING"
    if holdout:
        o = holdout.get("overall", {})
        rec = []
        for kind in ("MEDICAL_RECORD_NUMBER", "EMPLOYEE_ID", "SALARY", "LOAN_REFERENCE", "CREDIT_SCORE"):
            value = holdout.get("by_type", {}).get(kind, {}).get("recall")
            rec.append(f"{kind} {value}")
        holdout_note = (
            "holdout_f1: v5oai holdout_expanded (70 rows, 500 gold spans) untyped containment "
            f"P={o.get('precision')} R={o.get('recall')} F1={o.get('f1')}; "
            f"per-type recall for the five added PII types: {', '.join(rec)}; "
            f"{holdout.get('errors', 0)} rows failed closed with SLM errors "
            f"({', '.join(holdout.get('error_classes') or [])}) and returned no spans. "
            "Refreshed 2026-12-27 after the hardening pass"
        )
    trap_note = "hard_negative_overmask/_overblock: dev500 benign_traps allow rows"
    if dev:
        trap_actions = dev["stacks"]["full_default_gated"].get("by_slice", {}).get("benign_traps", {}).get("actions", {})
        allow_matrix = trap_actions.get("matrix", {}).get("allow", {})
        trap_note += (
            f"; {allow_matrix.get('block', 0)}/75 blocked, "
            f"{allow_matrix.get('mask', 0)}/75 masked"
        )
    notes = [
        edge_note + "; sources results/edge-typed-r95.json.",
        edge_p_note,
        holdout_note + "; source results/holdout-expanded-dgate.json.",
        "dev_f1: dev500 strict F1 (synthetic developer benchmark, 500 rows; error-analysis exposed, not an untouched holdout).",
        trap_note + ".",
        "secret_type_accuracy: secret span F1 = 2PR/(P+R) on dev500.",
        "secret_leak: full-value gold secret spans not fully covered by a predicted mask or block.",
        "p95_*: warm default_gated latency on synthetic secret fast-block fixture (see bench_latency.py).",
    ]
    (ROOT / "results/scorecard-notes.json").write_text(
        json.dumps({"metrics": metrics, "notes": notes, "sources": {
            "edge": "results/edge-typed-r95.json",
            "edge_legacy": "results/composed-v57-v3edge.json",
            "holdout": "results/holdout-expanded-dgate.json",
            "dev": "results/dev500-scorecard.json",
            "latency": "results/latency-dgate-secret.json",
        }}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    result = evaluate(metrics)
    (ROOT / "results/scorecard-v52.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (ROOT / "docs/SCORECARD-V52.md").write_text(
        render(result) + "\n" + "\n".join("- " + note for note in notes) + "\n",
        encoding="utf-8",
    )
    print(render(result), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
