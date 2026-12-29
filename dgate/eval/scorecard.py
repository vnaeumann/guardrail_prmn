"""Scorecard against the frozen OPF ft2 baseline.

The baseline is read from v5oai's published run, not re-executed. A dgate report is
a JSON object of aggregate metrics; this tool never reads row text.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Mapping

BASELINE = {
    "edge_exact_f1": 0.672,
    "edge_typed_p_at_r95": 0.229,
    "holdout_f1": 0.930,
    "dev_f1": 0.936,
    "hard_negative_overmask": 0.500,
    "hard_negative_overblock": None,
    "secret_type_accuracy": 0.785,
    "secret_leak": 0.0,
    "p95_64kb_s": 1.27,
    "p95_128kb_s": 2.18,
}

TARGETS = {
    "edge_exact_f1": (0.72, "higher"),
    "edge_typed_p_at_r95": (0.35, "higher"),
    "holdout_f1": (0.94, "higher"),
    "dev_f1": (0.93, "higher"),
    "hard_negative_overmask": (0.25, "lower"),
    "hard_negative_overblock": (0.25, "lower"),
    "secret_type_accuracy": (0.95, "higher"),
    "secret_leak": (0.0, "lower"),
    "p95_64kb_s": (1.0, "lower"),
    "p95_128kb_s": (2.5, "lower"),
}

LABELS = {
    "edge_exact_f1": "Edge exact span F1",
    "edge_typed_p_at_r95": "Edge typed P at R>=0.95",
    "holdout_f1": "Independent holdout F1",
    "dev_f1": "dev500 strict F1 (synthetic dev)",
    "hard_negative_overmask": "Hard-negative over-mask rate (dev500 traps)",
    "hard_negative_overblock": "Hard-negative over-block rate (dev500 traps)",
    "secret_type_accuracy": "Secret span F1",
    "secret_leak": "Secret full-value leak",
    "p95_64kb_s": "64 KB p95 (s)",
    "p95_128kb_s": "128 KB p95 (s)",
}


def evaluate(v6: Mapping[str, Any], baseline: Mapping[str, Any] = BASELINE) -> dict:
    rows = []
    for key, (target, direction) in TARGETS.items():
        value = v6.get(key)
        opf = baseline.get(key)
        if value is None:
            status = "MISSING"
        elif direction == "higher":
            status = "PASS" if float(value) >= target else "FAIL"
        else:
            status = "PASS" if float(value) <= target else "FAIL"
        rows.append({
            "key": key,
            "label": LABELS[key],
            "opf": opf,
            "v6": value,
            "target": target,
            "status": status,
        })
    wins = sum(1 for row in rows if row["status"] == "PASS")
    missing = sum(1 for row in rows if row["status"] == "MISSING")
    leak = v6.get("secret_leak")
    critical = leak is not None and float(leak) > 0.0
    if critical or any(row["status"] == "FAIL" for row in rows):
        verdict = "FAIL"
    elif missing:
        verdict = "INCOMPLETE"
    else:
        verdict = "PASS"
    return {
        "rows": rows, "wins": wins, "total": len(rows),
        "missing": missing, "critical_secret_leak": critical, "verdict": verdict,
    }


def render(result: Mapping[str, Any]) -> str:
    lines = [
        "| Metric | OPF ft2 | dgate | Target | Status |",
        "|---|---:|---:|---:|---|",
    ]
    for row in result["rows"]:
        opf = "—" if row["opf"] is None else f"{row['opf']:.3f}"
        v6 = "—" if row["v6"] is None else f"{float(row['v6']):.3f}"
        lines.append(
            f"| {row['label']} | {opf} | {v6} | {row['target']:.3f} | **{row['status']}** |"
        )
    lines.append("")
    lines.append(f"**Verdict:** {result['verdict']} — {result['wins']}/{result['total']} rows pass, "
                 f"{result.get('missing', 0)} missing; "
                 f"critical secret leak: {result['critical_secret_leak']}.")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m eval.scorecard")
    parser.add_argument("--v6", required=True, help="JSON with aggregate v6 metrics")
    parser.add_argument("--out", default=None, help="write the markdown table here")
    args = parser.parse_args(argv)
    data = json.loads(Path(args.v6).read_text(encoding="utf-8"))
    text = render(evaluate(data))
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
