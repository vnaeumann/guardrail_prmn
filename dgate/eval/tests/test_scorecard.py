from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from eval.scorecard import evaluate, render  # noqa: E402


def passing():
    return {
        "edge_exact_f1": 0.75,
        "edge_typed_p_at_r95": 0.40,
        "holdout_f1": 0.95,
        "dev_f1": 0.94,
        "hard_negative_overmask": 0.20,
        "hard_negative_overblock": 0.20,
        "secret_type_accuracy": 0.96,
        "secret_leak": 0.0,
        "p95_64kb_s": 0.9,
        "p95_128kb_s": 2.2,
    }


def test_all_rows_pass():
    result = evaluate(passing())
    assert result["verdict"] == "PASS"
    assert result["wins"] == result["total"] == 10


def test_missing_metric_is_not_a_win():
    data = passing()
    del data["edge_exact_f1"]
    result = evaluate(data)
    assert any(row["status"] == "MISSING" for row in result["rows"])
    assert result["wins"] == 9
    assert result["verdict"] == "INCOMPLETE"


def test_secret_leak_blocks_even_with_wins():
    data = passing()
    data["secret_leak"] = 0.01
    result = evaluate(data)
    assert result["critical_secret_leak"] is True
    assert result["verdict"] == "FAIL"


def test_render_has_baseline_and_verdict():
    text = render(evaluate(passing()))
    assert "OPF ft2" in text
    assert "Edge exact span F1" in text
    assert "**Verdict:** PASS" in text
