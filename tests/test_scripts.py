from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _score_module():
    spec = importlib.util.spec_from_file_location("_score_dev500", ROOT / "scripts/score_dev500.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def test_secret_leak_requires_full_span_coverage():
    from eval.match import Span, load_taxonomy

    mod = _score_module()
    tax = load_taxonomy()
    gold = [{
        "id": "r1",
        "spans": [{"type": "SECRET", "start": 10, "end": 20, "action": "block"}],
    }]
    # partial overlap only -> still a leak
    partial = {"r1": {"action_pred": "mask", "pred": [Span("SECRET", 10, 14)]}}
    assert mod.secret_leak_metrics(gold, partial, tax)["leak_spans"] == 1
    full = {"r1": {"action_pred": "mask", "pred": [Span("SECRET", 10, 20)]}}
    assert mod.secret_leak_metrics(gold, full, tax)["leak_spans"] == 0
    blocked = {"r1": {"action_pred": "block", "pred": []}}
    assert mod.secret_leak_metrics(gold, blocked, tax)["leak_spans"] == 0
    allowed = {"r1": {"action_pred": "allow", "pred": []}}
    assert mod.secret_leak_metrics(gold, allowed, tax)["leak_spans"] == 1
