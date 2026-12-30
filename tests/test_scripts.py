from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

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


def test_refilter_handles_new_out_dir_and_partial_subset(tmp_path, monkeypatch):
    import json

    spec = importlib.util.spec_from_file_location(
        "_refilter_dev500", ROOT / "scripts/refilter_dev500.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)

    class FakeGuard:
        def __init__(self, **kwargs):
            pass

        def scan(self, text):
            return []

    monkeypatch.setattr(mod, "V51SlmGuard", FakeGuard)
    gold = tmp_path / "gold.jsonl"
    gold.write_text(json.dumps({"id": "r1", "text": "mail a@b.co"}) + "\n", encoding="utf-8")
    partial = tmp_path / "partial.jsonl"
    partial.write_text(json.dumps({
        "id": "r1",
        "findings": {"rules": [], "gliner": [], "slm": []},
        "errors": {},
        "timings": {},
    }) + "\n", encoding="utf-8")
    out_dir = tmp_path / "new" / "out"
    rc = mod.main([
        "--gold", str(gold), "--partial", str(partial), "--out-dir", str(out_dir),
    ])
    assert rc == 0
    assert (out_dir / "dev500-rules.jsonl").is_file()
    assert (out_dir / "dev500-slm.jsonl").read_text(encoding="utf-8").strip()

    partial.write_text(json.dumps({
        "id": "not-in-gold", "findings": {"rules": [], "gliner": [], "slm": []},
        "errors": {}, "timings": {},
    }) + "\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="not in gold"):
        mod.main([
            "--gold", str(gold), "--partial", str(partial), "--out-dir", str(out_dir),
        ])
