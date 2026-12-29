"""Mobert8 export/probability/threshold validation and window cache robustness."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from serve.mobert8_adapter import (  # noqa: E402
    HEADS,
    NUM_LABELS,
    Mobert8Scorer,
    load_export,
    mobert8_severity,
    validate_export,
    validate_probabilities,
)
from serve.window_cache import M1ScoreCache, SlmWindowCache  # noqa: E402


def _valid_export() -> dict:
    return {
        "heads": list(HEADS),
        "temperatures": {head: 1.0 for head in HEADS},
        "thresholds": {
            "safety": 0.56,
            "needs_real_value": 0.06,
            "confidential": 0.05,
            "injection": 0.45,
        },
    }


def _valid_probs() -> dict[str, list[float]]:
    return {
        "injection": [0.2, 0.8],
        "confidential": [0.7, 0.3],
        "safety": [0.9, 0.1],
    }


def test_mobert8_rejects_malformed_probability_shapes():
    bad_probabilities = [
        "not-a-mapping",
        {"injection": "ab"},
        {"injection": None},
        {"injection": {"a": 1}},
        {"injection": [0.5]},
        {"injection": [0.1, 0.2, 0.3]},
        {"injection": [0.1, True]},
        {"injection": ["0.1", "0.9"]},
        {"injection": [0.1, float("nan")]},
        {"injection": [0.1, float("inf")]},
        {"injection": [-0.1, 0.9]},
        {"injection": [0.1, 1.1]},
        {"unknown": [0.1, 0.9]},
        {"safety": [0.5]},
    ]
    for bad in bad_probabilities:
        with pytest.raises(ValueError):
            mobert8_severity(bad)


def test_mobert8_rejects_invalid_thresholds():
    probs = _valid_probs()
    for bad in (
        {"injection": "0.5"},
        {"injection": True},
        {"injection": float("nan")},
        {"injection": float("inf")},
        {"injection": -0.1},
        {"injection": 1.1},
        ["not", "a", "mapping"],
    ):
        with pytest.raises(ValueError):
            mobert8_severity(probs, bad)


def test_mobert8_severity_override_merges_scorer_thresholds():
    scorer = object.__new__(Mobert8Scorer)
    scorer.thresholds = {
        "safety": 0.1,
        "confidential": 0.9,
        "injection": 0.9,
    }
    scorer.score = lambda _text: {
        "safety": [0.5, 0.5],
        "confidential": [0.95, 0.05],
        "injection": [0.95, 0.05],
    }
    out = scorer.severity("prompt", {"injection": 0.8})
    assert out["high"] == pytest.approx(0.5)
    assert out["none"] == pytest.approx(0.5)
    assert scorer.severity("prompt")["high"] == pytest.approx(0.5)
    with pytest.raises(ValueError):
        scorer.severity("prompt", {"safety": True})


def test_mobert8_export_validation_rejects_malformed_exports(tmp_path):
    good = _valid_export()
    validated = validate_export(good)
    assert validated["heads"] == list(HEADS)
    assert validated["thresholds"]["safety"] == 0.56
    assert validated["thresholds"]["injection"] == 0.45
    assert validated["thresholds"]["confidential"] == 0.05

    bad_exports = [
        [],
        {**good, "heads": ["safety", "injection"]},
        {key: value for key, value in good.items() if key != "heads"},
        {**good, "temperatures": "bad"},
        {**good, "temperatures": {head: 1.0 for head in HEADS[:-1]}},
        {**good, "temperatures": {**good["temperatures"], "safety": 0}},
        {**good, "temperatures": {**good["temperatures"], "safety": -1}},
        {**good, "temperatures": {**good["temperatures"], "safety": "1.0"}},
        {**good, "temperatures": {**good["temperatures"], "safety": True}},
        {**good, "temperatures": {**good["temperatures"], "safety": float("nan")}},
        {**good, "thresholds": "bad"},
        {key: value for key, value in good.items() if key != "thresholds"},
        {**good, "thresholds": {**good["thresholds"], "safety": "0.5"}},
        {**good, "thresholds": {**good["thresholds"], "safety": True}},
        {**good, "thresholds": {**good["thresholds"], "safety": float("nan")}},
        {**good, "thresholds": {**good["thresholds"], "safety": -0.1}},
        {**good, "thresholds": {**good["thresholds"], "safety": 1.1}},
    ]
    for bad in bad_exports:
        with pytest.raises(ValueError):
            validate_export(bad)

    run_dir = tmp_path / "run"
    (run_dir / "onnx").mkdir(parents=True)
    export_path = run_dir / "onnx/export.json"
    export_path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError):
        load_export(run_dir)

    export_path.write_text(json.dumps({**good, "temperatures": []}), encoding="utf-8")
    with pytest.raises(ValueError):
        Mobert8Scorer(run_dir=run_dir)


def test_window_caches_reject_invalid_ttl():
    for factory in (SlmWindowCache, M1ScoreCache):
        for ttl in (float("nan"), -1.0, float("inf"), "5", True):
            with pytest.raises(ValueError):
                factory(ttl_seconds=ttl)
        assert factory(ttl_seconds=0).snapshot()["ttl_seconds"] == 0.0


def test_slm_window_cache_validates_entries_before_store_and_return():
    cache = SlmWindowCache()
    valid = [("EMAIL", 1, 3, 0.5)]
    cache.put("win", "fp", valid)
    assert cache.get("win", "fp") == [("EMAIL", 1, 3, 0.5)]

    bad_entries = [
        "not-a-list",
        [("EMAIL", 1, 3)],  # wrong tuple length
        [("", 1, 3, 1.0)],
        [(None, 1, 3, 1.0)],
        [("EMAIL", True, 3, 1.0)],
        [("EMAIL", -1, 3, 1.0)],
        [("EMAIL", 3, 3, 1.0)],
        [("EMAIL", 1, 10, 1.0)],
        [("EMAIL", 1, 3, float("nan"))],
        [("EMAIL", 1, 3, float("inf"))],
        [("EMAIL", 1, 3, "0.5")],
        [("EMAIL", 1, 3, True)],
        [("EMAIL", 1, 3, -0.1)],
    ]
    for bad in bad_entries:
        with pytest.raises(ValueError):
            cache.put("win", "fp2", bad)
    assert cache.snapshot()["stores"] == 1

    corrupt = SlmWindowCache()
    corrupt._lru.put(
        corrupt.make_key("win", "fp"), [("EMAIL", 1, 3, float("nan"))]
    )
    with pytest.raises(ValueError):
        corrupt.get("win", "fp")


def test_m1_score_cache_validates_probabilities_before_store_and_return():
    cache = M1ScoreCache()
    cache.put("p", "fp", {"injection": [0.9, 0.1]})
    assert cache.get("p", "fp") == {"injection": [0.9, 0.1]}

    bad_scores = [
        "not-a-mapping",
        {"injection": "ab"},
        {"injection": [0.9]},
        {"injection": [0.9, 0.1, 0.0]},
        {"injection": [0.9, True]},
        {"injection": [0.9, "0.1"]},
        {"injection": [0.9, float("nan")]},
        {"injection": [0.9, float("inf")]},
        {"injection": [-0.1, 0.9]},
        {"injection": [0.1, 1.1]},
        {"unknown": [0.1, 0.9]},
    ]
    for bad in bad_scores:
        with pytest.raises(ValueError):
            cache.put("p2", "fp", bad)
    assert cache.snapshot()["stores"] == 1

    corrupt = M1ScoreCache()
    corrupt._lru.put(
        corrupt.make_key("p", "fp"), {"injection": [0.5, float("nan")]}
    )
    with pytest.raises(ValueError):
        corrupt.get("p", "fp")


def test_dgate_cli_rejects_invalid_threshold_overrides():
    for flag, value in (
        ("--mobert8-safety-threshold", "nan"),
        ("--mobert8-injection-threshold", "inf"),
        ("--mobert8-confidential-threshold", "1.5"),
        ("--mobert8-safety-threshold", "-0.1"),
        ("--mobert8-safety-threshold", "abc"),
    ):
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "dgate"),
                "--text",
                "hello",
                "--no-slm",
                "--no-mobert8",
                flag,
                value,
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode != 0
        assert "threshold" in proc.stderr.lower()
