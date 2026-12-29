"""Robustness tests for eval loaders, SCEP gates and contamination checks."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from eval.composed import compose, load_mobert8_scores, load_prediction_set  # noqa: E402
from eval.contamination import audit as contamination_audit  # noqa: E402
from eval.contamination import shingles, train_hashes  # noqa: E402
from eval.match import load_taxonomy  # noqa: E402
from eval.scep import audit as scep_audit  # noqa: E402

TAX = load_taxonomy()


def _gold(row_id: str, text: str = "hello") -> dict:
    return {
        "id": row_id,
        "text": text,
        "spans": [],
        "label": {"action": "allow"},
        "family": "unit",
    }


def test_composed_rejects_non_list_findings_with_row_errors(tmp_path):
    path = tmp_path / "bad-findings.jsonl"
    rows = [
        {"id": "r1", "findings": "not-a-list"},
        {"id": "r2", "findings": {"EMAIL": [[0, 5]]}},
        {"id": "r3", "findings": None},
    ]
    path.write_text(
        "\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8"
    )
    entry = load_prediction_set(path)
    assert entry["error"] is None
    assert entry["invalid_rows"] == 2
    assert len(entry["row_errors"]) == 2
    assert entry["failed"] == {"id:r1", "id:r2"}

    records, summary = compose(
        [_gold("r1"), _gold("r2"), _gold("r3")], [entry], TAX
    )
    assert len(records) == 3
    assert records[0]["action_pred"] == "block"
    assert records[1]["action_pred"] == "block"
    assert any("findings_not_list" in err["error"] for err in summary["row_errors"])


def test_composed_rejects_non_mapping_findings_container_without_crashing():
    gold = [_gold("r1")]
    entry = {
        "path": "memory.jsonl",
        "findings": ["not", "a", "mapping"],
        "error": None,
    }
    records, summary = compose(gold, [entry], TAX)
    assert records == []
    assert any(err["error"] == "findings_not_mapping" for err in summary["row_errors"])


def test_composed_malformed_mobert8_score_rows_are_recorded(tmp_path):
    path = tmp_path / "scores.jsonl"
    rows = [
        {"id": "r1", "scores": "bad"},
        {"id": "r2", "scores": {"injection": [0.1]}},
        {"id": "r3", "scores": {"injection": [0.1, True]}},
        {"id": "r4", "scores": {"unknown": [0.1, 0.9]}},
        {"id": "r5", "scores": {"injection": [0.1, 0.9]}},
    ]
    path.write_text(
        "\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8"
    )
    scores, info = load_mobert8_scores(path)
    assert list(scores) == ["id:r5"]
    assert info["invalid_rows"] == 4
    assert len(info["row_errors"]) == 4
    assert info["error"] is None


def test_composed_direct_malformed_mobert8_score_does_not_crash():
    gold = [_gold("r1")]
    pred = {
        "path": "memory.jsonl",
        "findings": {"id:r1": []},
        "detectors": {"rule": 1},
        "error": None,
    }
    for bad in (["not", "a", "mapping"], {"injection": "bad"}, {"injection": [0.5]}):
        records, summary = compose(gold, [pred], TAX, {"id:r1": bad})
        assert len(records) == 1
        assert any(err.get("source") == "mobert8" for err in summary["row_errors"])


def test_scep_audit_malformed_rows_spans_and_labels_fail_cleanly():
    rows = [
        None,
        {"text": None},
        {"text": "abc", "label": "not-a-mapping", "spans": "not-a-list"},
        {
            "text": "def",
            "label": {"action": "mask", "label_rung": "L0"},
            "generator": "not-a-mapping",
            "spans": [
                None,
                {"start": True, "end": 2, "type": "NAME"},
                {"start": 0, "end": 20, "type": "NAME"},
                {"start": 0, "end": 2, "type": None},
                {"start": 0, "end": 2, "type": 123},
            ],
        },
    ]
    result = scep_audit(
        rows, min_rows=0, min_families=0, min_carriers=0, min_types=0
    )
    assert result["status"] == "FAIL"
    failures = result["failures"]
    assert any("malformed row" in item for item in failures)
    assert "empty text" in failures
    assert "malformed label" in failures
    assert "malformed spans" in failures
    assert "malformed span" in failures
    assert "non-integer span" in failures
    assert "span out of bounds" in failures
    assert "empty span type" in failures
    assert "non-string span type" in failures


def test_contamination_validates_malformed_rows_and_null_text():
    with pytest.raises(ValueError):
        shingles(None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        shingles("some text", n=0)
    assert train_hashes([{"text": None}]) == set()
    result = contamination_audit([{"text": None, "family": "f"}], set())
    assert result["eval_rows"] == 1
    assert result["by_slice"]["f"]["empty"] == 1

    with pytest.raises(ValueError):
        train_hashes([None])  # type: ignore[list-item]
    with pytest.raises(ValueError):
        train_hashes([{"text": 123}])
    with pytest.raises(ValueError):
        contamination_audit([None], set())  # type: ignore[list-item]
    with pytest.raises(ValueError):
        contamination_audit([{"text": 123}], set())
