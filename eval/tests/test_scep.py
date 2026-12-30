from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from eval.scep import audit  # noqa: E402


def row(i: int, *, action: str = "mask", rung: str = "L0", text: str | None = None):
    value = text if text is not None else f"value{i} xxxx"
    return {
        "text": value,
        "label": {"action": action, "label_rung": rung},
        "family": f"f{i % 3}",
        "generator": {"name": f"carrier{i % 3}"},
        "spans": [{"type": "NAME", "start": 0, "end": 6, "action": "mask"}],
    }


def test_valid_corpus_passes_deterministic_gates():
    rows = [row(i) for i in range(12)]
    result = audit(rows, min_rows=10, min_families=2, min_carriers=2, min_types=1)
    assert result["status"] == "PASS"
    assert result["realism"].startswith("MISSING")


def test_out_of_bounds_fails():
    rows = [row(0)]
    rows[0]["spans"][0]["end"] = 999
    result = audit(rows, min_rows=1, min_families=1, min_carriers=1, min_types=1)
    assert result["status"] == "FAIL"
    assert "span out of bounds" in result["failures"]


def test_duplicate_text_fails():
    rows = [row(0), row(1, text=row(0)["text"])]
    result = audit(rows, min_rows=1, min_families=1, min_carriers=1, min_types=1)
    assert result["status"] == "FAIL"
    assert "duplicate text" in result["failures"]


def test_disclaimer_fails():
    rows = [row(0, text="not a real account value")]
    result = audit(rows, min_rows=1, min_families=1, min_carriers=1, min_types=1)
    assert result["status"] == "FAIL"
    assert any("disclaimer" in f for f in result["failures"])


def test_template_id_carrier_is_counted():
    rows = [row(i) for i in range(3)]
    for i, item in enumerate(rows):
        item["template_id"] = f"x.carrier{i}.template"
    result = audit(rows, min_rows=1, min_families=1, min_carriers=2, min_types=1)
    assert set(result["carriers"]) == {"carrier0", "carrier1", "carrier2"}


def test_no_positives_fails():
    rows = [row(0)]
    rows[0]["spans"][0]["action"] = "allow"
    result = audit(rows, min_rows=1, min_families=1, min_carriers=1, min_types=1)
    assert result["status"] == "FAIL"
    assert "no positive spans" in result["failures"]


def test_span_bounds_use_character_offsets_and_large_bucket():
    row = {"text": "é", "label": {"action": "mask", "label_rung": "L0"},
           "family": "f", "spans": [{"type": "NAME", "start": 0, "end": 2,
                                     "action": "mask"}]}
    result = audit([row], min_rows=1, min_families=1, min_carriers=1, min_types=1)
    assert "span out of bounds" in result["failures"]

    big = {"text": "a" * 140000, "label": {"action": "mask", "label_rung": "L0"},
           "family": "f", "spans": [{"type": "NAME", "start": 0, "end": 1,
                                     "action": "mask"}]}
    result = audit([big], min_rows=1, min_families=1, min_carriers=1, min_types=1)
    assert "gt_128k" in result["buckets"]
