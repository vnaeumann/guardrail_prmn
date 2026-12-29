from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from eval.contamination import audit, shingles, train_hashes  # noqa: E402


def text(i: int, n: int = 20) -> str:
    return " ".join(f"w{i}_{j}" for j in range(n))


def test_identical_text_overlaps_fully():
    row = {"text": text(1), "family": "f"}
    result = audit([row], train_hashes([row]))
    assert result["rows_with_overlap"] == 1
    assert result["max_overlap"] == 1.0


def test_disjoint_text_has_no_overlap():
    result = audit([{"text": text(1), "family": "f"}], train_hashes([{"text": text(2)}]))
    assert result["rows_with_overlap"] == 0
    assert result["max_overlap"] == 0.0


def test_one_shared_shingle_is_detected():
    shared = text(1, 13)
    eval_text = shared + " " + " ".join(f"x{j}" for j in range(13))
    result = audit([{"text": eval_text, "family": "f"}], train_hashes([{"text": shared}]))
    assert result["rows_with_overlap"] == 1
    assert 0.0 < result["max_overlap"] < 1.0


def test_short_text_does_not_crash():
    result = audit([{"text": "short", "family": "f"}], train_hashes([{"text": "short"}]))
    assert result["rows_with_overlap"] == 1


def test_by_slice_counts():
    rows = [{"text": text(1), "family": "a"}, {"text": text(2), "family": "b"}]
    train = train_hashes([{"text": text(1)}])
    result = audit(rows, train)
    assert result["by_slice"]["a"]["rows"] == 1
    assert result["by_slice"]["b"]["overlap_rows"] == 0
