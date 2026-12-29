from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from serve.mobert8_adapter import Mobert8Scorer, mobert8_severity  # noqa: E402


class _Tok:
    cls_token_id = 101
    sep_token_id = 102
    pad_token_id = 0

    def __call__(self, text, **kwargs):
        return {"input_ids": list(range(len(text)))}


def _bare(mode: str, max_len: int = 8, stride: int = 2) -> Mobert8Scorer:
    scorer = object.__new__(Mobert8Scorer)
    scorer.mode = mode
    scorer.max_len = max_len
    scorer.stride = stride
    scorer.tokenizer = _Tok()
    return scorer


def test_sequences_headtail_and_window_bounds():
    headtail = _bare("headtail")
    seqs = headtail._sequences("x" * 20)
    assert len(seqs) == 2
    assert seqs[0] == [101, 0, 1, 2, 17, 18, 19, 102]
    assert seqs[1] == [101, 7, 8, 9, 10, 11, 12, 102]
    assert _bare("headtail-mid")._sequences("x" * 20) == seqs
    short = _bare("headtail", max_len=32, stride=2)._sequences("x" * 20)
    assert len(short) == 1
    window = _bare("window")
    windows = window._sequences("x" * 20)
    assert len(windows) > 1
    assert all(len(ids) <= 8 and ids[0] == 101 and ids[-1] == 102 for ids in windows)
    assert windows[-1][-2] == 19
    assert window._sequences("") == [[101, 102]]


def test_aggregate_row_binary_max_and_multiclass_mean():
    scorer = _bare("headtail")
    scorer.heads = ["safety", "confidential", "injection", "modality",
                    "mode", "domain", "difficulty", "needs_real_value"]
    windows = [
        [[0.9, 0.1], [0.8, 0.2]],   # safety
        [[0.7, 0.3], [0.9, 0.1]],   # confidential
        [[0.2, 0.8], [0.1, 0.9]],   # injection
        [[0.2, 0.3, 0.5], [0.6, 0.2, 0.2]],  # modality
        [[0.1] * 9, [0.1] * 9],    # mode
        [[0.1] * 7, [0.1] * 7],    # domain
        [[0.2, 0.3, 0.5], [0.5, 0.3, 0.2]],  # difficulty
        [[0.8, 0.2], [0.7, 0.3]],   # needs_real_value
    ]
    out = scorer._aggregate_row(windows)
    assert out["safety"][1] == pytest.approx(0.2)
    assert out["confidential"][1] == pytest.approx(0.3)
    assert out["injection"][1] == pytest.approx(0.9)
    assert sum(out["safety"]) == pytest.approx(1.0)
    assert out["modality"][0] == pytest.approx(0.4)


def test_severity_threshold_override_and_bad_probability():
    probs = {"injection": [0.6, 0.4], "confidential": [0.99, 0.01], "safety": [0.9, 0.1]}
    assert mobert8_severity(probs)["none"] == 1.0
    out = mobert8_severity(probs, {"injection": 0.3})
    assert out["critical"] == pytest.approx(0.4)
    assert out["none"] == pytest.approx(0.6)
    with pytest.raises(ValueError):
        mobert8_severity({"injection": [0.5, float("inf")]})
