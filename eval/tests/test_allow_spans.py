from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from eval.match import load_taxonomy  # noqa: E402
from eval.score import parse_spans  # noqa: E402


def test_allow_spans_are_not_gold():
    tax = load_taxonomy()
    spans, invalid = parse_spans(
        [
            {"type": "SEMVER", "start": 0, "end": 5, "action": "allow"},
            {"type": "AADHAAR", "start": 10, "end": 22, "action": "mask"},
        ],
        tax,
    )
    assert invalid == 0
    assert len(spans) == 1
    assert spans[0].type == "AADHAAR"


def test_allow_spans_are_filtered_in_mapping_shape_too():
    tax = load_taxonomy()
    spans, invalid = parse_spans(
        {
            "SEMVER": [{"start": 0, "end": 5, "action": "allow"}],
            "AADHAAR": [[10, 22], {"start": 30, "end": 42, "action": "ALLOW"}],
            "PAN": [[50, 60]],
        },
        tax,
    )
    assert invalid == 0
    assert [(span.type, span.start, span.end) for span in spans] == [
        ("AADHAAR", 10, 22),
        ("PAN", 50, 60),
    ]
