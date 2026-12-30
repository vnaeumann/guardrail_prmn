from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from model.chunk import chunk_text, windows  # noqa: E402


def test_zero_overlap_windows_still_cover_whitespace_gaps():
    text = "one   two\tthree four"
    chunks = chunk_text(text, window_tokens=2, overlap_tokens=0)
    assert "".join(part for _, part in chunks) == text
    spans = windows(text, window_tokens=2, overlap_tokens=0)
    assert spans[0].start == 0
    assert spans[-1].end == len(text.encode("utf-8"))
    for previous, current in zip(spans, spans[1:]):
        assert previous.end == current.start
