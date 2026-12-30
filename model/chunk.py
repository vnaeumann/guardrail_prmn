"""Shared windowing for M1 and M2.

Windows and spans use UTF-8 byte offsets into the original text. Character
offsets are converted once per window boundary, so non-ASCII text cannot drift
between windows.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class Window:
    """A slice of the document as UTF-8 byte offsets."""

    start: int
    end: int


@dataclass(frozen=True)
class Span:
    """A detected span as UTF-8 byte offsets."""

    type: str
    start: int
    end: int
    score: float


# A tokenizer maps text to (char_start, char_end) spans. A real M1/M2
# tokenizer plugs in here via return_offsets_mapping.
Tokenizer = Callable[[str], Iterable[tuple[int, int]]]

_TOKEN_RE = re.compile(r"\w+|[^\w\s]")


def _proxy_tokens(text: str) -> list[tuple[int, int]]:
    # shortcut: whitespace/punctuation proxy, not a real tokenizer; inject a
    # tokenizer with char offsets when window counts must match the model.
    return [(m.start(), m.end()) for m in _TOKEN_RE.finditer(text)]


def windows(
    text: str,
    *,
    window_tokens: int = 384,
    overlap_tokens: int = 64,
    tokenizer: Tokenizer | None = None,
) -> list[Window]:
    """Split `text` into overlapping token windows with byte offsets.

    The first window starts at byte 0 and the last ends at the end of the
    document, so the whole text is covered. Whitespace-only text has no tokens
    and yields no windows.
    """
    if window_tokens <= 0:
        raise ValueError("window_tokens must be positive")
    if not 0 <= overlap_tokens < window_tokens:
        raise ValueError("overlap_tokens must be >= 0 and < window_tokens")

    tokens = list((tokenizer or _proxy_tokens)(text))
    if not tokens:
        return []

    step = window_tokens - overlap_tokens
    total_bytes = len(text.encode())
    out: list[Window] = []
    start = 0
    previous_end = 0
    while start < len(tokens):
        end = min(start + window_tokens, len(tokens))
        if start == 0:
            byte_start = 0
        elif overlap_tokens == 0:
            byte_start = previous_end
        else:
            byte_start = len(text[: tokens[start][0]].encode())
        char_end = tokens[end - 1][1]
        byte_end = total_bytes if end == len(tokens) else len(text[:char_end].encode())
        out.append(Window(start=byte_start, end=byte_end))
        previous_end = byte_end
        if end == len(tokens):
            break
        start += step
    return out


def map_span(
    window: Window,
    local_start: int,
    local_end: int,
    *,
    type: str,
    score: float,
) -> Span:
    """Lift window-local byte offsets to document byte offsets."""
    return Span(
        type=type,
        start=window.start + local_start,
        end=window.start + local_end,
        score=score,
    )


def _iou(a: Span, b: Span) -> float:
    intersection = max(0, min(a.end, b.end) - max(a.start, b.start))
    union = max(a.end, b.end) - min(a.start, b.start)
    return intersection / union if union > 0 else 0.0


def merge(
    spans: list[Span],
    *,
    union_iou: float = 0.5,
    same_iou: float = 0.8,
) -> list[Span]:
    """Merge same-type spans by byte IoU and return a deterministic sort.

    IoU above `same_iou` is one detection (highest score wins); IoU at or above
    `union_iou` is the union of both boxes with the maximum score. Different
    types never merge.
    """
    if not 0.0 <= union_iou <= same_iou <= 1.0:
        raise ValueError("need 0 <= union_iou <= same_iou <= 1")

    out: list[Span] = []
    for span in sorted(spans, key=lambda s: (s.type, s.start, s.end, -s.score)):
        current: Span | None = span
        while current is not None:
            for i, kept in enumerate(out):
                if kept.type != current.type:
                    continue
                iou = _iou(kept, current)
                if iou > same_iou:
                    if current.score > kept.score:
                        out[i] = current
                    current = None
                    break
                if iou >= union_iou:
                    current = Span(
                        type=current.type,
                        start=min(kept.start, current.start),
                        end=max(kept.end, current.end),
                        score=max(kept.score, current.score),
                    )
                    out.pop(i)
                    break
            else:
                out.append(current)
                current = None

    return sorted(out, key=lambda s: (s.start, s.end, s.type))


def ends_at_window_edge(spans: list[Span], windows: list[Window]) -> list[Span]:
    """Spans ending on an interior window edge, i.e. possibly truncated.

    The document end is not treated as an edge: a span that ends there is
    complete, not cut off by chunking.
    """
    if not windows:
        return []
    final = max(w.end for w in windows)
    edges = {w.end for w in windows if w.end < final}
    return [s for s in spans if s.end in edges]


def chunk_text(
    text: str,
    *,
    window_tokens: int = 384,
    overlap_tokens: int = 64,
    tokenizer: Tokenizer | None = None,
) -> list[tuple[Window, str]]:
    """Return each window together with its decoded slice of `text`."""
    source = text.encode()
    return [
        (w, source[w.start : w.end].decode())
        for w in windows(
            text,
            window_tokens=window_tokens,
            overlap_tokens=overlap_tokens,
            tokenizer=tokenizer,
        )
    ]
