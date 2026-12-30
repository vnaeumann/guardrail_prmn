"""Structural display gate for author value restoration.

When enabled, full values are released only on plain prose lines to the author
(and, with origin sets, only to the principal that introduced the value).
Code fences, JSON/code punctuation, shell commands, tables and compact
structured lines keep the type-safe partial instead.
"""
from __future__ import annotations

import re
from collections.abc import Iterator

_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_CODE_START_RE = re.compile(
    r"^\s*(?:"
    r"[{}\[\]();]|"
    r"(?:def|class|import|from|return|const|let|var|function|interface|type|"
    r"package|func|SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|curl|wget|"
    r"python|pip|npm|yarn|docker|kubectl|git|cd|export|sudo)\b|"
    r"[$#!]|"
    r"\|.*\||"
    r"[A-Za-z0-9_.-]+\s*[:=]\s*[\[{(\"']"
    r")",
    re.IGNORECASE,
)
_STRUCTURED_CHARS = re.compile(r"[{};|]|=>|`|\t")
_TABLE_RE = re.compile(r"^\s*\|.*\|\s*$")


def _fence_marker(line: str) -> tuple[str, int] | None:
    match = _FENCE_RE.match(line)
    if match is None:
        return None
    marker = match.group(1)
    return marker[0], len(marker)


def is_prose_line(line: str) -> bool:
    """Return True when a line is plain prose safe for full display restore."""
    if not isinstance(line, str):
        return False
    stripped = line.strip()
    if not stripped:
        return False
    if _fence_marker(stripped) is not None or _TABLE_RE.match(stripped):
        return False
    if _CODE_START_RE.match(stripped):
        return False
    if _STRUCTURED_CHARS.search(stripped):
        return False
    return True


def iter_line_prose(text: str) -> Iterator[tuple[str, bool]]:
    """Yield ``(line, is_prose)`` while tracking matching Markdown fences."""
    if not isinstance(text, str):
        return
    fence: tuple[str, int] | None = None
    for line in text.splitlines(keepends=True):
        stripped = line.strip()
        marker = _fence_marker(stripped)
        if fence is not None:
            if marker is not None and marker[0] == fence[0] and marker[1] >= fence[1]:
                rest = stripped.lstrip()[marker[1]:].strip()
                if not rest:
                    fence = None
            yield line, False
            continue
        if marker is not None:
            fence = marker
            yield line, False
            continue
        yield line, is_prose_line(line)


def line_prose_at(text: str, position: int) -> bool:
    """Whether the line containing ``position`` is prose, tracking fences."""
    if not isinstance(text, str) or position < 0:
        return False
    offset = 0
    for line, prose in iter_line_prose(text):
        if offset <= position < offset + len(line):
            return prose
        offset += len(line)
    return False
