"""Structural display gate for author value restoration.

When enabled, full values are released only on plain prose lines to the author
(and, with origin sets, only to the principal that introduced the value).
Code fences, JSON/code punctuation, shell commands, tables and compact
structured lines keep the type-safe partial instead.
"""
from __future__ import annotations

import re

_FENCE_RE = re.compile(r"^\s*```|^\s*~~~")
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
_STRUCTURED_CHARS = re.compile(r"[{};]|=>|`|\t")
_TABLE_RE = re.compile(r"^\s*\|.*\|\s*$")


def is_prose_line(line: str) -> bool:
    """Return True when a line is plain prose safe for full display restore."""
    if not isinstance(line, str):
        return False
    stripped = line.strip()
    if not stripped:
        return False
    if _FENCE_RE.match(stripped) or _TABLE_RE.match(stripped):
        return False
    if _CODE_START_RE.match(stripped):
        return False
    if _STRUCTURED_CHARS.search(stripped):
        return False
    return True


def line_prose_at(text: str, position: int) -> bool:
    """Whether the line containing ``position`` is prose, tracking fences."""
    if not isinstance(text, str) or position < 0:
        return False
    in_fence = False
    line_start = 0
    target = False
    for line in text.splitlines(keepends=True):
        line_end = line_start + len(line)
        stripped = line.strip()
        if _FENCE_RE.match(stripped):
            if line_start <= position < line_end:
                return False
            in_fence = not in_fence
            line_start = line_end
            continue
        if line_start <= position < line_end:
            target = (not in_fence) and is_prose_line(line)
            return target
        line_start = line_end
    return False
