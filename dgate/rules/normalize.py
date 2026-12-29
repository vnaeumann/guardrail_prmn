"""One normalisation pass for every rule family.

Matching runs on the folded copy; findings keep offsets into the original text.
Zero-width and bidi controls are deleted, Unicode decimal digits are folded to
ASCII, and a separator between two digits is removed so the printed grouping
(9999 4105 7058) and the checksum form are the same string.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
from functools import lru_cache

_SEPARATORS = frozenset({" ", "\t", "\u00a0", "\u2009", "-", "\u2013", "\u2014"})
_SEPARATOR_BETWEEN_DIGITS = re.compile(
    r"(?<=\d)[ \t\-\u2013\u2014\u00a0\u2009](?=\d)"
)


def _fold_char(char: str) -> str:
    folded = unicodedata.normalize("NFKC", char)
    out: list[str] = []
    for value in folded:
        if value in "\u2013\u2014\u2212":
            out.append("-")
        elif value in "\u2009\u00a0":
            out.append(" ")
        elif value.isdecimal():
            out.append(str(unicodedata.decimal(value)))
        else:
            out.append(value)
    return "".join(out)


@lru_cache(maxsize=8)
def normalize(text: str) -> tuple[str, Sequence[int]]:
    """Return (folded, index_map); index_map[i] is the original index of folded[i]."""
    # ASCII with no digit separator is already folded. This is the hot path:
    # three scanners normalise the same 64 KB body, so cache the result.
    if text.isascii() and _SEPARATOR_BETWEEN_DIGITS.search(text) is None:
        return text, range(len(text))
    chars: list[str] = []
    source: list[int] = []
    for i, char in enumerate(text):
        if unicodedata.category(char) == "Cf":
            continue
        for value in _fold_char(char):
            chars.append(value)
            source.append(i)

    folded: list[str] = []
    index: list[int] = []
    for i, char in enumerate(chars):
        if (
            char in _SEPARATORS
            and folded
            and i + 1 < len(chars)
            and folded[-1].isdigit()
            and chars[i + 1].isdigit()
        ):
            continue
        folded.append(char)
        index.append(source[i])
    return "".join(folded), index


def original_span(index: Sequence[int], start: int, end: int) -> tuple[int, int]:
    """Map a [start, end) match in the folded string back to the original text."""
    return index[start], index[end - 1] + 1
