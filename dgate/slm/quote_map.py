"""Map an SLM quote back to source offsets.

The model returns a quote and an occurrence index, never an offset. Duplicate
quotes are the normal case in a 128 KB prompt; first-match mapping is wrong.
If the quote is absent or the occurrence is out of range, mapping fails closed.
"""

from __future__ import annotations

from dataclasses import dataclass


class QuoteMapError(ValueError):
    """The quote cannot be mapped exactly."""


@dataclass(frozen=True)
class Mapped:
    start: int
    end: int
    occurrence: int


def map_quote(text: str, quote: str, occurrence: int = 0) -> Mapped:
    if not quote:
        raise QuoteMapError("empty quote")
    if occurrence < 0:
        raise QuoteMapError("negative occurrence")
    cursor = 0
    seen = -1
    while True:
        index = text.find(quote, cursor)
        if index < 0:
            break
        seen += 1
        if seen == occurrence:
            return Mapped(index, index + len(quote), occurrence)
        cursor = index + 1
    raise QuoteMapError(
        f"quote not found at occurrence {occurrence} "
        f"({seen + 1} occurrence(s) present)"
    )


def byte_offsets(text: str, mapped: Mapped) -> tuple[int, int]:
    return (
        len(text[: mapped.start].encode("utf-8")),
        len(text[: mapped.end].encode("utf-8")),
    )
