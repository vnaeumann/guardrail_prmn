"""Exact and near-duplicate rejection at batch boundaries.

Exact: NFKC, casefolded, whitespace-collapsed text compared by SHA-256.
Near: word 5-gram MinHash, 14 bands x 8 hashes. One band collides when
Jaccard >= (1/14)**(1/8) = 0.7197, so the index targets Jaccard 0.72.

One Deduper serves one batch. Call reset() between batches so the index does
not grow with the corpus; only 32-byte digests and band keys are retained.
"""

from __future__ import annotations

import hashlib
import struct
import unicodedata

BANDS = 14
HASHES_PER_BAND = 8
NUM_HASHES = BANDS * HASHES_PER_BAND
_MASK = (1 << 64) - 1
_MIX = 0x9E3779B97F4A7C15


def normalize(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def band_threshold() -> float:
    """Jaccard value at which one band collides."""
    return (1 / BANDS) ** (1 / HASHES_PER_BAND)


def _mix(value: int) -> int:
    # splitmix64 finaliser: deterministic across runs and processes.
    value = (value + _MIX) & _MASK
    value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & _MASK
    value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & _MASK
    return value ^ (value >> 31)


def _shingles(norm: str) -> list[int]:
    words = norm.split()
    if len(words) >= 5:
        grams = (" ".join(words[i : i + 5]) for i in range(len(words) - 4))
    else:
        grams = iter((norm,))
    return [
        int.from_bytes(hashlib.blake2b(gram.encode("utf-8"), digest_size=8).digest(), "big")
        for gram in grams
    ]


def _signature(norm: str) -> tuple[int, ...]:
    shingles = _shingles(norm)
    mins = [(1 << 64)] * NUM_HASHES
    for shingle in shingles:
        for index in range(NUM_HASHES):
            value = _mix(shingle + index * _MIX)
            if value < mins[index]:
                mins[index] = value
    return tuple(mins)


class Deduper:
    """Return 'exact', 'near' or None when a row is added to the batch index."""

    def __init__(self) -> None:
        self._exact: set[str] = set()
        self._bands: list[dict[bytes, set[str]]] = [{} for _ in range(BANDS)]

    def add(self, text: str, row_id: str) -> str | None:
        if not isinstance(row_id, str) or not row_id:
            raise ValueError("row_id must be a non-empty string")
        norm = normalize(text)
        if not norm:
            raise ValueError("text must be non-empty")
        exact = hashlib.sha256(norm.encode("utf-8")).hexdigest()
        if exact in self._exact:
            return "exact"

        signature = _signature(norm)
        keys = [
            struct.pack("<8Q", *signature[band * HASHES_PER_BAND : (band + 1) * HASHES_PER_BAND])
            for band in range(BANDS)
        ]
        for key, bucket in zip(keys, self._bands):
            if bucket.get(key):
                return "near"

        self._exact.add(exact)
        for key, bucket in zip(keys, self._bands):
            bucket.setdefault(key, set()).add(row_id)
        return None

    def reset(self) -> None:
        self._exact.clear()
        for bucket in self._bands:
            bucket.clear()
