"""Deterministic per-row randomness.

The seed is a blake2b digest of (corpus_version, batch_id, row_id, stage).
Nothing seeds the global ``random`` module or Faker, so two generators in one
process cannot perturb each other.
"""

from __future__ import annotations

import hashlib
import random

_PERSON = b"v5.1-seed"


def _digest(corpus_version: str, batch_id: str, row_id: str, stage: str) -> bytes:
    parts = {
        "corpus_version": corpus_version,
        "batch_id": batch_id,
        "row_id": row_id,
        "stage": stage,
    }
    for name, value in parts.items():
        if not isinstance(value, str) or not value:
            raise ValueError(f"{name} must be a non-empty string")
    key = "|".join(parts.values()).encode("utf-8")
    return hashlib.blake2b(key, digest_size=32, person=_PERSON).digest()


def seed_hex(corpus_version: str, batch_id: str, row_id: str, stage: str) -> str:
    """The reproducible seed recorded on the row."""
    return _digest(corpus_version, batch_id, row_id, stage).hex()


def rng(corpus_version: str, batch_id: str, row_id: str, stage: str) -> random.Random:
    """A private Random instance for one row and one generation stage."""
    return random.Random(int.from_bytes(_digest(corpus_version, batch_id, row_id, stage), "big"))


def batch_seed(corpus_version: str, batch_id: str) -> str:
    """The batch-level seed recorded in the manifest."""
    return seed_hex(corpus_version, batch_id, "batch", "batch")
