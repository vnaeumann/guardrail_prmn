"""v5.1 hard-negative generator.

Public surface:

* :data:`FAMILIES` / :data:`CARRIERS` — the generator and carrier names.
* :func:`generate_item` / :func:`generate_many` — seeded negative generation.
* :func:`render_pair` — the same carrier with a negative and a positive
  control of the same shape class.
* :func:`admit` — provenance, reserved-range, decode, positive-aware, shape and
  per-family-cap admission, returning ``(admit, reason)``.
* :func:`value_sha256` — the only form in which a value may be logged.
"""

from .families import (
    CARRIERS,
    FAMILIES,
    action_for,
    generate_item,
    generate_many,
    shape_class,
    value_sha256,
)
from .carriers import Pair, make_positive, render_pair, shape_matches, strip_disclaimers
from .admission import REASONS, admit, rejection_counts, reset_rejection_counts

__all__ = [
    "CARRIERS",
    "FAMILIES",
    "REASONS",
    "Pair",
    "action_for",
    "admit",
    "generate_item",
    "generate_many",
    "make_positive",
    "rejection_counts",
    "render_pair",
    "reset_rejection_counts",
    "shape_class",
    "shape_matches",
    "strip_disclaimers",
    "value_sha256",
]
