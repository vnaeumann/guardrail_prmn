"""Published checksums for Indian identifiers.

One copy lives here so the generator and the detector agree by construction:
the same function that produces a valid value proves it valid on the way out.
"""

from __future__ import annotations

import string
from pathlib import Path

import yaml

# ---------------------------------------------------------------- Verhoeff ---

_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def verhoeff_check_digit(base: str) -> str:
    """Check digit for a digit string that does not yet carry one."""
    if not base.isdigit():
        raise ValueError("Verhoeff input must be digits")
    c = 0
    for i, ch in enumerate(reversed(base)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])


def verhoeff_valid(number: str) -> bool:
    if not number.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


# ------------------------------------------------------------------- Luhn ----

def luhn_check_digit(partial: str) -> str:
    if not partial.isdigit():
        raise ValueError("Luhn input must be digits")
    total = 0
    for i, ch in enumerate(reversed(partial)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - total % 10) % 10)


def luhn_valid(number: str) -> bool:
    if not number.isdigit() or not number:
        return False
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# --------------------------------------------------------------- GSTIN ------

_GSTIN_ALPHABET = string.digits + string.ascii_uppercase
_POLICY = Path(__file__).resolve().parents[1] / "policy" / "gstin_states.yaml"
GSTIN_STATE_CODES = tuple(
    str(code) for code in yaml.safe_load(_POLICY.read_text(encoding="utf-8"))["codes"]
)


def gstin_check_char(first14: str) -> str:
    """GSTIN mod-36 check character over the first 14 characters."""
    if len(first14) != 14:
        raise ValueError("GSTIN body must be 14 characters")
    total = 0
    for i, ch in enumerate(first14):
        code = _GSTIN_ALPHABET.index(ch)
        product = code * (1 if i % 2 == 0 else 2)
        total += product // 36 + product % 36
    return _GSTIN_ALPHABET[(36 - total % 36) % 36]


def gstin_valid(value: str) -> bool:
    return (
        len(value) == 15
        and value[:2] in GSTIN_STATE_CODES
        and gstin_check_char(value[:14]) == value[14]
    )
