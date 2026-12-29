"""Published checks, shapes and the known-handle tier for Indian identifiers.

One implementation, used by both the generators and the validators. A value the
generator emits must pass the same predicate the pipeline uses to admit it.

`IFSC_BANK_CODES` is a gazetteer, not a checksum: a bank prefix outside the list
is still structurally a valid IFSC for detection, but the generator only emits
known prefixes.
"""

from __future__ import annotations

import re
import string
from pathlib import Path

import yaml

VALUE_CLASSES = (
    "reserved_test",
    "random_valid",
    "checksum_lookalike",
    "shape_only",
)

_DIGITS = re.compile(r"^[0-9]+$")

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
    if not _DIGITS.fullmatch(base):
        raise ValueError("Verhoeff input must be digits")
    c = 0
    for i, ch in enumerate(reversed(base)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])


def verhoeff_valid(number: str) -> bool:
    if not _DIGITS.fullmatch(number):
        return False
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


# ------------------------------------------------------------------- Luhn ----

def luhn_check_digit(partial: str) -> str:
    if not _DIGITS.fullmatch(partial):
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
    if not _DIGITS.fullmatch(number):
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
# GSTN master table: 01-38 with 28 omitted, plus 97 and 99. Codes 00, 39 and 96
# never appear in a GSTIN. Source: v4/policy/gstin_states.yaml (read 2026-11-26).

GSTIN_STATE_CODES = (
    "01", "02", "03", "04", "05", "06", "07", "08", "09", "10",
    "11", "12", "13", "14", "15", "16", "17", "18", "19", "20",
    "21", "22", "23", "24", "25", "26", "27", "29", "30", "31",
    "32", "33", "34", "35", "36", "37", "38", "97", "99",
)

_GSTIN_ALPHABET = string.digits + string.ascii_uppercase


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


# ------------------------------------------------------------ degeneracy ----

def is_palindrome(value: str) -> bool:
    return value == value[::-1]


def is_all_same(value: str) -> bool:
    return len(value) > 1 and len(set(value)) == 1


# -------------------------------------------------------------- shapes -------

_PAN_RE = re.compile(r"^[A-Z]{3}[PCHFATBLJG][A-Z][0-9]{4}[A-Z]$")
_IFSC_RE = re.compile(r"^[A-Z]{4}0[A-Z0-9]{6}$")
_GSTIN_RE = re.compile(r"^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$")
_UPI_LOCAL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
_CARD_RE = re.compile(r"^[0-9]{16}$")
_ACCOUNT_RE = re.compile(r"^[1-9][0-9]{8,17}$")
_CKYC_RE = re.compile(r"^[1-9][0-9]{13}$")
_BOID_CDSL_RE = re.compile(r"^[1-9][0-9]{15}$")
_BOID_NSDL_RE = re.compile(r"^IN[0-9]{14}$")
_UAN_RE = re.compile(r"^[1-9][0-9]{11}$")
_EPIC_RE = re.compile(r"^[A-Z]{3}[0-9]{7}$")
_PASSPORT_RE = re.compile(r"^[A-Z][0-9]{7}$")
_DL_RE = re.compile(r"^[A-Z]{2}[0-9]{2}(?:19|20)[0-9]{2}[0-9]{7}$")
_PHONE_RE = re.compile(r"^[6-9][0-9]{9}$")
_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$"
)

# Test BINs only (`4000 00xx`, `4111 11xx`, `5555 55xx` in the synthesis).
# Never add a live issuer BIN here; the generator draws from this tuple.
CARD_TEST_BINS = ("400000", "411111", "555555")

# A gazetteer, not a closed set. Public bank prefixes used by the generator.
IFSC_BANK_CODES = (
    "HDFC", "ICIC", "SBIN", "AXIS", "KKBK", "UTIB", "PUNB", "IDIB", "CNRB",
    "IOBA", "BKID", "MAHB", "CBIN", "UCBA", "YESB", "RATN", "FDRL", "IDFB",
    "SIBL", "TMBL",
)

# The known-handle tier. Detection is syntax-first; this list is the tier that
# also proves the handle exists. Source: dgate policy/upi_handles.yaml (121+
# entries). If that file is absent this module falls back to a small tuple and
# UPI_HANDLE_SOURCE says so; the full policy file is then still missing.
_UPI_POLICY = (
    Path(__file__).resolve().parents[2] / "policy" / "upi_handles.yaml"
)
_FALLBACK_UPI_HANDLES = (
    "okaxis", "okhdfcbank", "okicici", "oksbi", "ybl", "paytm", "apl", "ibl",
    "upi",
)


def _load_upi_handles() -> tuple[tuple[str, ...], tuple[str, ...], str]:
    try:
        data = yaml.safe_load(_UPI_POLICY.read_text(encoding="utf-8"))
        entries = data["handles"]
        all_handles = tuple(
            dict.fromkeys(e["handle"] for e in entries if e.get("handle"))
        )
        live_handles = tuple(
            dict.fromkeys(
                e["handle"]
                for e in entries
                if e.get("handle") and e.get("status") == "live"
            )
        )
    except (OSError, KeyError, TypeError, AttributeError, yaml.YAMLError):
        note = (
            "fallback tuple (9 handles); the full 121-handle policy file "
            "policy/upi_handles.yaml is missing"
        )
        return _FALLBACK_UPI_HANDLES, _FALLBACK_UPI_HANDLES, note
    if not all_handles:
        note = (
            "fallback tuple (9 handles); policy/upi_handles.yaml has no "
            "handles, so the full 121-handle policy file is still missing"
        )
        return _FALLBACK_UPI_HANDLES, _FALLBACK_UPI_HANDLES, note
    return (
        all_handles,
        live_handles or all_handles,
        f"policy/upi_handles.yaml ({len(all_handles)} entries, "
        f"{len(live_handles)} live)",
    )


UPI_HANDLES, UPI_LIVE_HANDLES, UPI_HANDLE_SOURCE = _load_upi_handles()


# ------------------------------------------------------------ predicates ----

def aadhaar_valid(value: str) -> bool:
    """First digit 2-9, Verhoeff-valid, and not a palindrome/all-same."""
    return (
        bool(re.fullmatch(r"[2-9][0-9]{11}", value))
        and verhoeff_valid(value)
        and not is_palindrome(value)
        and not is_all_same(value)
    )


def vid_valid(value: str) -> bool:
    return bool(re.fullmatch(r"[1-9][0-9]{15}", value)) and verhoeff_valid(value)


def pan_valid(value: str) -> bool:
    return bool(_PAN_RE.fullmatch(value)) and value[5:9] != "0000"


def ifsc_valid(value: str) -> bool:
    return bool(_IFSC_RE.fullmatch(value))


def ifsc_known_bank(value: str) -> bool:
    return value[:4] in IFSC_BANK_CODES


def gstin_valid(value: str) -> bool:
    return (
        bool(_GSTIN_RE.fullmatch(value))
        and value[:2] in GSTIN_STATE_CODES
        and pan_valid(value[2:12])
        and gstin_check_char(value[:14]) == value[14]
    )


def upi_valid(value: str) -> bool:
    if value.count("@") != 1:
        return False
    local, _, handle = value.partition("@")
    return bool(_UPI_LOCAL_RE.fullmatch(local)) and handle in UPI_HANDLES


def card_test_bin_valid(value: str) -> bool:
    return value[:6] in CARD_TEST_BINS


def card_valid(value: str) -> bool:
    return (
        bool(_CARD_RE.fullmatch(value))
        and luhn_valid(value)
        and card_test_bin_valid(value)
    )


def account_valid(value: str) -> bool:
    return bool(_ACCOUNT_RE.fullmatch(value))


def ckyc_valid(value: str) -> bool:
    return bool(_CKYC_RE.fullmatch(value))


def boid_valid(value: str) -> bool:
    return bool(_BOID_CDSL_RE.fullmatch(value) or _BOID_NSDL_RE.fullmatch(value))


def uan_valid(value: str) -> bool:
    return bool(_UAN_RE.fullmatch(value))


def epic_valid(value: str) -> bool:
    return bool(_EPIC_RE.fullmatch(value))


def passport_valid(value: str) -> bool:
    return bool(_PASSPORT_RE.fullmatch(value))


def driving_licence_valid(value: str) -> bool:
    return bool(_DL_RE.fullmatch(value))


def phone_valid(value: str) -> bool:
    return bool(_PHONE_RE.fullmatch(value))


def email_valid(value: str) -> bool:
    return bool(_EMAIL_RE.fullmatch(value))


_VALIDATORS = {
    "AADHAAR": aadhaar_valid,
    "VID": vid_valid,
    "PAN": pan_valid,
    "IFSC": ifsc_valid,
    "GSTIN": gstin_valid,
    "UPI": upi_valid,
    "CARD": card_valid,
    "ACCOUNT": account_valid,
    "CKYC": ckyc_valid,
    "BOID": boid_valid,
    "UAN": uan_valid,
    "EPIC": epic_valid,
    "PASSPORT": passport_valid,
    "DRIVING_LICENCE": driving_licence_valid,
    "PHONE": phone_valid,
    "EMAIL": email_valid,
}

STRUCTURED_TYPES = tuple(_VALIDATORS)


def validate(type_name: str, value: str) -> bool:
    try:
        predicate = _VALIDATORS[type_name]
    except KeyError:
        raise KeyError(f"no structured validator for {type_name!r}") from None
    return predicate(value)
