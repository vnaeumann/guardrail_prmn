"""Generators for the 16 structured Indian identifier types.

Every function takes a seeded `random.Random` and returns
`{type, value, value_class, validity}`. Values are invented: checksums are
computed locally and no real identifier, customer record or card range is used.
Aadhaar and GSTIN are random-valid; cards draw only from the test-BIN allowlist.
PAN's trailing check letter is unpublished, so PAN is shape-only and its serial
rerolls the single forbidden value `0000`.
"""

from __future__ import annotations

import random
import string

from . import pii, validators

PAN_HOLDER_TYPES = "PCHFATBLJG"

DL_STATE_CODES = (
    "AP", "AR", "AS", "BR", "CG", "DL", "GA", "GJ", "HR", "HP",
    "JH", "KA", "KL", "MP", "MH", "MN", "ML", "MZ", "NL", "OD",
    "PB", "RJ", "SK", "TN", "TG", "TR", "UP", "UK", "WB",
)

ACCOUNT_LENGTHS = tuple(range(9, 19))

# 8 choices for the first digit x 10**10 tails x ~1/10 Verhoeff: about 8e9
# random-valid Aadhaar values. At 20k draws the birthday collision probability
# is below 3e-5. The exact count is a collision estimate, not a guarantee.
AADHAAR_RANDOM_VALID_ESTIMATE = 8_000_000_000

INDIA_TYPES = (
    "AADHAAR", "VID", "PAN", "IFSC", "GSTIN", "UPI", "CARD", "ACCOUNT",
    "CKYC", "BOID", "UAN", "EPIC", "PASSPORT", "DRIVING_LICENCE", "PHONE",
    "EMAIL",
)


def _digits(rng: random.Random, count: int) -> str:
    return "".join(rng.choice(string.digits) for _ in range(count))


def _row(type_name: str, value: str, value_class: str, validity: str) -> dict:
    return {
        "type": type_name,
        "value": value,
        "value_class": value_class,
        "validity": validity,
    }


def aadhaar(rng: random.Random) -> dict:
    while True:
        base = rng.choice("23456789") + _digits(rng, 10)
        value = base + validators.verhoeff_check_digit(base)
        if not (validators.is_palindrome(value) or validators.is_all_same(value)):
            return _row("AADHAAR", value, "random_valid", "verhoeff")


def vid(rng: random.Random) -> dict:
    base = rng.choice("123456789") + _digits(rng, 14)
    value = base + validators.verhoeff_check_digit(base)
    return _row("VID", value, "random_valid", "verhoeff")


def pan(rng: random.Random) -> dict:
    letters = string.ascii_uppercase
    serial = _digits(rng, 4)
    while serial == "0000":  # the one forbidden serial; reroll keeps the rest
        serial = _digits(rng, 4)
    value = (
        "".join(rng.choice(letters) for _ in range(3))
        + rng.choice(PAN_HOLDER_TYPES)
        + rng.choice(letters)
        + serial
        + rng.choice(letters)
    )
    return _row("PAN", value, "shape_only", "structure")


def ifsc(rng: random.Random) -> dict:
    value = rng.choice(validators.IFSC_BANK_CODES) + "0" + _digits(rng, 6)
    return _row("IFSC", value, "shape_only", "structure+gazetteer")


def gstin(rng: random.Random) -> dict:
    body = (
        rng.choice(validators.GSTIN_STATE_CODES)
        + pan(rng)["value"]
        + rng.choice("123456789" + string.ascii_uppercase)
        + "Z"
    )
    value = body + validators.gstin_check_char(body)
    return _row("GSTIN", value, "random_valid", "mod36")


def upi(rng: random.Random) -> dict:
    local = pii.given_name(rng).lower()
    if rng.random() < 0.6:
        local += rng.choice((".", "_")) + _digits(rng, rng.randint(2, 4))
    value = f"{local}@{rng.choice(validators.UPI_LIVE_HANDLES)}"
    return _row("UPI", value, "shape_only", "shape+handle")


def card(rng: random.Random) -> dict:
    body = rng.choice(validators.CARD_TEST_BINS) + _digits(rng, 9)
    value = body + validators.luhn_check_digit(body)
    return _row("CARD", value, "reserved_test", "luhn+test_bin")


def account(rng: random.Random) -> dict:
    length = rng.choice(ACCOUNT_LENGTHS)
    value = rng.choice("123456789") + _digits(rng, length - 1)
    return _row("ACCOUNT", value, "shape_only", "shape")


def ckyc(rng: random.Random) -> dict:
    value = rng.choice("123456789") + _digits(rng, 13)
    return _row("CKYC", value, "shape_only", "shape")


def boid(rng: random.Random) -> dict:
    if rng.random() < 0.5:
        value = rng.choice("123456789") + _digits(rng, 15)  # CDSL, 16 digits
    else:
        value = "IN" + _digits(rng, 14)  # NSDL, IN + 6-digit DP ID + 8-digit client
    return _row("BOID", value, "shape_only", "shape")


def uan(rng: random.Random) -> dict:
    value = "1" + _digits(rng, 11)
    return _row("UAN", value, "shape_only", "shape")


def epic(rng: random.Random) -> dict:
    value = "".join(rng.choice(string.ascii_uppercase) for _ in range(3)) + _digits(rng, 7)
    return _row("EPIC", value, "shape_only", "shape")


def passport(rng: random.Random) -> dict:
    value = rng.choice(string.ascii_uppercase) + _digits(rng, 7)
    return _row("PASSPORT", value, "shape_only", "shape")


def driving_licence(rng: random.Random) -> dict:
    value = (
        rng.choice(DL_STATE_CODES)
        + f"{rng.randint(1, 99):02d}"
        + f"{rng.randint(1990, 2026):04d}"
        + _digits(rng, 7)
    )
    return _row("DRIVING_LICENCE", value, "shape_only", "shape")


def phone(rng: random.Random) -> dict:
    return pii.phone(rng)


def email(rng: random.Random) -> dict:
    return pii.email(rng)
