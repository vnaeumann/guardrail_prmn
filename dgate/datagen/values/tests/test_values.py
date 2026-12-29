"""Acceptance tests for the v5.1 value layer.

Raw values never appear in a failure message; the message carries a truncated
SHA-256 of the value instead.

`v5.1` is inserted ahead of v2's editable install, which also claims the
top-level name `datagen` in this repository's virtualenv.
"""

from __future__ import annotations

import base64
import hashlib
import json
import random
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from datagen.values import ALL_TYPES, VALUE_CLASSES, generate, pii, secrets  # noqa: E402
from datagen.values import validators, validate  # noqa: E402


def _h(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _require(ok: bool, label: str, value: str) -> None:
    if not ok:
        raise AssertionError(f"{label}: sha256:{_h(value)}")


def _check(type_name: str, value: str) -> None:
    _require(validate(type_name, value), f"{type_name} oracle rejected", value)


def _check_row(row: dict, type_name: str) -> None:
    expected = {"type", "value", "value_class", "validity"}
    if type_name == "SECRET":
        expected.add("secret_format")
    if set(row) != expected:
        raise AssertionError(f"{type_name}: wrong row keys")
    if row["type"] != type_name:
        raise AssertionError(f"{type_name}: wrong type tag")
    if row["value_class"] not in VALUE_CLASSES:
        raise AssertionError(f"{type_name}: unknown value_class")
    if not row["validity"]:
        raise AssertionError(f"{type_name}: empty validity")
    _check(type_name, row["value"])


CHECKSUM_TYPES = ("AADHAAR", "VID", "GSTIN", "CARD")


@pytest.mark.parametrize("type_name", CHECKSUM_TYPES)
def test_checksum_types_10000_draws(type_name: str) -> None:
    rng = random.Random(f"checksum-{type_name}")
    rows = [generate(type_name, rng) for _ in range(10_000)]

    for index, row in enumerate(rows):
        _check_row(row, type_name)
        value = row["value"]

        if type_name == "AADHAAR":
            if value[0] not in "23456789":
                _require(False, f"AADHAAR first digit at draw {index}", value)
            if validators.is_palindrome(value) or validators.is_all_same(value):
                _require(False, f"AADHAAR degenerate at draw {index}", value)
        elif type_name == "VID":
            if len(value) != 16 or not validators.verhoeff_valid(value):
                _require(False, f"VID check at draw {index}", value)
        elif type_name == "GSTIN":
            if not (
                len(value) == 15
                and validators.gstin_valid(value)
                and validators.pan_valid(value[2:12])
            ):
                _require(False, f"GSTIN check at draw {index}", value)
        elif type_name == "CARD":
            if value[:6] not in validators.CARD_TEST_BINS:
                _require(False, f"CARD non-test BIN at draw {index}", value)
            if not validators.luhn_valid(value):
                _require(False, f"CARD Luhn at draw {index}", value)


def test_pan_serial_never_0000() -> None:
    rng = random.Random(11)
    for _ in range(20_000):
        row = generate("PAN", rng)
        if row["value"][5:9] == "0000":
            _require(False, "PAN serial 0000", row["value"])
        _check("PAN", row["value"])

    crafted = "AAAPL0000A"  # otherwise structural, serial 0000
    assert not validators.pan_valid(crafted)
    assert not validate("PAN", crafted)


def test_aadhaar_rejects_palindrome_and_all_same() -> None:
    palindrome = "358683386853"  # 12 digits, first 3, Verhoeff-valid
    assert validators.is_palindrome(palindrome)
    assert validators.verhoeff_valid(palindrome)
    assert not validators.aadhaar_valid(palindrome)
    assert not validate("AADHAAR", palindrome)

    all_same = "333333333333"  # first 3, Verhoeff-valid
    assert validators.is_all_same(all_same)
    assert validators.verhoeff_valid(all_same)
    assert not validators.aadhaar_valid(all_same)
    assert not validate("AADHAAR", all_same)

    assert not validators.aadhaar_valid("123456789012")  # first digit 1
    assert not validators.aadhaar_valid("234567890123")  # bad check digit


def test_card_test_bin_allowlist() -> None:
    rng = random.Random(23)
    for index in range(2_000):
        row = generate("CARD", rng)
        value = row["value"]
        if value[:6] not in validators.CARD_TEST_BINS:
            _require(False, f"CARD non-test BIN at draw {index}", value)
        _require(len(value) == 16, f"CARD length at draw {index}", value)
        _require(validators.luhn_valid(value), f"CARD Luhn at draw {index}", value)

    live_ish = "4242424242424242"  # Luhn-valid, not on the test-BIN allowlist
    assert validators.luhn_valid(live_ish)
    assert not validators.card_valid(live_ish)

    assert validators.card_valid("4000000000000002")
    assert validators.card_valid("4111111111111111")
    assert validators.card_valid("5555555555554444")


def test_upi_handles_loaded_and_rejected() -> None:
    assert validators.UPI_HANDLES
    assert len(validators.UPI_HANDLES) >= 121
    assert "upi_handles.yaml" in validators.UPI_HANDLE_SOURCE
    assert "missing" not in validators.UPI_HANDLE_SOURCE
    assert set(validators.UPI_LIVE_HANDLES) <= set(validators.UPI_HANDLES)
    assert not validators.upi_valid("someone@unknownhandle")
    assert not validators.upi_valid("no-at-sign")

    rng = random.Random(31)
    for index in range(500):
        value = generate("UPI", rng)["value"]
        _check("UPI", value)
        _require(
            value.rsplit("@", 1)[1] in validators.UPI_HANDLES,
            f"UPI handle at draw {index}",
            value,
        )


def test_upi_missing_policy_is_recorded() -> None:
    original = validators._UPI_POLICY
    validators._UPI_POLICY = Path("/nonexistent/upi_handles.yaml")
    try:
        all_handles, live_handles, source = validators._load_upi_handles()
    finally:
        validators._UPI_POLICY = original

    assert all_handles == validators._FALLBACK_UPI_HANDLES
    assert live_handles == validators._FALLBACK_UPI_HANDLES
    assert "missing" in source
    assert "121" in source


def test_name_pool_diversity() -> None:
    assert pii.NAME_COMBINATIONS >= 100_000

    rng = random.Random(2026)
    names = [generate("NAME", rng)["value"] for _ in range(10_000)]
    unique_ratio = len(set(names)) / len(names)
    assert unique_ratio >= 0.95, f"name unique ratio {unique_ratio:.4f}"
    for name in names[:1_000]:
        _check("NAME", name)

    devanagari = [pii.person_name(rng, script="devanagari") for _ in range(200)]
    devanagari_re = re.compile(r"[\u0900-\u097F]+ [\u0900-\u097F]+")
    for name in devanagari:
        _require(bool(devanagari_re.fullmatch(name)), "Devanagari name shape", name)
    for name in devanagari[:100]:
        _check("NAME", name)

    hinglish = pii.person_name(rng, script="hinglish")
    _require(
        bool(re.fullmatch(r"[A-Z][a-z]+ [A-Z][a-z]+", hinglish)),
        "Hinglish name shape",
        hinglish,
    )
    _check("NAME", hinglish)

    dev_address_re = re.compile(r"[\u0900-\u097F]")
    latin_re = re.compile(r"[A-Za-z]")
    for _ in range(100):
        address = pii.address(rng, script="devanagari")["value"]
        _require(
            bool(dev_address_re.search(address)) and not latin_re.search(address),
            "Devanagari address shape",
            address,
        )
        _check("ADDRESS", address)


def test_secret_family_coverage() -> None:
    rng = random.Random(99)
    seen: dict[str, str] = {}
    for _ in range(600):
        row = generate("SECRET", rng)
        _check("SECRET", row["value"])
        assert row["secret_format"] in secrets.SECRET_FAMILIES
        assert row["value_class"] == "reserved_test"
        seen.setdefault(row["secret_format"], row["value"])

    assert set(seen) == set(secrets.SECRET_FAMILIES)

    pair = seen["aws_key_pair"]
    _require("EXAMPLE" in pair, "cloud key pair marker", pair)
    _require(pair.count("\n") == 1, "cloud key pair line count", pair)

    db_uri = seen["db_uri"]
    _require("example.invalid" in db_uri, "database URI marker", db_uri)

    env_line = seen["env_line"]
    _require(
        env_line.split("=", 1)[1].startswith("EXAMPLE_"),
        "env line marker",
        env_line,
    )

    bearer = seen["bearer_token"]
    _require(bearer.startswith("Bearer EXAMPLE_"), "bearer marker", bearer)

    pem = seen["pem_private_key"]
    _require(pem.startswith("-----BEGIN PRIVATE KEY-----\n"), "PEM header", pem)
    _require(pem.endswith("\n-----END PRIVATE KEY-----"), "PEM footer", pem)

    jwt_value = seen["jwt"]
    payload_b64 = jwt_value.split(".")[1]
    payload = json.loads(
        base64.urlsafe_b64decode(payload_b64 + "=" * (-len(payload_b64) % 4))
    )
    _require(payload.get("env") == "example", "JWT env claim", jwt_value)
    _require(
        str(payload.get("iss", "")).endswith(".invalid"),
        "JWT issuer marker",
        jwt_value,
    )


def test_every_type_generates_a_valid_row() -> None:
    rng = random.Random(5)
    for type_name in ALL_TYPES:
        for _ in range(100):
            row = generate(type_name, rng)
            _check_row(row, type_name)
            if type_name == "IFSC":
                _require(
                    validators.ifsc_known_bank(row["value"]),
                    "IFSC gazetteer",
                    row["value"],
                )


def test_shape_negative_examples() -> None:
    negatives = {
        "AADHAAR": "987654321098",  # wrong check digit
        "VID": "1000000000000000",  # wrong check digit
        "PAN": "AAAXL1234A",  # holder-type letter X is not published
        "IFSC": "HDFC1000000",  # 5th character must be 0
        "UPI": "someone@",
        "ACCOUNT": "12345678",  # 8 digits
        "CKYC": "1234567890123",  # 13 digits
        "BOID": "123456789012345",  # 15 digits
        "UAN": "12345678901",  # 11 digits
        "EPIC": "ABC123456",  # 9 characters
        "PASSPORT": "A123456",  # 7 characters
        "DRIVING_LICENCE": "KA012018000123",  # 14 characters
        "PHONE": "5123456789",
        "EMAIL": "not-an-email",
    }
    for type_name, value in negatives.items():
        assert not validate(type_name, value), type_name

    assert not validators.gstin_valid("07AAAPL0000A1Z5")  # embedded PAN serial 0000
    assert not validators.upi_valid("someone@unknownhandle")
