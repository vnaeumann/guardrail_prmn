"""v5.1 value layer: generators plus the one oracle they are checked against.

Usage:

    import random
    from datagen.values import generate, validate

    row = generate("AADHAAR", random.Random(7))
    assert validate(row["type"], row["value"])

Each value is a dict with `type`, `value`, `value_class` and `validity`.
`value_class` is one of `VALUE_CLASSES`; `validity` names the check that was
applied (`verhoeff`, `mod36`, `luhn+test_bin`, `structure`, `shape`, ...).

v2's editable install also claims the top-level name `datagen` in this
repository's virtualenv, so `v5.1` must precede it on `sys.path`. The tests
insert `v5.1` themselves.
"""

from __future__ import annotations

import random

from . import india, pii, secrets, validators

VALUE_CLASSES = validators.VALUE_CLASSES

ALL_TYPES = india.INDIA_TYPES + ("NAME", "ADDRESS", "DOB", "CUSTOMER_ID", "SECRET")

GENERATORS = {
    "AADHAAR": india.aadhaar,
    "VID": india.vid,
    "PAN": india.pan,
    "IFSC": india.ifsc,
    "GSTIN": india.gstin,
    "UPI": india.upi,
    "CARD": india.card,
    "ACCOUNT": india.account,
    "CKYC": india.ckyc,
    "BOID": india.boid,
    "UAN": india.uan,
    "EPIC": india.epic,
    "PASSPORT": india.passport,
    "DRIVING_LICENCE": india.driving_licence,
    "PHONE": india.phone,
    "EMAIL": india.email,
    "NAME": pii.name,
    "ADDRESS": pii.address,
    "DOB": pii.dob,
    "CUSTOMER_ID": pii.customer_id,
    "SECRET": secrets.secret,
}


def generate(type_name: str, rng: random.Random) -> dict:
    try:
        generator = GENERATORS[type_name]
    except KeyError:
        raise KeyError(f"no value generator for {type_name!r}") from None
    return generator(rng)


def validate(type_name: str, value: str) -> bool:
    if type_name in validators.STRUCTURED_TYPES:
        return validators.validate(type_name, value)
    if type_name in pii.PII_TYPES:
        return pii.validate(type_name, value)
    if type_name == "SECRET":
        return secrets.is_secret(value)
    raise KeyError(f"no value validator for {type_name!r}")
