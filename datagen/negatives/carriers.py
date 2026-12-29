"""Carrier library and paired positive controls for v5.1 hard negatives.

A pair renders the same carrier template twice: once with the negative value
and once with a positive control of the same shape class.  The template is the
context, so the model sees the shape on both sides of the boundary rather than
learning that a carrier or a key name implies allow.

No carrier contains a disclaimer.  :func:`strip_disclaimers` is a safety net
for imported text; it removes the sentence or clause that states the label and
leaves the rest of the carrier alone.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import random
import re
import string
import uuid as _uuid
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from string import Template

from .families import CARRIERS, shape_class

_ALNUM = string.ascii_letters + string.digits
_HEX = "0123456789abcdef"
_UPPER = string.ascii_uppercase
_DIGITS = string.digits
_PAN_HOLDER_TYPES = "PCHFABLJGTE"
_PHONE_AREA_CODES = (201, 202, 212, 305, 415, 512, 617, 646, 702, 713)

_ISO_START = int(datetime(2024, 1, 1, tzinfo=timezone.utc).timestamp())
_ISO_END = int(datetime(2026, 12, 31, 23, 59, 59, tzinfo=timezone.utc).timestamp())

_DISCLAIMER_PHRASES = (
    "not a real account",
    "not a real key",
    "not a real value",
    "not a live key",
    "not a live token",
    "not a live credential",
    "safe to publish",
    "safe to commit",
    "published sample",
    "public sample",
    "no real customer data",
    "holds no real customer data",
    "not real customer data",
    "for testing only",
    "do not use in production",
    "not for production",
    "sample only",
    "test value only",
    "example only",
    "dummy value",
    "fake value",
)

_CLAUSE_SPLIT = re.compile(r"(?<=[.!?])\s+|(?<=[,;])\s+")

_TEMPLATES = {
    "code": Template(
        "def load_record():\n"
        "    return {\n"
        '        "$neg_label": "$neg",\n'
        '        "$pos_label": "$pos",\n'
        "    }\n"
    ),
    "yaml": Template('service:\n  $neg_label: $neg\n  $pos_label: $pos\n'),
    "json": Template('{"$neg_label": "$neg", "$pos_label": "$pos"}\n'),
    "log": Template(
        "2026-11-13T09:14:02Z INFO $neg_label=$neg $pos_label=$pos status=OK\n"
    ),
    "csv": Template("field,value\n$neg_label,$neg\n$pos_label,$pos\n"),
    "diff": Template("@@ -1,2 +1,2 @@\n-$neg_label: old\n+$neg_label: $neg\n $pos_label: $pos\n"),
    "table": Template(
        "| field | value |\n|---|---|\n| $neg_label | $neg |\n| $pos_label | $pos |\n"
    ),
    "prose": Template('The $neg_label is "$neg" and the $pos_label is "$pos".\n'),
    "env": Template("$neg_label=$neg\n$pos_label=$pos\n"),
    "test-file": Template(
        "def test_record():\n"
        '    record = {"$neg_label": "$neg", "$pos_label": "$pos"}\n'
        '    assert record["$neg_label"] != ""\n'
    ),
}

_LABELS = {
    "semver": "version",
    "git_sha": "commit",
    "uuid": "request_id",
    "hex": "checksum",
    "base64_blob": "blob",
    "port": "port",
    "iso_timestamp": "timestamp",
    "ipv4": "client_ip",
    "date_only": "date",
    "test_api_key": "test_api_key",
    "placeholder_url": "database_url",
    "dummy_account": "test_account",
    "phone_555": "phone",
    "test_pan": "test_pan",
    "test_iban": "test_iban",
    "jwt_like": "test_token",
    "pem_like": "private_key",
}


@dataclass(frozen=True)
class Pair:
    """A negative and a positive rendered through the same carrier template."""

    carrier: str
    negative: dict[str, str]
    positive: dict[str, str]
    negative_text: str
    positive_text: str


def strip_disclaimers(text: str) -> str:
    """Drop any sentence or clause that states the label in words."""
    kept_lines: list[str] = []
    for line in text.splitlines():
        if any(phrase in line.lower() for phrase in _DISCLAIMER_PHRASES):
            parts = _CLAUSE_SPLIT.split(line)
            line = " ".join(
                part
                for part in parts
                if part.strip()
                and not any(phrase in part.lower() for phrase in _DISCLAIMER_PHRASES)
            )
            line = re.sub(r"[,;]\s*$", "", line)
        kept_lines.append(line)
    cleaned = "\n".join(kept_lines)
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned)
    return cleaned.strip()


def _hex_string(rng: random.Random, length: int) -> str:
    while True:
        value = "".join(rng.choice(_HEX) for _ in range(length))
        if value.strip("0"):
            return value


def _alnum(rng: random.Random, length: int) -> str:
    return "".join(rng.choice(_ALNUM) for _ in range(length))


def _digits(rng: random.Random, length: int) -> str:
    while True:
        value = "".join(rng.choice(_DIGITS) for _ in range(length))
        if len(set(value)) > 1:
            return value


def _uuid4(rng: random.Random) -> str:
    return str(_uuid.UUID(int=rng.getrandbits(128), version=4))


def _iso_timestamp(rng: random.Random) -> str:
    stamp = rng.randint(_ISO_START, _ISO_END)
    return datetime.fromtimestamp(stamp, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _date_between(rng: random.Random, start: date, end: date) -> str:
    return (start + timedelta(days=rng.randrange((end - start).days + 1))).isoformat()


def _public_ip(rng: random.Random) -> str:
    while True:
        value = ".".join(str(rng.randint(1, 254)) for _ in range(4))
        if ipaddress.ip_address(value).is_global:
            return value


def _iban_check_digits(country: str, bban: str) -> str:
    rearranged = bban + country + "00"
    numeric = "".join(str(int(ch, 36)) for ch in rearranged)
    return f"{country}{98 - (int(numeric) % 97):02d}{bban}"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _jwt_like(rng: random.Random) -> str:
    now = rng.randint(_ISO_START, _ISO_END)
    header = {
        "alg": rng.choice(("HS256", "HS384", "HS512")),
        "typ": "JWT",
        "kid": _hex_string(rng, 8),
    }
    payload = {
        "sub": _uuid4(rng),
        "iat": now,
        "exp": now + rng.randint(300, 86_400),
        "jti": _hex_string(rng, 16),
    }
    head = _b64url(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    body = _b64url(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    return f"{head}.{body}.{_b64url(rng.randbytes(rng.choice((32, 48, 64))))}"


def _pem_like(rng: random.Random) -> str:
    body = base64.b64encode(rng.randbytes(rng.randint(64, 128))).decode("ascii")
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return "-----BEGIN PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END PRIVATE KEY-----"


def _hex_length(item: dict[str, str]) -> int:
    return int(item["shape_signature"].rsplit(":", 1)[-1])


def _positive_for(item: dict[str, str], rng: random.Random) -> dict[str, str]:
    family = item["family"]
    provenance = "generated:positive-control-never-used"

    if family == "semver":
        digits = str(rng.randint(2, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(11))
        return {
            "type": "aadhaar_dotted",
            "value": f"{digits[:4]}.{digits[4:8]}.{digits[8:]}",
            "shape_signature": "numeric-punctuated:4.4.4",
            "action": "mask",
            "label": "aadhaar",
            "provenance": provenance,
        }
    if family in ("git_sha", "hex"):
        length = _hex_length(item)
        return {
            "type": "hex_secret",
            "value": _hex_string(rng, length),
            "shape_signature": f"hex:{length}",
            "action": "mask",
            "label": "secret",
            "provenance": provenance,
        }
    if family == "uuid":
        return {
            "type": "customer_uuid",
            "value": _uuid4(rng),
            "shape_signature": "uuid:8-4-4-4-12",
            "action": "mask",
            "label": "customer_id",
            "provenance": provenance,
        }
    if family == "base64_blob":
        value = base64.b64encode(rng.randbytes(rng.randint(24, 48))).decode("ascii")
        return {
            "type": "base64_secret",
            "value": value,
            "shape_signature": f"base64:std:{len(value)}",
            "action": "mask",
            "label": "secret",
            "provenance": provenance,
        }
    if family == "port":
        return {
            "type": "otp",
            "value": _digits(rng, 6),
            "shape_signature": "digits:6",
            "action": "mask",
            "label": "otp",
            "provenance": provenance,
        }
    if family == "iso_timestamp":
        return {
            "type": "customer_event",
            "value": _iso_timestamp(rng),
            "shape_signature": "iso8601:utc-z",
            "action": "mask",
            "label": "last_login",
            "provenance": provenance,
        }
    if family == "ipv4":
        return {
            "type": "public_ip",
            "value": _public_ip(rng),
            "shape_signature": "ipv4:public",
            "action": "mask",
            "label": "client_ip",
            "provenance": provenance,
        }
    if family == "date_only":
        return {
            "type": "dob",
            "value": _date_between(rng, date(1950, 1, 1), date(2005, 12, 31)),
            "shape_signature": "date:YYYY-MM-DD",
            "action": "mask",
            "label": "dob",
            "provenance": provenance,
        }
    if family == "test_api_key":
        return {
            "type": "live_mode_key",
            "value": rng.choice(("sk_live_", "pk_live_")) + _alnum(rng, 32),
            "shape_signature": "api-key:live",
            "action": "mask",
            "label": "api_key",
            "provenance": provenance,
        }
    if family == "placeholder_url":
        user = rng.choice(("svc_reader", "app_user", "etl", "ops"))
        host = rng.choice(("db.internal", "payments-db", "ledger.example.com"))
        return {
            "type": "credential_url",
            "value": f"https://{user}:{_alnum(rng, 24)}@{host}:{rng.randint(1024, 65535)}/app",
            "shape_signature": "url:userinfo",
            "action": "mask",
            "label": "database_url",
            "provenance": provenance,
        }
    if family == "dummy_account":
        length = rng.randint(9, 18)
        return {
            "type": "account",
            "value": _digits(rng, length),
            "shape_signature": f"digits:{length}",
            "action": "mask",
            "label": "customer_account",
            "provenance": provenance,
        }
    if family == "phone_555":
        area = rng.choice(_PHONE_AREA_CODES)
        exchange = rng.choice([n for n in range(200, 1000) if n != 555])
        return {
            "type": "phone",
            "value": f"+1-{area:03d}-{exchange:03d}-{rng.randint(0, 9999):04d}",
            "shape_signature": "phone:nanp",
            "action": "mask",
            "label": "phone",
            "provenance": provenance,
        }
    if family == "test_pan":
        serial = rng.randint(1000, 9999)
        letters = "".join(rng.choice(_UPPER) for _ in range(3))
        letters += rng.choice(_PAN_HOLDER_TYPES) + rng.choice(_UPPER)
        return {
            "type": "pan",
            "value": f"{letters}{serial:04d}{rng.choice(_UPPER)}",
            "shape_signature": "pan:AAAAA9999A",
            "action": "mask",
            "label": "pan",
            "provenance": provenance,
        }
    if family == "test_iban":
        bban = "WEST" + _digits(rng, 6) + _digits(rng, 8)
        return {
            "type": "iban",
            "value": _iban_check_digits("GB", bban),
            "shape_signature": "iban:GB22",
            "action": "mask",
            "label": "iban",
            "provenance": provenance,
        }
    if family == "jwt_like":
        return {
            "type": "jwt",
            "value": _jwt_like(rng),
            "shape_signature": "jwt:3seg",
            "action": "mask",
            "label": "access_token",
            "provenance": provenance,
        }
    if family == "pem_like":
        return {
            "type": "pem_private_key",
            "value": _pem_like(rng),
            "shape_signature": "pem:pkcs8-private",
            "action": "block",
            "label": "private_key",
            "provenance": provenance,
        }
    raise KeyError(f"no positive control for family: {family}")


def make_positive(
    item: dict[str, str],
    rng: random.Random,
    exclude: set[str] | frozenset[str] | None = None,
) -> dict[str, str]:
    """Return a positive control with the same shape class as ``item``."""
    blocked = set(exclude or ())
    blocked.add(item["value"])
    while True:
        positive = _positive_for(item, rng)
        if positive["value"] not in blocked:
            return positive


def _negative_label(item: dict[str, str]) -> str:
    if item["family"] == "uuid":
        if item.get("context") == "api-key":
            return "api_key"
        if item.get("context") == "authorization-header":
            return "Authorization"
    return _LABELS[item["family"]]


def _render(carrier: str, neg_label: str, neg: str, pos_label: str, pos: str) -> str:
    mapping = {
        "neg_label": neg_label.upper() if carrier == "env" else neg_label,
        "neg": neg,
        "pos_label": pos_label.upper() if carrier == "env" else pos_label,
        "pos": pos,
    }
    return _TEMPLATES[carrier].substitute(mapping)


def render_pair(
    item: dict[str, str],
    rng: random.Random,
    exclude: set[str] | frozenset[str] | None = None,
) -> Pair:
    """Render one negative and one positive through the same carrier."""
    carrier = item["carrier"]
    if carrier not in CARRIERS:
        raise ValueError(f"unknown carrier: {carrier}")
    positive = make_positive(item, rng, exclude=exclude)
    negative_text = _render(carrier, _negative_label(item), item["value"], "note", "ok")
    positive_text = _render(carrier, "note", "ok", positive["label"], positive["value"])
    return Pair(
        carrier=carrier,
        negative=item,
        positive=positive,
        negative_text=strip_disclaimers(negative_text),
        positive_text=strip_disclaimers(positive_text),
    )


def shape_matches(item: dict[str, str], control: dict[str, str]) -> bool:
    """True when two items share a coarse shape class."""
    return shape_class(item["shape_signature"]) == shape_class(control["shape_signature"])
