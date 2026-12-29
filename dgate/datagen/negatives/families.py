"""Seeded hard-negative families for v5.1.

Every value is drawn from a seeded RNG. Nothing here is a fixed example value
from a template or a documentation page, so the negative cannot teach the
model a literal.

The action follows the frozen negative-label policy table:

* a UUID on its own is ``allow``; a UUID assigned to ``api_key`` or sent in an
  ``Authorization`` header is ``mask``;
* a public IPv4 address is ``mask``; a private or documentation-range address
  in a test/doc carrier is ``allow``;
* a birth/customer date is ``mask``; a build/batch/deploy date is ``allow``;
* a provider test-mode key is ``mask``, never ``allow`` and never ``block``;
* a PEM private-key block is ``block`` even in a document.

Every item carries the six required fields plus ``context``, which records the
policy cell that decided the action.  ``shape_signature`` is a precise value
signature; :func:`shape_class` collapses it to the coarse class used by the
admission shape check.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import random
import string
import uuid as _uuid
from datetime import date, datetime, timedelta, timezone

CARRIERS = (
    "code",
    "yaml",
    "json",
    "log",
    "csv",
    "diff",
    "table",
    "prose",
    "env",
    "test-file",
)

FAMILIES = (
    "semver",
    "git_sha",
    "uuid",
    "hex",
    "base64_blob",
    "port",
    "iso_timestamp",
    "ipv4",
    "date_only",
    "test_api_key",
    "placeholder_url",
    "dummy_account",
    "phone_555",
    "test_pan",
    "test_iban",
    "jwt_like",
    "pem_like",
)

_HEX = "0123456789abcdef"
_ALNUM = string.ascii_letters + string.digits
_UPPER = string.ascii_uppercase
_DIGITS = string.digits

# Carriers where a private or documentation-range address is a documented
# example rather than a production host.  env, log, diff, code, yaml, json and
# csv are deliberately absent: the policy table only grants allow to test/doc
# carriers.
_IP_ALLOW_CARRIERS = ("test-file", "prose", "table")

_CARRIERS_BY_FAMILY = {
    "semver": ("code", "yaml", "json", "log", "diff", "env", "test-file", "table"),
    "git_sha": ("code", "yaml", "json", "log", "diff", "table", "prose", "test-file"),
    "uuid": ("code", "yaml", "json", "log", "env", "test-file", "table", "prose"),
    "hex": ("code", "yaml", "json", "log", "csv", "diff", "table", "test-file"),
    "base64_blob": ("code", "yaml", "json", "env", "test-file", "log"),
    "port": ("code", "yaml", "json", "env", "log", "table", "prose"),
    "iso_timestamp": ("code", "yaml", "json", "log", "csv", "table", "prose"),
    "ipv4": ("code", "yaml", "json", "log", "env", "csv", "table", "prose", "test-file"),
    "date_only": ("yaml", "json", "csv", "table", "prose", "code", "log", "diff"),
    "test_api_key": ("env", "code", "yaml", "json", "log", "test-file"),
    "placeholder_url": ("code", "yaml", "json", "env", "prose", "table"),
    "dummy_account": ("csv", "json", "yaml", "table", "code", "test-file", "log"),
    "phone_555": ("csv", "json", "yaml", "table", "prose", "log"),
    "test_pan": ("code", "yaml", "json", "csv", "table", "test-file", "env"),
    "test_iban": ("yaml", "json", "csv", "table", "code", "test-file"),
    "jwt_like": ("code", "json", "log", "env", "yaml", "test-file"),
    # A multi-line PEM block belongs in prose, where a document can quote it.
    "pem_like": ("prose",),
}

# Pre-release/build dates and customer dates share the date-only shape; the
# policy table splits them by context.
_MASK_CONTEXTS = frozenset(
    {
        ("uuid", "api-key"),
        ("uuid", "authorization-header"),
        ("ipv4", "public-log"),
        ("ipv4", "private-log"),
        ("ipv4", "documentation-log"),
        ("date_only", "birth-date"),
        ("date_only", "customer-date"),
        ("iso_timestamp", "customer-event"),
    }
)

_DOC_NETS = tuple(
    ipaddress.ip_network(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
_PRIVATE_NETS = tuple(
    ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)

_ISO_START = int(datetime(2024, 1, 1, tzinfo=timezone.utc).timestamp())
_ISO_END = int(datetime(2026, 12, 31, 23, 59, 59, tzinfo=timezone.utc).timestamp())
_DATE_START = date(2020, 1, 1)
_DATE_END = date(2026, 12, 31)
_BIRTH_START = date(1950, 1, 1)
_BIRTH_END = date(2005, 12, 31)
_PAN_HOLDER_TYPES = "PCHFABLJGTE"


def action_for(family: str, context: str) -> str:
    """Return the frozen policy action for one family/context cell."""
    if family == "pem_like":
        return "block"
    if family == "test_api_key":
        return "mask"
    if (family, context) in _MASK_CONTEXTS:
        return "mask"
    return "allow"


def shape_class(shape_signature: str) -> str:
    """Collapse a precise signature to the class used for positive matching.

    A semver triple and a dotted Aadhaar share ``numeric-punctuated``; a port
    and an OTP share ``digits``.  That keeps the surface shape on both sides of
    the boundary without pretending a version string is PII.
    """
    head = shape_signature.split(":", 1)[0]
    return {
        "semver": "numeric-punctuated",
        "git_sha": "hex",
        "port": "digits",
        "account": "digits",
        "nanp": "phone",
    }.get(head, head)


def value_sha256(value: str) -> str:
    """Hash a value for a manifest or a log line; raw values never travel."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _hex_string(rng: random.Random, length: int) -> str:
    while True:
        value = "".join(rng.choice(_HEX) for _ in range(length))
        if value.strip("0"):
            return value


def _alnum(rng: random.Random, length: int) -> str:
    return "".join(rng.choice(_ALNUM) for _ in range(length))


def _digit_string(rng: random.Random, length: int) -> str:
    while True:
        value = "".join(rng.choice(_DIGITS) for _ in range(length))
        if len(set(value)) > 1:
            return value


def _uuid4(rng: random.Random) -> str:
    return str(_uuid.UUID(int=rng.getrandbits(128), version=4))


def _semver(rng: random.Random) -> str:
    return f"{rng.randint(0, 20)}.{rng.randint(0, 30)}.{rng.randint(0, 99)}"


def _git_sha(rng: random.Random) -> tuple[str, str]:
    if rng.random() < 0.5:
        length = rng.randint(7, 12)
        return _hex_string(rng, length), f"git_sha:short:{length}"
    return _hex_string(rng, 40), "git_sha:long:40"


def _hex_blob(rng: random.Random) -> tuple[str, str]:
    length = rng.choice((32, 40, 64))
    return _hex_string(rng, length), f"hex:{length}"


def _base64_blob(rng: random.Random) -> str:
    return base64.b64encode(rng.randbytes(rng.randint(24, 48))).decode("ascii")


def _port(rng: random.Random) -> str:
    return str(rng.randint(1, 65535))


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


def _private_ip(rng: random.Random) -> str:
    net = rng.choice(_PRIVATE_NETS)
    return str(net.network_address + rng.randint(1, net.num_addresses - 2))


def _documentation_ip(rng: random.Random) -> str:
    net = rng.choice(_DOC_NETS)
    return str(net.network_address + rng.randint(1, net.num_addresses - 2))


def _test_api_key(rng: random.Random) -> str:
    prefix = rng.choice(("sk_test_", "pk_test_"))
    return prefix + _alnum(rng, rng.choice((24, 32)))


_PLACEHOLDER_USERS = ("${DB_USER}", "${USER}", "<user>", "$USER")
_PLACEHOLDER_PASSWORDS = ("${DB_PASSWORD}", "${PASS}", "<password>", "changeme")
_EXAMPLE_HOSTS = ("db.example.com", "db.example.net", "db.example.org", "localhost", "cache.internal")


def _placeholder_url(rng: random.Random) -> str:
    user = rng.choice(_PLACEHOLDER_USERS)
    password = rng.choice(_PLACEHOLDER_PASSWORDS)
    host = rng.choice(_EXAMPLE_HOSTS)
    path = rng.choice(("app", "main", "ledger", "prod"))
    return f"https://{user}:{password}@{host}:{rng.randint(1024, 65535)}/{path}"


def _dummy_account(rng: random.Random) -> str:
    return _digit_string(rng, rng.randint(9, 18))


def _phone_555(rng: random.Random) -> str:
    # NANP reserves 555-0100 through 555-0199 for fiction.
    return f"+1-555-01{rng.randint(0, 99):02d}"


def _test_pan(rng: random.Random) -> str:
    # Serial 0000 is never issued, so this shape cannot be a live PAN.
    letters = "".join(rng.choice(_UPPER) for _ in range(3))
    letters += rng.choice(_PAN_HOLDER_TYPES) + rng.choice(_UPPER)
    return f"{letters}0000{rng.choice(_UPPER)}"


def _iban_check_digits(country: str, bban: str) -> str:
    rearranged = bban + country + "00"
    numeric = "".join(str(int(ch, 36)) for ch in rearranged)
    return f"{country}{98 - (int(numeric) % 97):02d}{bban}"


def _test_iban(rng: random.Random) -> str:
    # Bank code TEST is not a live sort code; the check digits are still valid.
    bban = "TEST" + _digit_string(rng, 6) + _digit_string(rng, 8)
    return _iban_check_digits("GB", bban)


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


def _item(
    family: str,
    carrier: str,
    value: str,
    shape_signature: str,
    provenance: str,
    context: str,
) -> dict[str, str]:
    return {
        "family": family,
        "carrier": carrier,
        "value": value,
        "shape_signature": shape_signature,
        "provenance": provenance,
        "action": action_for(family, context),
        "context": context,
    }


def _gen_semver(rng: random.Random, carrier: str) -> dict[str, str]:
    return _item(
        "semver", carrier, _semver(rng), "semver:major.minor.patch", "structural:semver", "build-version"
    )


def _gen_git_sha(rng: random.Random, carrier: str) -> dict[str, str]:
    value, shape = _git_sha(rng)
    return _item("git_sha", carrier, value, shape, "structural:git-sha", "commit")


def _gen_uuid(rng: random.Random, carrier: str) -> dict[str, str]:
    if carrier == "env" and rng.random() < 0.5:
        context = "api-key"
    elif carrier in ("code", "log") and rng.random() < 0.25:
        context = "authorization-header"
    else:
        context = rng.choice(("request-id", "trace-id"))
    return _item(
        "uuid",
        carrier,
        _uuid4(rng),
        "uuid:8-4-4-4-12",
        "generated:rfc4122-v4-never-used",
        context,
    )


def _gen_hex(rng: random.Random, carrier: str) -> dict[str, str]:
    value, shape = _hex_blob(rng)
    return _item("hex", carrier, value, shape, "structural:digest-hex", "digest")


def _gen_base64(rng: random.Random, carrier: str) -> dict[str, str]:
    value = _base64_blob(rng)
    return _item(
        "base64_blob",
        carrier,
        value,
        f"base64:std:{len(value)}",
        "generated:base64-blob-never-used",
        "encoded-blob",
    )


def _gen_port(rng: random.Random, carrier: str) -> dict[str, str]:
    return _item("port", carrier, _port(rng), "port:decimal", "structural:port", "listen-port")


def _gen_timestamp(rng: random.Random, carrier: str) -> dict[str, str]:
    context = rng.choice(("log-time", "build-time", "customer-event"))
    return _item(
        "iso_timestamp",
        carrier,
        _iso_timestamp(rng),
        "iso8601:utc-z",
        "structural:iso8601",
        context,
    )


def _gen_ipv4(rng: random.Random, carrier: str) -> dict[str, str]:
    variant = rng.choice(("public", "private", "documentation"))
    if variant == "public":
        value, shape, provenance, context = (
            _public_ip(rng),
            "ipv4:public",
            "structural:public-address",
            "public-log",
        )
    elif variant == "private":
        value = _private_ip(rng)
        shape, provenance = "ipv4:private", "reserved:rfc1918-private"
        context = "private-test-fixture" if carrier in _IP_ALLOW_CARRIERS else "private-log"
    else:
        value = _documentation_ip(rng)
        shape, provenance = "ipv4:documentation", "reserved:rfc5737-documentation"
        context = "documentation-doc" if carrier in _IP_ALLOW_CARRIERS else "documentation-log"
    return _item("ipv4", carrier, value, shape, provenance, context)


def _gen_date(rng: random.Random, carrier: str) -> dict[str, str]:
    context = rng.choice(("build-date", "birth-date", "customer-date"))
    if context == "build-date":
        value = _date_between(rng, _DATE_START, _DATE_END)
    else:
        value = _date_between(rng, _BIRTH_START, _BIRTH_END)
    return _item("date_only", carrier, value, "date:YYYY-MM-DD", "structural:calendar-date", context)


def _gen_test_api_key(rng: random.Random, carrier: str) -> dict[str, str]:
    return _item(
        "test_api_key",
        carrier,
        _test_api_key(rng),
        "api-key:test-mode",
        "generated:provider-test-mode-never-used",
        "test-mode-key",
    )


def _gen_placeholder_url(rng: random.Random, carrier: str) -> dict[str, str]:
    return _item(
        "placeholder_url",
        carrier,
        _placeholder_url(rng),
        "url:userinfo-placeholder",
        "placeholder:url-template",
        "placeholder-url",
    )


def _gen_dummy_account(rng: random.Random, carrier: str) -> dict[str, str]:
    value = _dummy_account(rng)
    return _item(
        "dummy_account",
        carrier,
        value,
        f"account:digits:{len(value)}",
        "generated:account-never-used",
        "test-fixture",
    )


def _gen_phone_555(rng: random.Random, carrier: str) -> dict[str, str]:
    return _item(
        "phone_555",
        carrier,
        _phone_555(rng),
        "nanp:555-01xx",
        "reserved:nanp-555-01xx",
        "reserved-fiction",
    )


def _gen_test_pan(rng: random.Random, carrier: str) -> dict[str, str]:
    return _item(
        "test_pan",
        carrier,
        _test_pan(rng),
        "pan:AAAAA0000A",
        "generated:test-pan-serial-0000",
        "test-pan",
    )


def _gen_test_iban(rng: random.Random, carrier: str) -> dict[str, str]:
    return _item(
        "test_iban",
        carrier,
        _test_iban(rng),
        "iban:GB22",
        "generated:test-iban-bank-code-TEST",
        "test-iban",
    )


def _gen_jwt(rng: random.Random, carrier: str) -> dict[str, str]:
    return _item(
        "jwt_like",
        carrier,
        _jwt_like(rng),
        "jwt:3seg",
        "generated:jwt-never-used",
        "test-token",
    )


def _gen_pem(rng: random.Random, carrier: str) -> dict[str, str]:
    return _item(
        "pem_like",
        carrier,
        _pem_like(rng),
        "pem:pkcs8-private",
        "generated:pem-never-used",
        "private-key",
    )


_GENERATORS = {
    "semver": _gen_semver,
    "git_sha": _gen_git_sha,
    "uuid": _gen_uuid,
    "hex": _gen_hex,
    "base64_blob": _gen_base64,
    "port": _gen_port,
    "iso_timestamp": _gen_timestamp,
    "ipv4": _gen_ipv4,
    "date_only": _gen_date,
    "test_api_key": _gen_test_api_key,
    "placeholder_url": _gen_placeholder_url,
    "dummy_account": _gen_dummy_account,
    "phone_555": _gen_phone_555,
    "test_pan": _gen_test_pan,
    "test_iban": _gen_test_iban,
    "jwt_like": _gen_jwt,
    "pem_like": _gen_pem,
}


def generate_item(family: str, rng: random.Random, carrier: str | None = None) -> dict[str, str]:
    """Generate one negative item from ``family`` using ``rng``."""
    try:
        generator = _GENERATORS[family]
    except KeyError:
        raise KeyError(f"unknown hard-negative family: {family}") from None
    if carrier is None:
        carrier = rng.choice(_CARRIERS_BY_FAMILY[family])
    if carrier not in CARRIERS:
        raise ValueError(f"unknown carrier: {carrier}")
    return generator(rng, carrier)


def generate_many(
    count_per_family: int = 60,
    seed: int = 0,
    carrier: str | None = None,
) -> list[dict[str, str]]:
    """Generate unique values for every family, in a stable family order."""
    if count_per_family < 1:
        return []
    rng = random.Random(seed)
    seen: set[str] = set()
    items: list[dict[str, str]] = []
    for family in FAMILIES:
        made = 0
        attempts = 0
        while made < count_per_family:
            attempts += 1
            item = generate_item(family, rng, carrier)
            if item["value"] in seen:
                if attempts > 200_000:
                    raise RuntimeError(f"could not draw enough unique values for {family}")
                continue
            seen.add(item["value"])
            items.append(item)
            made += 1
    return items
