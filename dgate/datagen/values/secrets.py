"""Synthetic secret families.

Values are built from a seeded RNG only. Nothing is derived from, or patterned
after, a real key. Every family carries an unmistakable marker where the format
allows one: `EXAMPLE` in cloud keys, env lines and bearer tokens, and
`example.invalid` in the JWT and database URI. PEM has no safe place for a text
marker, so its body is random bytes and the value is never a working key.
"""

from __future__ import annotations

import base64
import json
import random
import re
import string

SECRET_FAMILIES = (
    "aws_key_pair",
    "jwt",
    "pem_private_key",
    "db_uri",
    "env_line",
    "bearer_token",
)

_ENV_KEYS = (
    "API_TOKEN",
    "DB_PASSWORD",
    "JWT_SIGNING_KEY",
    "SMTP_PASSWORD",
    "AWS_SECRET_ACCESS_KEY",
    "REDIS_AUTH",
    "STRIPE_SECRET_KEY",
)
_B64URL = string.ascii_letters + string.digits + "-_"
_AWS_SECRET_ALPHABET = string.ascii_letters + string.digits + "/+"
_TOKEN_ALPHABET = string.ascii_letters + string.digits + "-._"
_UPPER_ALNUM = string.ascii_uppercase + string.digits

_JWT_HEADER = {"alg": "HS256", "typ": "JWT", "kid": "example-key-1"}


def _alnum(rng: random.Random, count: int, alphabet: str = _UPPER_ALNUM) -> str:
    return "".join(rng.choice(alphabet) for _ in range(count))


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _aws_key_pair(rng: random.Random) -> str:
    access_key = "AKIA" + "EXAMPLE" + _alnum(rng, 9)
    secret_key = _alnum(rng, 30, _AWS_SECRET_ALPHABET) + "EXAMPLEKEY"
    return (
        f"AWS_ACCESS_KEY_ID={access_key}\n"
        f"AWS_SECRET_ACCESS_KEY={secret_key}"
    )


def _jwt(rng: random.Random) -> str:
    payload = {
        "iss": "https://example.invalid",
        "sub": "example-user",
        "env": "example",
        "iat": 1763000000,
        "exp": 1763003600,
        "jti": _alnum(rng, 12),
    }
    header = _b64url(json.dumps(_JWT_HEADER, separators=(",", ":")).encode())
    body = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    signature = _b64url(bytes(rng.randrange(256) for _ in range(32)))
    return f"{header}.{body}.{signature}"


def _pem_private_key(rng: random.Random) -> str:
    raw = bytes(rng.randrange(256) for _ in range(96))
    body = base64.b64encode(raw).decode()
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return f"-----BEGIN PRIVATE KEY-----\n{lines}\n-----END PRIVATE KEY-----"


def _db_uri(rng: random.Random) -> str:
    scheme = rng.choice(("postgresql", "mysql", "mongodb"))
    password = "EXAMPLE_PASSWORD_" + _alnum(rng, 8)
    host = f"db-{rng.randint(1, 9)}.example.invalid"
    return f"{scheme}://example_app:{password}@{host}:5432/payments"


def _env_line(rng: random.Random) -> str:
    return f"{rng.choice(_ENV_KEYS)}=EXAMPLE_{_alnum(rng, 24)}"


def _bearer_token(rng: random.Random) -> str:
    return "Bearer EXAMPLE_" + _alnum(rng, 32, _TOKEN_ALPHABET)


_BUILDERS = {
    "aws_key_pair": _aws_key_pair,
    "jwt": _jwt,
    "pem_private_key": _pem_private_key,
    "db_uri": _db_uri,
    "env_line": _env_line,
    "bearer_token": _bearer_token,
}

SECRET_PATTERNS = {
    "aws_key_pair": re.compile(
        r"^AWS_ACCESS_KEY_ID=AKIAEXAMPLE[A-Z0-9]{9}\n"
        r"AWS_SECRET_ACCESS_KEY=[A-Za-z0-9/+]{30}EXAMPLEKEY$"
    ),
    "jwt": re.compile(r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$"),
    "pem_private_key": re.compile(
        r"^-----BEGIN PRIVATE KEY-----\n[A-Za-z0-9+/=\n]+"
        r"-----END PRIVATE KEY-----$"
    ),
    "db_uri": re.compile(
        r"^(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://"
        r"[^\s:@]+:[^\s@]+@[^\s]+$"
    ),
    "env_line": re.compile(r"^[A-Z][A-Z0-9_]{2,40}=EXAMPLE_[A-Za-z0-9]{8,}$"),
    "bearer_token": re.compile(r"^Bearer EXAMPLE_[A-Za-z0-9._-]{16,}$"),
}


def secret(rng: random.Random) -> dict:
    family = rng.choice(SECRET_FAMILIES)
    return {
        "type": "SECRET",
        "value": _BUILDERS[family](rng),
        "value_class": "reserved_test",
        "validity": "family_shape",
        "secret_format": family,
    }


def secret_format(value: str) -> str | None:
    for family, pattern in SECRET_PATTERNS.items():
        if pattern.fullmatch(value):
            return family
    return None


def is_secret(value: str) -> bool:
    return secret_format(value) is not None
