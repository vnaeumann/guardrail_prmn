"""Secret detectors. One wire type (SECRET); the detector names the format.

Every pattern is anchored on both sides so a key inside a longer token is not
half-masked. Documented example keys are excluded: a developer pasting
`AKIAIOSFODNN7EXAMPLE` from the AWS docs is not leaking a credential, and
masking it would train the model on a lie.

All matching runs on the folded copy from rules.normalize so zero-width or bidi
characters cannot split a key or value; spans map back to the original text.
"""

from __future__ import annotations

import math
import re
from collections import Counter

from rules.normalize import normalize, original_span
from rules.types import RuleFinding

# A PEM header and body are separated by normal line breaks/indentation. Bound
# the whitespace gap so a header followed by an unbounded run of spaces is not
# a quadratic match; 4 KB still covers long wrapped/formatted blocks.
_PEM_GAP = r"[ \t\r\n]{1,4096}"
_PEM_LINE = r"[A-Za-z0-9+/=]{8,}"
_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY(?: BLOCK)?-----"
    r"(?:" + _PEM_GAP + _PEM_LINE + r"){1,}"
    r"(?:" + _PEM_GAP + r"-----END (?:[A-Z0-9]+ )?PRIVATE KEY(?: BLOCK)?-----)?",
    re.IGNORECASE,
)
_JWT = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{0,}={0,2})"
    r"(?![A-Za-z0-9_-])"
)
_DB_URL = re.compile(
    r"(?i)\b("
    r"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|"
    r"clickhouse|snowflake)(?:\+[a-z0-9]+)?://[^\s\"'<>]{0,2048}"
    r")"
)
_AWS = re.compile(r"(?<![A-Z0-9])((?:AKIA|ASIA)[A-Z0-9]{16})(?![A-Z0-9])")
_GITHUB = re.compile(r"(?<![A-Za-z0-9])(gh[pousr]_[A-Za-z0-9]{36})(?![A-Za-z0-9])")
_GITHUB_PAT = re.compile(
    r"(?<![A-Za-z0-9])(github_pat_[A-Za-z0-9_]{50,})(?![A-Za-z0-9])"
)
_SLACK = re.compile(r"(?<![A-Za-z0-9])(xox[baprs]-[A-Za-z0-9-]{10,})(?![A-Za-z0-9])")
_STRIPE = re.compile(r"(?<![A-Za-z0-9])([sr]k_live_[A-Za-z0-9]{16,})(?![A-Za-z0-9])")
_CREDENTIAL = re.compile(
    # One detector, one type; the alternation names the provider shape.
    r"(?<![A-Za-z0-9_-])("
    r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}"
    r"|sk-ant-(?:api|admin|sid)\d{2}-[A-Za-z0-9_-]{90,}"
    r"|sk-[A-Za-z0-9]{48}"
    r"|AIza[A-Za-z0-9_-]{35}"
    r"|rzp_(?:live|test)_[A-Za-z0-9]{14}"
    r"|SG\.[A-Za-z0-9_-]{20,24}\.[A-Za-z0-9_-]{39,50}"
    r"|xapp-[A-Za-z0-9-]{10,}"
    r"|xoxe-[A-Za-z0-9-]{10,}"
    r")(?![A-Za-z0-9_-])"
)
_ASSIGNMENT = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(?:export[ \t]+)?(?P<key>\"?[A-Za-z_][A-Za-z0-9_.-]*\"?)"
    r"[ \t]*[:=][ \t]*"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s,;{}\[\]\"'\n]+)"
)
_SECRET_STEMS = (
    "pass", "pwd", "secret", "token", "key", "auth", "cred", "salt", "sign",
    "private", "bearer", "cert", "hash", "seed", "webhook", "dsn",
)
_REFERENCE = re.compile(
    r"^(?:\$\{.*\}|\{\{.*\}\}|<.*>|\$\(.*\)|your.*|replace[_-]?me.*|"
    r"changeme.*|null|none|undefined|\*+|x{4,})$",
    re.IGNORECASE,
)
_URL = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
_UUID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
_HEX_DIGEST = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
_SNAKE = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$")
# A bare address is a UPI id or an email, not a credential. A URL has a colon.
_ADDRESS = re.compile(r"^[^\s@:]+@[^\s@:]+$")
_AWS_EXAMPLE = re.compile(r"EXAMPLE$")
# Structured identifiers the entropy fallback must not claim: a bare digit run
# or an NSDL BOID is an identifier, not an opaque credential.
_NSDL_BOID = re.compile(r"^IN\d{14}$", re.IGNORECASE)
_TOKEN = re.compile(r"^\S+$")


def _find_folded(
    folded: str,
    index,
    pattern: re.Pattern[str],
    type_: str,
    detector: str,
) -> list[RuleFinding]:
    out = []
    for match in pattern.finditer(folded):
        if pattern.groups:
            start, end = match.start(1), match.end(1)
        else:
            start, end = match.start(), match.end()
        orig_start, orig_end = original_span(index, start, end)
        out.append(RuleFinding(type_, orig_start, orig_end, detector))
    return out


def _find(text: str, pattern: re.Pattern[str], type_: str, detector: str):
    folded, index = normalize(text)
    return _find_folded(folded, index, pattern, type_, detector)


def _entropy(value: str) -> float:
    counts = Counter(value)
    length = len(value)
    return -sum(count / length * math.log2(count / length) for count in counts.values())


def _secret_value(key: str, value: str) -> bool:
    value = value.strip().strip("\"'")
    if len(value) < 8 or _REFERENCE.match(value):
        return False
    if value.startswith(("AKIA", "ASIA")) and _AWS_EXAMPLE.search(value):
        return False
    if "valueFrom" in value or value.startswith(("vault:", "arn:aws:")):
        return False
    lowered = key.strip("\"'").lower()
    has_stem = any(stem in lowered for stem in _SECRET_STEMS)
    if _SNAKE.match(value):
        return False
    if has_stem:
        return True
    return (
        len(value) >= 16
        and _entropy(value) >= 3.2
        and _TOKEN.match(value)
        and not value.isdigit()
        and not _NSDL_BOID.match(value)
        and not _URL.match(value)
        and not _ADDRESS.match(value)
        and not value.startswith(("/", "\\", "."))
        and not _UUID.match(value)
        and not _HEX_DIGEST.match(value)
    )


def scan_private_key(text: str) -> list[RuleFinding]:
    return _find(text, _PRIVATE_KEY, "SECRET", "rule:secret_private_key")


def scan_jwt(text: str) -> list[RuleFinding]:
    return _find(text, _JWT, "SECRET", "rule:secret_jwt")


def scan_db_url(text: str) -> list[RuleFinding]:
    folded, index = normalize(text)
    out = []
    for match in _DB_URL.finditer(folded):
        start, end = match.start(1), match.end(1)
        value = folded[start:end].rstrip(".,;)")
        if "@" not in value:
            continue
        rest = value.split("://", 1)[-1]
        userinfo, host = rest.rsplit("@", 1)
        if not host or ":" not in userinfo or not userinfo.split(":", 1)[1]:
            continue
        orig_start, orig_end = original_span(index, start, start + len(value))
        out.append(RuleFinding("SECRET", orig_start, orig_end, "rule:secret_db_url"))
    return out


def scan_credentials(text: str) -> list[RuleFinding]:
    return _find(text, _CREDENTIAL, "SECRET", "rule:credential_prefix")


def scan_aws(text: str) -> list[RuleFinding]:
    folded, index = normalize(text)
    out = []
    for match in _AWS.finditer(folded):
        if _AWS_EXAMPLE.search(match.group(1)):
            continue
        orig_start, orig_end = original_span(index, match.start(1), match.end(1))
        out.append(RuleFinding("SECRET", orig_start, orig_end, "rule:secret_aws"))
    return out


def scan_github(text: str) -> list[RuleFinding]:
    return [
        *_find(text, _GITHUB, "SECRET", "rule:secret_github"),
        *_find(text, _GITHUB_PAT, "SECRET", "rule:secret_github"),
    ]


def scan_slack(text: str) -> list[RuleFinding]:
    return _find(text, _SLACK, "SECRET", "rule:secret_slack")


def scan_stripe(text: str) -> list[RuleFinding]:
    return _find(text, _STRIPE, "SECRET", "rule:secret_stripe")


def scan_env(text: str) -> list[RuleFinding]:
    folded, index = normalize(text)
    out = []
    for match in _ASSIGNMENT.finditer(folded):
        if _secret_value(match.group("key"), match.group("value")):
            orig_start, orig_end = original_span(
                index, match.start("value"), match.end("value")
            )
            out.append(
                RuleFinding("SECRET", orig_start, orig_end, "rule:secret_env")
            )
    return out
