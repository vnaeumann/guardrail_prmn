"""v5.1 rule-layer post-filter and span fixes.

The v3 `scan_env` emits a SECRET for almost any `key: value` assignment whose
value is long or high-entropy. On the v5.1 edge corpus it produced 54,434
findings for 95 gold matches, mostly `trace=`, `image:` and `amount=`. Keep
only semantic assignment keys (`secret`, `iban`, `last_login`, IDs), strip
quote boundaries and retype by key; drop the rest.

Also fixes boundary issues that otherwise fail exact span scoring: embedded
phone matches inside hex/base64 tokens, AWS key IDs that gold labels as the
two-line pair, and DUMMY_ACCOUNT/test_account context.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import replace

from rules.normalize import normalize

try:
    from .model_filter import (
        PLACEHOLDER_MARKERS,
        SYNTHETIC_SECRET,
        secret_length_ok,
    )
except ImportError:
    from serve.model_filter import (
        PLACEHOLDER_MARKERS,
        SYNTHETIC_SECRET,
        secret_length_ok,
    )

_PHONE_BOUNDARY = re.compile(r"[A-Za-z0-9]")
_AWS_ID_LINE = re.compile(r"^[ \t]*AWS_ACCESS_KEY_ID=")
_AWS_SECRET_LINE = re.compile(r"^[ \t]*AWS_SECRET_ACCESS_KEY=")
_KEY = re.compile(r'([A-Za-z_][A-Za-z0-9_.-]*)["\']?\]?\s*[:=]\s*["\']?$')
_ENV_TYPES = {
    "secret": "SECRET",
    "iban": "ACCOUNT",
    "last_login": "CUSTOMER_ID",
    "gstin": "GSTIN",
    "boid": "BOID",
    "passport": "PASSPORT",
    "driving_licence": "DRIVING_LICENCE",
    "ckyc": "CKYC",
    "account_number": "ACCOUNT",
}
_ENV_STEMS = {
    "secret", "secrets", "token", "tokens", "password", "passwd", "pwd",
    "pass", "key", "keys", "apikey", "auth", "authorization", "cred",
    "credential", "credentials", "bearer", "dsn", "private", "signing",
    "passcode", "authkey", "accesskey", "secretkey", "privatekey", "apikey",
    "clientsecret", "refresh",
}
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX16 = re.compile(r"^[0-9a-fA-F]{16}$")
_NUMBER = re.compile(r"^[0-9]+(?:\.[0-9]+)?$")
_CTX_OPEN = r"(?<![a-z0-9])"
_CTX_CLOSE = r"(?![a-z0-9])"
_AADHAAR_CTX = re.compile(_CTX_OPEN + r"(?:aadhaar|aadhar|uidai|uid)" + _CTX_CLOSE)
_CARD_CTX = re.compile(_CTX_OPEN + r"(?:card|visa|mastercard|master|rupay|debit|credit\s+card)" + _CTX_CLOSE)
_TEST_ACCOUNT_CTX = re.compile(
    _CTX_OPEN + r"(?:test[_\s]+account|dummy[_\s]+account)(?![a-z0-9])"
)


def _fold_context(value: str) -> str:
    folded, _ = normalize(value)
    return folded.lower()


def _is_cf(char: str) -> bool:
    return unicodedata.category(char) == "Cf"


def _detector(finding) -> str:
    if isinstance(finding, dict):
        return str(finding.get("detector", ""))
    return str(getattr(finding, "detector", ""))


def _span(finding) -> tuple[int, int]:
    if isinstance(finding, dict):
        return int(finding.get("start", 0)), int(finding.get("end", 0))
    return int(getattr(finding, "start", 0)), int(getattr(finding, "end", 0))


def _with(finding, *, start=None, end=None, kind=None):
    if isinstance(finding, dict):
        updated = dict(finding)
        if start is not None:
            updated["start"] = start
        if end is not None:
            updated["end"] = end
        if kind is not None:
            updated["type"] = kind
        return updated
    changes = {}
    if start is not None:
        changes["start"] = start
    if end is not None:
        changes["end"] = end
    if kind is not None:
        changes["type"] = kind
    return replace(finding, **changes)


def _env_key_type(key: str) -> str | None:
    key = normalize(key)[0].strip("\"'").lower()
    kind = _ENV_TYPES.get(key)
    if kind is not None:
        return kind
    segments = [part for part in re.split(r"[._-]+", key) if part]
    if any(segment in _ENV_STEMS for segment in segments):
        return "SECRET"
    return None


def _env_value_ok(value: str, key: str = "") -> bool:
    raw = value.strip()
    quoted = len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'"
    value = raw.strip("\"'").strip()
    if not quoted and any(ch in value for ch in "()[]{}"):
        return False
    if len(set(value)) <= 1 or not secret_length_ok(value):
        return False
    lowered = value.lower()
    if any(marker in lowered for marker in PLACEHOLDER_MARKERS):
        if not SYNTHETIC_SECRET.match(value):
            return False
    if _UUID.match(value) or (_HEX16.match(value) and "secret" not in key.lower()) or _NUMBER.match(value):
        return False
    if value.isalpha() and value.islower() and len(value) < 12:
        return False
    if lowered in {"true", "false", "none", "null", "undefined", "enabled", "disabled"}:
        return False
    return True


def _assignment_key_before(text: str, start: int) -> str:
    """Walk back over arbitrary whitespace/Cf from a value to its assignment key."""
    j = start
    while j > 0 and (text[j - 1] in " \t\r\n" or _is_cf(text[j - 1])):
        j -= 1
    if j <= 0 or text[j - 1] not in "=:":
        return ""
    k = j - 1
    while k > 0 and (text[k - 1] in " \t]" or _is_cf(text[k - 1])):
        k -= 1
    if k > 0 and text[k - 1] in "\"'":
        k -= 1
    key_end = k
    while k > 0 and (
        text[k - 1].isalnum() or text[k - 1] in "_.-" or _is_cf(text[k - 1])
    ):
        k -= 1
    if k >= key_end:
        return ""
    return normalize(text[k:key_end])[0]


def _line_bounds(text: str, start: int) -> tuple[int, int]:
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", start)
    return line_start, len(text) if line_end < 0 else line_end


def _expand_aws(text: str, start: int, end: int) -> tuple[int, int]:
    line_start, line_end = _line_bounds(text, start)
    first = text[line_start:line_end]
    if not _AWS_ID_LINE.match(first):
        return start, end
    if line_end >= len(text):
        return start, end
    next_start = line_end + 1
    next_end = text.find("\n", next_start)
    next_end = len(text) if next_end < 0 else next_end
    second = text[next_start:next_end]
    if not _AWS_SECRET_LINE.match(second):
        return start, end
    return line_start + (len(first) - len(first.lstrip())), next_end


def filter_rule_findings(text: str, findings):
    """Drop known-noisy v5.1 rule hits and align phone/AWS spans."""
    out = []
    for finding in findings:
        detector = _detector(finding)
        start, end = _span(finding)
        if detector == "rule:secret_env":
            # Keep credential-like assignment keys; drop generic trace/image/amount.
            raw = text[start:end]
            inner = re.match(
                r"^([A-Za-z_][A-Za-z0-9_.-]*)\s*[:=]\s*(.+)$", raw, re.S
            )
            if inner is not None and _env_key_type(inner.group(1)) is not None:
                key = inner.group(1)
                start = start + inner.start(2)
                end = start + len(inner.group(2))
            else:
                key = _assignment_key_before(text, start)
                if not key:
                    match = _KEY.search(text[max(0, start - 100):start])
                    key = match.group(1) if match else ""
            kind = _env_key_type(key)
            folded_value = normalize(text[start:end])[0]
            if kind is None or not _env_value_ok(folded_value, key):
                continue
            while start < end and text[start] in " \t\"'":
                start += 1
            while end > start and text[end - 1] in " \t\"'":
                end -= 1
            if end <= start:
                continue
            if normalize(text[start:end])[0].lower().startswith("bearer "):
                start += len("Bearer ")
                while start < end and text[start] in " \t":
                    start += 1
                if end <= start:
                    continue
            original_type = finding.get("type") if isinstance(finding, dict) else getattr(finding, "type", "")
            if (start, end) != _span(finding):
                finding = _with(finding, start=start, end=end, kind=kind)
            elif original_type != kind:
                finding = _with(finding, kind=kind)
        if detector == "rule:phone_in":
            before = text[start - 1] if start > 0 else ""
            after = text[end] if end < len(text) else ""
            if _PHONE_BOUNDARY.match(before) or _PHONE_BOUNDARY.match(after):
                continue
            if before == "." and start > 1 and text[start - 2].isdigit():
                continue
            if after == "." and end + 1 < len(text) and text[end + 1].isdigit():
                continue
            value = text[start:end]
            context = _fold_context(text[max(0, start - 80):end + 40])
            if not value.lstrip().startswith(("+", "0")) and not re.search(
                r"\b(?:phone|mobile|tel|contact|call|whatsapp|sms|msisdn|cell)\b",
                context,
            ):
                continue
        if detector == "rule:secret_db_url":
            value = text[start:end]
            rest = value.split("://", 1)[-1]
            if "@" in rest:
                userinfo, host = rest.rsplit("@", 1)
                hostname = host.split("/", 1)[0].split(":", 1)[0].lower()
                password = userinfo.split(":", 1)[1].lower() if ":" in userinfo else ""
                if hostname in {"localhost", "127.0.0.1", "db"} and password in {
                    "pass", "password", "changeme", "secret", "example", "placeholder",
                }:
                    continue
        if detector == "rule:secret_jwt":
            before = _fold_context(text[max(0, start - 120):start])
            if re.search(r"\b(?:test_token|test\s+token|jwt_like|test_)\b", before):
                continue
        if detector == "rule:account_context":
            before = _fold_context(text[max(0, start - 70):start])
            if _TEST_ACCOUNT_CTX.search(before):
                continue
        if detector == "rule:card_luhn":
            before = _fold_context(text[max(0, start - 60):start])
            if not _CARD_CTX.search(before):
                continue
        if detector == "rule:secret_aws":
            new_start, new_end = _expand_aws(text, start, end)
            if (new_start, new_end) != (start, end):
                finding = _with(finding, start=new_start, end=new_end)
        out.append(finding)
    return out
