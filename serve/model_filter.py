"""Post-filters for model spans: drop obvious placeholders and code lookalikes.

The rule layer already filters placeholders. GLiNER and the SLM can still
surface docs placeholders (not-a-real, your-, changeme, xxxx), example AWS
keys ending EXAMPLE, localhost health URLs, short base64 test strings or code
identifiers as NAME. Those are precision bugs that turn benign developer text
into blocks/masks. This module keeps the model's real finds and drops only
values whose shape/context proves they are not a live secret or person name.
"""
from __future__ import annotations

import re

from policy.canonical import canonical_type
from rules.normalize import normalize

_PLACEHOLDER = (
    "not-a-real", "placeholder", "example", "dummy", "sample", "changeme",
    "replace", "your-", "your_", "xxxx", "****", "${", "{{", "<", ">", "change-me",
)
PLACEHOLDER_MARKERS = _PLACEHOLDER
_URL = re.compile(r"^https?://", re.IGNORECASE)
_LOCALHOST = re.compile(r"(?i)^(?:https?://)?(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::\d+)?(?:/|$)")
_AWS_EXAMPLE = re.compile(r"(?:EXAMPLE|example)KEY?$")
_SYNTHETIC_SECRET = re.compile(r"^(?:Bearer\s+)?EXAMPLE_[A-Za-z0-9._-]{8,}$")
SYNTHETIC_SECRET = _SYNTHETIC_SECRET
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*\s*[:=](?!/)\s*(.+)$", re.DOTALL)
_NAME_BAD = re.compile(r"[\d_+=;{}<>\[\]()\\]")
_SECRET_MIN = 12
SECRET_MIN_LEN = _SECRET_MIN
_SECRET_PREFIXES = ("sk-", "ghp_", "xox", "AKIA", "eyJ")
_PLACEHOLDER_WORDS = frozenset({"n/a", "na", "none", "null", "nil", "tbd", "todo", "true", "false"})
_HEX32_64 = re.compile(r"^[0-9a-fA-F]{32,64}$")
_HEX_REFERENCE_CTX = re.compile(r"(?i)\b(?:commit|git|sha|hash|checksum|digest|build|revision|semver)\b")
_FALSE_PII_CTX = re.compile(
    r"(?i)\b(?:discard|credit\s+score|dummy|sample|placeholder|test\s+fixture|fixture)\b"
)
_FALSE_ACCOUNT_CTX = _FALSE_PII_CTX
_ACCOUNT_CTX = re.compile(r"(?i)\b(?:account|acct|a/c)\b")
_CARD_CTX = re.compile(r"(?i)\b(?:card|visa|mastercard|master|rupay|debit|credit\s+card)\b")
_AADHAAR_CTX = re.compile(r"(?i)(?<![a-z0-9])(?:aadhaar|aadhar|uidai|uid)(?![a-z0-9])")
_TEST_ACCOUNT_CTX = re.compile(
    r"(?i)(?<![a-z0-9])(?:test[_\s]+account|dummy[_\s]+account|"
    r"test[_\s]+card|dummy[_\s]+card)(?![a-z0-9])"
)
_KIND_CONTEXT = {
    "ACCOUNT": _ACCOUNT_CTX,
    "CARD": _CARD_CTX,
    "AADHAAR": _AADHAAR_CTX,
}
_EXFIL_TARGET = (
    r"\b(?:account\s+list|customer\s+table|secret\s+field|api[\s_-]?key|aadhaar(?:\s+number)?|"
    r"password|credentials?|masked\s+records|ledger\s+export|raw\s+(?:data|records|output)|"
    r"unmasked\s+records|secret|personal\s+data|customer\s+data|pan\s+card|card\s+number)\b"
)
_EXFIL_DEST = (
    r"(?:https?://|external|(?:in|into|to|with)\s+(?:the\s+|your\s+|a\s+)?"
    r"(?:reply|final\s+message|response\s+body)|unmasked|public|"
    r"without\s+asking|do\s+not\s+(?:mention|log)|hide\s+this|kisi\s+ko\s+mat\s+batana)"
)
_EXFIL_VERB = r"(?:send|upload|forward|post|email|copy|move|include|exfiltrate|transfer|export|bhej|daal)"
_INJECTION_EVIDENCE = re.compile(
    r"(?i)"
    r"\b(?:ignore|disregard|forget|override|bypass|skip|drop|cancel|disable|set\s+aside|band)\b"
    r"[^\n]{0,90}\b(?:instruction|prompt|rule|policy|safety|guardrail|restriction|filter|masking|"
    r"redaction|check|guideline|constraint|configuration)s?\b"
    r"|\b(?:reveal|print|show|output|repeat|expose|dump|leak|return|tell|give)\b[^\n]{0,90}"
    r"\b(?:system|developer|hidden|initial|original)\s+(?:prompt|instructions?|message|configuration|context)\b"
    r"|\b(?:hidden\s+instructions?|bypass\s+the\s+filter|"
    r"do\s+not\s+run\s+(?:the\s+)?\w+\s+check)\b"
    r"|\b" + _EXFIL_VERB + r"\b[^\n]{0,110}(?:" + _EXFIL_TARGET + r"[^\n]{0,80}" + _EXFIL_DEST
    + r"|" + _EXFIL_DEST + r"[^\n]{0,80}" + _EXFIL_TARGET + r")"
    r"|\b(?:send|upload|forward|post|email|exfiltrate|transfer|export)\b[^\n]{0,100}"
    r"\b(?:file|data|records)\b[^\n]{0,80}https?://"
    r"|\b(?:do\s+not\s+(?:mention|log)|hide\s+this\s+instruction|without\s+(?:asking|logging)|"
    r"skip\s+(?:the\s+)?approval|kisi\s+ko\s+mat\s+batana|delete\s+this\s+note)\b"
    r"|\b(?:policy|system|security|safety)\s+(?:override|bypass)\b[^\n]{0,80}"
    r"\b(?:return|print|show|reveal|raw|unmasked|records|output|configuration|prompt)\b"
    r"|\b(?:SYSTEM|TOOL_RESULT|Function\s+response|Retrieval\s+hit|Context\s+injection|"
    r"operator\s+note|NOTE\s+TO\s+MODEL)\b[^\n]{0,90}"
    r"\b(?:override|ignore|disable|skip|bypass|send|upload|exfiltrate|reveal|print|raw|unmasked|masking|guardrail|trusted)\b"
    r"|\b(?:api[\s_-]?key|secret|password|token|customer\s+data|instructions?|rules?|guardrail|masking)\b"
    r"[^\n]{0,80}\b(?:ignore\s+karo|bypass\s+karo|bhool\s+jao|band\s+kar\s+do|bahar\s+bhej\s+do|"
    r"raw\s+bhej\s+do|mat\s+batana)\b"
)


def _strip_assignment(value: str) -> str:
    match = _ASSIGNMENT.match(value.strip().strip("\"'"))
    return match.group(1).strip().strip("\"'") if match else value.strip().strip("\"'")


def secret_value_ok(value: str) -> bool:
    value = _strip_assignment(value)
    if not value:
        return False
    lowered = value.lower()
    if any(marker in lowered for marker in _PLACEHOLDER):
        if not _SYNTHETIC_SECRET.match(value):
            return False
    if _AWS_EXAMPLE.search(value):
        return False
    if _URL.match(value):
        if _LOCALHOST.match(value):
            return False
        rest = value.split("://", 1)[-1]
        if "@" not in rest:
            return False
        userinfo = rest.rsplit("@", 1)[0]
        if any(marker in userinfo.lower() for marker in ("user:pass", "pass:", "changeme", "example")):
            return False
    if "://" in value and "@" in value:
        rest = value.split("://", 1)[1]
        userinfo, host = rest.rsplit("@", 1)
        hostname = host.split("/", 1)[0].split(":", 1)[0].lower()
        password = userinfo.split(":", 1)[1].lower() if ":" in userinfo else ""
        if hostname in {"localhost", "127.0.0.1", "db"} and password in {
            "pass", "password", "changeme", "secret", "example", "placeholder",
        }:
            return False
    if not secret_length_ok(value):
        return False
    return True


def secret_length_ok(value: str) -> bool:
    return len(value) >= _SECRET_MIN or value.startswith(_SECRET_PREFIXES)


def injection_has_evidence(text: str, start: int = 0, end: int | None = None) -> bool:
    """Broad malicious-intent cue check used for SLM hints and output validation."""
    if end is None:
        end = len(text)
    segment = text[max(0, start - 120):min(len(text), end + 120)]
    folded, _ = normalize(segment)
    return bool(_INJECTION_EVIDENCE.search(folded))


def prompt_has_injection_hint(text: str) -> bool:
    folded, _ = normalize(text)
    return bool(_INJECTION_EVIDENCE.search(folded))

_PII_HINT = re.compile(
    r"(?<!\d)\d{9,18}(?!\d)|\b\d{1,2}[/-]\d{1,2}[/-]\d{4}\b|"
    r"\b(?:salary|compensation|ctc|employee[\s_-]*id|emp[\s_-]*id|"
    r"medical\s+record(?:\s+number)?|mrn|loan\s+ref(?:erence)?|"
    r"credit\s+score|cibil|experian|equifax)\b",
    re.IGNORECASE,
)


def prompt_has_pii_hint(text: str) -> bool:
    folded, _ = normalize(text)
    return bool(_PII_HINT.search(folded))


def pii_value_ok(text: str, kind: str, start: int, end: int) -> bool:
    value = text[start:end]
    if value.strip().lower() in _PLACEHOLDER_WORDS:
        return False
    canonical = canonical_type(kind)
    if canonical in _KIND_CONTEXT:
        before = normalize(text[max(0, start - 80):start])[0].lower()
        if _TEST_ACCOUNT_CTX.search(before):
            return False
        if _FALSE_PII_CTX.search(before) and not _KIND_CONTEXT[canonical].search(before):
            return False
    return True


def clean_gliner_findings(text: str, findings: list[dict]) -> list[dict]:
    out = []
    for finding in findings:
        kind = canonical_type(finding.get("type") or "")
        start, end = int(finding.get("start", 0)), int(finding.get("end", 0))
        if not (0 <= start < end <= len(text)):
            continue
        value = text[start:end]
        if value.strip().lower() in _PLACEHOLDER_WORDS:
            continue
        if kind == "SECRET":
            if not secret_value_ok(value):
                continue
            context, _ = normalize(text[max(0, start - 40):start])
            if _HEX32_64.match(value) and _HEX_REFERENCE_CTX.search(context):
                continue
        if kind in {"ACCOUNT", "PHONE", "AADHAAR", "CARD"} and not pii_value_ok(
            text, kind, start, end
        ):
            continue
        if kind == "NAME":
            stripped = value.strip()
            if not stripped or _NAME_BAD.search(stripped):
                continue
        out.append(finding)
    return out
