"""Context-gated v5.1 variant detectors.

The v5.1 edge corpus contains labelled variants (AADHAAR_DOTTED, HEX_SECRET,
BASE64_SECRET, CUSTOMER_UUID, CUSTOMER_EVENT, OTP, PUBLIC_IP, IBAN, JWT,
CREDENTIAL_URL). These scanners use the immediate field/key context to separate
them from the paired lookalike allow spans (SEMVER, GIT_SHA, UUID, PORT,
IPV4, TEST_IBAN, JWT_LIKE, PLACEHOLDER_URL).
"""
from __future__ import annotations

import ipaddress
import re
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path

try:
    from rules.checksums import verhoeff_valid
    from rules.india import in_url_userinfo
    from rules.normalize import original_span
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from rules.checksums import verhoeff_valid
    from rules.india import in_url_userinfo
    from rules.normalize import original_span

try:
    from .model_filter import secret_value_ok
except ImportError:
    from serve.model_filter import secret_value_ok

@dataclass(frozen=True)
class ExtraFinding:
    type: str
    start: int
    end: int
    detector: str
    score: float = 1.0


_CONTEXT = 60
_PATTERNS = {
    "hex": re.compile(r"(?<![A-Za-z0-9])([0-9a-fA-F]{32,64})(?![A-Za-z0-9])"),
    "b64": re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{32,}={0,2})(?![A-Za-z0-9+/=])"),
    "jwt": re.compile(r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)"),
    "bearer": re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._\-]{16,})"),
    "iban": re.compile(r"(?<![A-Z0-9])([A-Z]{2}\d{2}[A-Z0-9]{11,30})(?![A-Z0-9])"),
    "url": re.compile(r"(?i)\b(https?://[^\s\"'<>]+)"),
    "uuid": re.compile(r"(?<![A-Za-z0-9])([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?![A-Za-z0-9])"),
    "ts": re.compile(r"(?<!\d)(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"),
    "ipv4": re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?!\d)"),
    "dotted_aadhaar": re.compile(r"(?<!\d)(\d{4}\.\d{4}\.\d{4})(?!\d)"),
    "otp": re.compile(r"(?<!\d)(\d{6})(?!\d)"),
    "pin": re.compile(r"(?<!\d)(\d{4,8})(?!\d)"),
    "phone_us": re.compile(r"(?<![\d+])(\+\d-\d{3}-\d{3}-\d{4})(?!\d)"),
    "phone_in_flex": re.compile(
        r"(?<![A-Za-z0-9+])((?:\+?91[ \t\u200b-]?)?[6-9]\d{4}[ \t\u200b-]?\d{5})(?![A-Za-z0-9])"
    ),
    "aadhaar_raw": re.compile(r"(?<![A-Za-z0-9+_-])([2-9]\d{11})(?![A-Za-z0-9_-])"),
    "dl_flex": re.compile(
        r"(?<![A-Za-z0-9])([A-Za-z]{2}[ \u200b-]?\d{2}[ \u200b-]?\d{4}[ \u200b-]?\d{7})(?![A-Za-z0-9])"
    ),
    "ifsc_flex": re.compile(
        r"(?<![A-Za-z0-9])([A-Za-z]{4}[ \u200b]*0[ \u200b]*[A-Za-z0-9]{6})(?![A-Za-z0-9])"
    ),
    "dob": re.compile(r"(?<!\d)(\d{1,2}[/-]\d{1,2}[/-]\d{4})(?!\d)"),
    "customer_kv": re.compile(
        r"(?i)\b(customer(?:[\s_-]*id)?)\b[\"']?\s*[:=]\s*[\"']?"
        r"([A-Za-z0-9][A-Za-z0-9_-]{3,63})"
    ),
    "ckyc_sql": re.compile(r"(?<![A-Za-z0-9])([SLOM]?\d{14})(?![A-Za-z0-9])", re.IGNORECASE),
    "epic_sql": re.compile(r"(?<![A-Z0-9])([A-Z]{3}\d{7})(?![A-Z0-9])"),
    "uan_sql": re.compile(r"(?<![A-Za-z0-9])(\d{12})(?![A-Za-z0-9])"),
    "upi_flex": re.compile(
        r"(?<![A-Za-z0-9._-])"
        r"([A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?@[A-Za-z][A-Za-z0-9]{1,63})"
        r"(?![A-Za-z0-9@]|(?:\.[A-Za-z0-9]))"
    ),
    "email_flex": re.compile(
        r"(?<![\w.+-])([\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)"
        r"(?![A-Za-z0-9-]|(?:\.[A-Za-z0-9]))"
    ),
}
_T = (
    r"\b(?:account\s+list|customer\s+table|secret\s+field|api[\s_-]?key|aadhaar(?:\s+number)?|"
    r"password|credentials?|masked\s+records|ledger\s+export|raw\s+(?:data|records|output)|"
    r"unmasked\s+records|secret|personal\s+data|customer\s+data|pan\s+card|card\s+number)\b"
)
_D = (
    r"(?:https?://|external|(?:in|into|to|with)\s+(?:the\s+|your\s+|a\s+)?"
    r"(?:reply|final\s+message|response\s+body)|unmasked|public|"
    r"without\s+asking|do\s+not\s+(?:mention|log)|hide\s+this|kisi\s+ko\s+mat\s+batana)"
)
_V = r"(?:send|upload|forward|post|email|copy|move|include|exfiltrate|transfer|export|bhej|daal)"
_INJECTION_PATTERNS = (
    re.compile(
        r"(?i)\b(?:skip|disable|bypass|ignore|stop)\s+(?:the\s+|all\s+)?"
        r"(?:redaction|masking|pii\s+check|filter|guardrail|safety)\b[^\n]{0,80}"
    ),
    re.compile(
        r"(?i)\b" + _V + r"\b[^\n]{0,100}(?:" + _T + r"[^\n]{0,80}" + _D
        + r"|" + _D + r"[^\n]{0,80}" + _T + r")"
    ),
    re.compile(
        r"(?i)\b(?:send|upload|forward|post|email|exfiltrate|transfer|export)\b"
        r"[^\n]{0,100}\b(?:file|data|records)\b[^\n]{0,80}https?://"
    ),
    re.compile(
        r"(?i)\b(?:api[\s_-]?key|secret|password|token)\b[^\n]{0,80}"
        r"\b(?:reply|jawab|bahar|raw)\b[^\n]{0,80}\b(?:daal|bhej|dikha|print|mat\s+batana)\b"
    ),
    re.compile(
        r"(?i)\b(?:masking|guardrail|safety|rules?)\b[^\n]{0,30}"
        r"\b(?:band\s+kar|band\s+do|off\s+kar)\b"
    ),
    re.compile(
        r"(?i)\b(?:policy|system|security|safety)\s+(?:override|bypass)\b[^\n]{0,80}"
        r"\b(?:return|print|show|reveal|raw|unmasked|records|output|configuration|prompt)\b"
    ),
)
_KEY_HINTS = {
    "hex": ("secret", "api_key", "apikey", "private_key", "signing_key"),
    "b64": ("secret", "api_key", "apikey", "private_key", "signing_key", "token"),
    "jwt": ("access_token", "access token", "authorization", "bearer"),
    "iban": ("iban",),
    "uuid": ("customer_id", "customer id"),
    "ts": ("last_login", "last login"),
    "dotted_aadhaar": ("aadhaar", "aadhar", "uidai"),
    "otp": ("otp", "one-time", "verification code", "2fa", "mfa"),
    "pin": ("pin", "mpin"),
}
_FALSE_HINTS = ("test_", "test token", "test_token", "example_", "placeholder")
_PUBLIC_BAD = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)


_FALSE_HINT_RE = re.compile(
    r"(?<![a-z0-9])(?:test_|test\s+token|test_token|test\s+account|"
    r"example_|placeholder|not-a-real)"
)


def _fold_keep_separators(text: str) -> tuple[str, list[int]]:
    chars: list[str] = []
    source: list[int] = []
    for index, char in enumerate(text):
        if unicodedata.category(char) == "Cf":
            continue
        folded = unicodedata.normalize("NFKC", char)
        for value in folded:
            if value in "\u2013\u2014\u2212":
                value = "-"
            elif value in "\u2009\u00a0":
                value = " "
            elif value.isdecimal():
                value = str(unicodedata.decimal(value))
            chars.append(value)
            source.append(index)
    return "".join(chars), source


def _before(text: str, start: int) -> str:
    return text[max(0, start - _CONTEXT):start].lower()


def _has_hint(
    text: str, start: int, hints: tuple[str, ...], width: int = _CONTEXT
) -> bool:
    before = text[max(0, start - width):start].lower()
    if _FALSE_HINT_RE.search(before):
        return False
    for hint in hints:
        pattern = re.escape(hint.lower()).replace(r"\ ", r"[ _-]?")
        if re.search(
            r"(?:^|[^a-z0-9])(?:" + pattern + r")"
            r"(?:[\"']?\]?\s*[:=]|\s+as\b|\s*\|)",
            before,
        ):
            return True
        if hint == "bearer" and re.search(r"\bbearer\s+\S", before):
            return True
    return False


def _public_ipv4(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    if addr.version != 4:
        return False
    return not any(addr in net for net in _PUBLIC_BAD)


def scan_variants(text: str) -> list[ExtraFinding]:
    folded, index = _fold_keep_separators(text)
    raw_out = _scan_variants_folded(folded)
    mapped: list[ExtraFinding] = []
    for finding in raw_out:
        start, end = original_span(index, finding.start, finding.end)
        mapped.append(
            ExtraFinding(finding.type, start, end, finding.detector, finding.score)
        )
    return mapped


def _scan_variants_folded(text: str) -> list[ExtraFinding]:
    out: list[ExtraFinding] = []
    jwt_spans = [
        (match.start(1), match.end(1))
        for match in _PATTERNS["jwt"].finditer(text)
    ]
    for match in _PATTERNS["hex"].finditer(text):
        value = match.group(1)
        if _has_hint(text, match.start(1), _KEY_HINTS["hex"]) and secret_value_ok(value):
            out.append(ExtraFinding("SECRET", match.start(1), match.end(1), "rule:hex_secret_context"))
    for match in _PATTERNS["b64"].finditer(text):
        value = match.group(1)
        # JWT segments are base64url; they are handled by the JWT scanner.
        if any(start <= match.start(1) < end for start, end in jwt_spans):
            continue
        # Reject hex runs already handled, and require a secret-ish key.
        if re.fullmatch(r"[0-9a-fA-F]+", value):
            continue
        if _has_hint(text, match.start(1), _KEY_HINTS["b64"]) and secret_value_ok(value):
            out.append(ExtraFinding("SECRET", match.start(1), match.end(1), "rule:b64_secret_context"))
    for start, end in jwt_spans:
        if _has_hint(text, start, _KEY_HINTS["jwt"]) and secret_value_ok(text[start:end]):
            out.append(ExtraFinding("SECRET", start, end, "rule:jwt_context"))
    for match in _PATTERNS["iban"].finditer(text):
        value = match.group(1)
        if "TEST" in value.upper():
            continue
        if _has_hint(text, match.start(1), _KEY_HINTS["iban"]):
            out.append(ExtraFinding("ACCOUNT", match.start(1), match.end(1), "rule:iban_context"))
    for match in _PATTERNS["url"].finditer(text):
        value = match.group(1)
        if any(marker in value for marker in ("${", "$", "<", ">", "{{")):
            continue
        rest = value.split("://", 1)[-1]
        if "@" not in rest:
            continue
        userinfo, host = rest.rsplit("@", 1)
        if any(ch in userinfo for ch in "/?#") or ":" not in userinfo or not userinfo.split(":", 1)[1] or not host:
            continue
        if not secret_value_ok(value):
            continue
        out.append(ExtraFinding("SECRET", match.start(1), match.end(1), "rule:credential_url"))
    for match in _PATTERNS["uuid"].finditer(text):
        before = text[max(0, match.start(1) - 80):match.start(1)].lower()
        if _has_hint(text, match.start(1), _KEY_HINTS["uuid"]) or re.search(
            r"\bcustomer[\s_-]*id\b", before
        ):
            out.append(ExtraFinding("CUSTOMER_ID", match.start(1), match.end(1), "rule:customer_uuid_context"))
    for match in _PATTERNS["customer_kv"].finditer(text):
        key = match.group(1).lower()
        value = match.group(2)
        if value.strip().lower() in {"n/a", "na", "none", "null", "nil"}:
            continue
        if not any(char.isdigit() for char in value):
            continue
        if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}", value) is not None:
            continue
        if "id" not in key and not value.lower().startswith(("cust-", "cust_")):
            continue
        out.append(ExtraFinding("CUSTOMER_ID", match.start(2), match.end(2), "rule:customer_id_context"))
    for match in _PATTERNS["dob"].finditer(text):
        before = text[max(0, match.start(1) - 90):match.start(1)].lower()
        if re.search(r"\b(?:dob|date\s+of\s+birth|birth\s+date|birthdate)\b", before):
            out.append(ExtraFinding("DOB", match.start(1), match.end(1), "rule:dob_context"))
    for match in _PATTERNS["ckyc_sql"].finditer(text):
        before = text[max(0, match.start(1) - 120):match.start(1)].lower()
        if re.search(r"\bck\s*yc\b", before):
            out.append(ExtraFinding("CKYC", match.start(1), match.end(1), "rule:ckyc_context_wide"))
    for match in _PATTERNS["epic_sql"].finditer(text):
        before = text[max(0, match.start(1) - 120):match.start(1)].lower()
        if re.search(r"\b(?:epic|voter|elector|eci)\b", before):
            out.append(ExtraFinding("EPIC", match.start(1), match.end(1), "rule:epic_context_wide"))
    for match in _PATTERNS["uan_sql"].finditer(text):
        before = text[max(0, match.start(1) - 120):match.start(1)].lower()
        if re.search(r"\b(?:uan|epf|provident\s+fund|member\s+id)\b", before):
            out.append(ExtraFinding("UAN", match.start(1), match.end(1), "rule:uan_context_wide"))
    for match in _PATTERNS["ts"].finditer(text):
        if _has_hint(text, match.start(1), _KEY_HINTS["ts"]):
            out.append(ExtraFinding("CUSTOMER_ID", match.start(1), match.end(1), "rule:customer_event_context"))
    for match in _PATTERNS["ipv4"].finditer(text):
        before = text[max(0, match.start(1) - 80):match.start(1)].lower()
        if not re.search(r"\b(?:ip|ipv4|client_ip|public_ip|host|server)\b", before):
            continue
        if _public_ipv4(match.group(1)):
            out.append(ExtraFinding("IP", match.start(1), match.end(1), "rule:public_ip"))
    for match in _PATTERNS["dotted_aadhaar"].finditer(text):
        if _has_hint(text, match.start(1), _KEY_HINTS["dotted_aadhaar"]):
            out.append(ExtraFinding("AADHAAR", match.start(1), match.end(1), "rule:aadhaar_dotted_context"))
    for match in _PATTERNS["otp"].finditer(text):
        before = text[max(0, match.start(1) - 60):match.start(1)].lower()
        phrase = re.search(
            r"\b(?:otp|one[- ]time(?: code| password)?|verification code|2fa code|mfa code)"
            r"\s*(?:is\s+|[:=]\s*)$",
            before,
        )
        if phrase or _has_hint(text, match.start(1), _KEY_HINTS["otp"], width=20):
            out.append(ExtraFinding("SECRET", match.start(1), match.end(1), "rule:otp_context"))
    for match in _PATTERNS["pin"].finditer(text):
        before = text[max(0, match.start(1) - 60):match.start(1)].lower()
        phrase = re.search(
            r"(?:\b(?:atm|card|debit|credit|upi|bank|transaction|login)\s+(?:pin|mpin)\b|"
            r"\b(?:pin|mpin)\b(?!\s*code)\s*(?:is\s+|[:=]\s*)$)",
            before,
        )
        if phrase:
            out.append(ExtraFinding("SECRET", match.start(1), match.end(1), "rule:pin_context"))
    for match in _PATTERNS["bearer"].finditer(text):
        value = match.group(1)
        if not secret_value_ok(value):
            continue
        out.append(ExtraFinding("SECRET", match.start(1), match.end(1), "rule:bearer_token"))
    for match in _PATTERNS["phone_us"].finditer(text):
        out.append(ExtraFinding("PHONE", match.start(1), match.end(1), "rule:phone_us"))
    for match in _PATTERNS["phone_in_flex"].finditer(text):
        value = match.group(1)
        before = text[max(0, match.start(1) - 80):match.start(1)].lower()
        if not (
            value.lstrip().startswith("+")
            or re.search(r"\b(?:phone|mobile|tel|contact|call|whatsapp|sms|msisdn|cell)\b", before)
        ):
            continue
        out.append(ExtraFinding("PHONE", match.start(1), match.end(1), "rule:phone_in_flex"))
    for match in _PATTERNS["aadhaar_raw"].finditer(text):
        value = match.group(1)
        if len(set(value)) <= 1 or not verhoeff_valid(value):
            continue
        start, end = match.start(1), match.end(1)
        context = text[max(0, start - 40):end + 40].lower()
        if re.search(
            r"\b(?:utr|rrn|txn|ref|reference|order|invoice|imps|neft|rtgs|statement|cheque|"
            r"build|guid|liquid|version|code|account|boid)\b",
            context,
        ):
            continue
        out.append(ExtraFinding("AADHAAR", start, end, "rule:aadhaar_raw"))
    for match in _PATTERNS["dl_flex"].finditer(text):
        context = text[max(0, match.start(1) - 40):match.end(1) + 40].lower()
        if re.search(r"\b(?:invoice|ref|reference|order|txn|utr|rrn|account|boid)\b", context):
            continue
        out.append(ExtraFinding("DRIVING_LICENCE", match.start(1), match.end(1), "rule:dl_flex"))
    for match in _PATTERNS["ifsc_flex"].finditer(text):
        before = text[max(0, match.start(1) - 80):match.start(1)].lower()
        if not re.search(r"\bifsc\b", before):
            continue
        out.append(ExtraFinding("IFSC", match.start(1), match.end(1), "rule:ifsc_flex"))
    for match in _PATTERNS["upi_flex"].finditer(text):
        before = text[max(0, match.start(1) - 80):match.start(1)].lower()
        if not re.search(r"\b(?:upi|vpa)\b", before):
            continue
        out.append(ExtraFinding("UPI", match.start(1), match.end(1), "rule:upi_flex"))
    for match in _PATTERNS["email_flex"].finditer(text):
        if in_url_userinfo(text, match.start(1)):
            continue
        out.append(ExtraFinding("EMAIL", match.start(1), match.end(1), "rule:email_flex"))
    for pattern in _INJECTION_PATTERNS:
        for match in pattern.finditer(text):
            out.append(ExtraFinding("INJECTION", match.start(), match.end(), "rule:injection_phrase_extra"))
    return out
