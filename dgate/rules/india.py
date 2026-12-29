"""Indian identifier detectors. Shape first, published checksum second.

A regex match alone is not a finding: Aadhaar and VID must pass Verhoeff, cards
must pass Luhn, GSTIN must pass mod-36. PAN, IFSC and the KYC families have no
public check digit, so their match is the shape plus a boundary or a required
context token. Every pattern runs on the folded copy from rules.normalize and
every span is mapped back to the original text.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from rules.checksums import gstin_valid, luhn_valid, verhoeff_valid
from rules.normalize import normalize, original_span
from rules.types import RuleFinding

_POLICY = Path(__file__).resolve().parents[1] / "policy"

UPI_HANDLES = frozenset(
    str(entry["handle"]).lower()
    for entry in yaml.safe_load((_POLICY / "upi_handles.yaml").read_text(encoding="utf-8"))[
        "handles"
    ]
)

_REFERENCE = re.compile(
    r"\b(?:utr|rrn|txn|ref|reference|order|invoice|imps|neft|rtgs|upi|statement|cheque)\b",
    re.IGNORECASE,
)
_AADHAAR_CTX = re.compile(r"\b(?:aadhaar|aadhar|uidai|uid|adhaar)\b", re.IGNORECASE)
_UAN_CTX = re.compile(
    r"\b(?:uan|epf|pf|provident\s+fund|member\s+id)\b", re.IGNORECASE
)
_VID_CTX = re.compile(
    r"\b(?:vid|virtual\s+(?:id|identifier)|aadhaar\s+vid)\b", re.IGNORECASE
)
_UPI_CTX = re.compile(
    r"\b(?:upi|vpa|collect|pay|paid|payment|transfer|remit)\b", re.IGNORECASE
)
_CKYC_CTX = re.compile(
    r"\b(?:ck\s*yc(?:[_-](?:no|number|id))?|kin|kyc\s+identifier|central\s+kyc)\b",
    re.IGNORECASE,
)
_BOID_CTX = re.compile(r"\b(?:boid|demat|dp\s*id|client\s*id|nsdl|cdsl)\b", re.IGNORECASE)
_PASSPORT_CTX = re.compile(r"\b(?:passport|pp\s*no|travel\s+document)\b", re.IGNORECASE)
_EPIC_CTX = re.compile(r"\b(?:epic|voter|elector|eci)\b", re.IGNORECASE)
_DL_CTX = re.compile(
    r"\b(?:dl|driving\s+licen[cs]e|licen[cs]e\s+no|rto)\b", re.IGNORECASE
)

# A leading + is a country code, not an Aadhaar boundary: +91 71345 49860 is a phone.
_AADHAAR = re.compile(r"(?<![\d+])([2-9]\d{11})(?!\d)")
_VID = re.compile(r"(?<!\d)(\d{16})(?!\d)")
_PAN = re.compile(
    r"(?<![A-Z0-9])([A-Z]{3}[PCHFATBLJG][A-Z][ -]?(?!0000)\d{4}[ -]?[A-Z])(?![A-Z0-9])",
    re.IGNORECASE,
)
_IFSC = re.compile(r"(?<![A-Z0-9])([A-Z]{4}0[A-Z0-9]{6})(?![A-Z0-9])")
_GSTIN = re.compile(
    r"(?<![A-Z0-9])"
    r"(\d{2}[ -]?[A-Z]{5}[ -]?\d{4}[ -]?[A-Z][ -]?[1-9A-Z][ -]?[A-Z][ -]?[0-9A-Z])"
    r"(?![A-Z0-9])",
    re.IGNORECASE,
)
_UPI = re.compile(
    r"(?<![A-Za-z0-9._-])"
    r"([A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?"
    r"@[A-Za-z][A-Za-z0-9]{1,63})"
    r"(?![.A-Za-z0-9])"
)
_CARD = re.compile(r"(?<!\d)(\d{13,19})(?!\d)")
_EMAIL = re.compile(
    r"(?<![\w.+-])([\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?![\w.-])"
)
# The gap may cross a newline so a Markdown table header labels the row below it.
# shortcut: 32 characters fits a short header cell; widen if a longer column
# label must reach its row.
_ACCOUNT = re.compile(
    r"(?i)(?:(?<![A-Za-z])account(?:[\s_]*(?:no|number|id))?"
    r"|(?<![A-Za-z])acct\b|\ba/c\b)"
    r"[\s\S]{0,32}?(?<!\d)(\d{9,18})(?!\d)"
)
_PHONE = re.compile(r"(?<![\d+])((?:\+?91[-\s]?|0)?[6-9]\d{9})(?!\d)")
_URL_PREFIX = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s]*$")


def in_url_userinfo(text: str, start: int) -> bool:
    """True only when start lies in a URL's authority userinfo, not path/query."""
    window = text[max(0, start - 240):start]
    matches = list(re.finditer(r"[A-Za-z][A-Za-z0-9+.-]*://", window))
    if not matches:
        return False
    after = window[matches[-1].end():]
    if any(ch.isspace() for ch in after):
        return False
    if any(ch in after for ch in "/?#"):
        return False
    return "@" not in after
_CKYC = re.compile(r"(?<![A-Za-z0-9])([SLOM]?\d{14})(?![A-Za-z0-9])", re.IGNORECASE)
_NSDL_BOID = re.compile(r"(?<![A-Z0-9])(IN\d{14})(?![A-Z0-9])", re.IGNORECASE)
_CDSL_BOID = re.compile(r"(?<![A-Za-z0-9])(\d{16})(?![A-Za-z0-9])")
_UAN = re.compile(r"(?<![A-Za-z0-9])(\d{12})(?![A-Za-z0-9])")
_PASSPORT = re.compile(r"(?<![A-Z0-9])([A-Z][ -]?\d{7})(?![A-Z0-9])", re.IGNORECASE)
_EPIC = re.compile(r"(?<![A-Z0-9])([A-Z]{3}[ -]?\d{7})(?![A-Z0-9])", re.IGNORECASE)
_DL = re.compile(r"(?<![A-Z0-9])([A-Z]{2}[ -]?\d{13})(?![A-Z0-9])", re.IGNORECASE)


def _near(text: str, start: int, end: int, pattern: re.Pattern[str], window: int) -> bool:
    # Fold the context slice the same way as the value so zero-width/bidi
    # characters inside a context word do not hide the context.
    context, _ = normalize(text[max(0, start - window) : min(len(text), end + window)])
    return bool(pattern.search(context))


def _scan(
    text: str,
    pattern: re.Pattern[str],
    type_: str,
    detector: str,
    validate=None,
    context: re.Pattern[str] | None = None,
    window: int = 0,
    reject_reference: bool = False,
    reference_context: re.Pattern[str] | None = None,
    reject_repeated: bool = False,
) -> list[RuleFinding]:
    folded, index = normalize(text)
    out: list[RuleFinding] = []
    for match in pattern.finditer(folded):
        value = match.group(1)
        start, end = original_span(index, match.start(1), match.end(1))
        if validate is not None and not validate(value):
            continue
        if reject_repeated:
            digits = re.sub(r"\D", "", value)
            if len(set(digits)) <= 1:
                continue
        if reject_reference and _near(text, start, end, _REFERENCE, 24):
            if reference_context is None or not _near(
                text, start, end, reference_context, 40
            ):
                continue
        if context is not None and not _near(text, start, end, context, window):
            continue
        out.append(RuleFinding(type_, start, end, detector))
    return out


def _digits(value: str) -> str:
    return re.sub(r"[\s\-\u2013\u2014\u00a0]", "", value)


def scan_aadhaar(text: str) -> list[RuleFinding]:
    findings = []
    for finding in _scan(
        text,
        _AADHAAR,
        "AADHAAR",
        "rule:aadhaar_verhoeff",
        validate=verhoeff_valid,
        reject_reference=True,
        reference_context=_AADHAAR_CTX,
    ):
        if _near(text, finding.start, finding.end, _UAN_CTX, 40):
            continue
        findings.append(finding)
    return findings


def scan_vid(text: str) -> list[RuleFinding]:
    return _scan(
        text,
        _VID,
        "VID",
        "rule:vid_verhoeff",
        validate=verhoeff_valid,
        context=_VID_CTX,
        window=40,
        reject_reference=True,
        reference_context=_VID_CTX,
        reject_repeated=True,
    )


def scan_pan(text: str) -> list[RuleFinding]:
    return _scan(text, _PAN, "PAN", "rule:pan_structure")


def scan_ifsc(text: str) -> list[RuleFinding]:
    return _scan(text, _IFSC, "IFSC", "rule:ifsc_structure")


def scan_gstin(text: str) -> list[RuleFinding]:
    return _scan(
        text,
        _GSTIN,
        "GSTIN",
        "rule:gstin_checksum",
        validate=lambda value: gstin_valid(_digits(value).upper()),
    )


def scan_upi(text: str) -> list[RuleFinding]:
    folded, index = normalize(text)
    out: list[RuleFinding] = []
    for match in _UPI.finditer(folded):
        value = match.group(1)
        handle = value.rsplit("@", 1)[1].lower()
        start, end = original_span(index, match.start(1), match.end(1))
        if handle not in UPI_HANDLES and not _near(text, start, end, _UPI_CTX, 24):
            continue
        out.append(RuleFinding("UPI", start, end, "rule:upi_handle"))
    return out


def card_network_valid(digits: str) -> bool:
    if not digits.isdigit() or len(digits) < 3:
        return False
    length = len(digits)
    if digits.startswith("4"):
        return length in (13, 16, 19)
    two = int(digits[:2])
    four = int(digits[:4])
    if 51 <= two <= 55 or 2221 <= four <= 2720:
        return length == 16
    if digits[:2] in {"34", "37"}:
        return length == 15
    if 300 <= int(digits[:3]) <= 305 or digits[:4] == "3095" or two in {36, 38, 39}:
        return length in (14, 16, 19)
    if two in {60, 65} or digits[:4] in {"6521", "6522"} or digits[:3] == "508":
        return length == 16
    if two in {81, 82} or two == 62:
        return length in (16, 19) if two == 62 else length == 16
    return False


# Backwards-compatible private name used by older callers/tests.
_card_network = card_network_valid


def scan_card(text: str) -> list[RuleFinding]:
    # Validate the folded match, not the original slice: a zero-width control
    # inside the digits survives _digits and would fail Luhn.
    return _scan(
        text,
        _CARD,
        "CARD",
        "rule:card_luhn",
        validate=lambda value: card_network_valid(value) and luhn_valid(value),
        reject_repeated=True,
    )


def scan_email(text: str) -> list[RuleFinding]:
    findings = []
    for finding in _scan(text, _EMAIL, "EMAIL", "rule:email"):
        if in_url_userinfo(text, finding.start):
            continue
        findings.append(finding)
    return findings


def scan_account(text: str) -> list[RuleFinding]:
    return _scan(
        text,
        _ACCOUNT,
        "ACCOUNT",
        "rule:account_context",
        reject_reference=True,
        reject_repeated=True,
    )


def scan_phone(text: str) -> list[RuleFinding]:
    return _scan(text, _PHONE, "PHONE", "rule:phone_in")


def scan_ckyc(text: str) -> list[RuleFinding]:
    return _scan(
        text,
        _CKYC,
        "CKYC",
        "rule:ckyc_context",
        context=_CKYC_CTX,
        window=40,
        reject_repeated=True,
    )


def scan_boid(text: str) -> list[RuleFinding]:
    out = _scan(text, _NSDL_BOID, "BOID", "rule:boid_nsdl", reject_repeated=True)
    out.extend(
        _scan(
            text,
            _CDSL_BOID,
            "BOID",
            "rule:boid_cdsl",
            context=_BOID_CTX,
            window=24,
            reject_repeated=True,
        )
    )
    return out


def scan_uan(text: str) -> list[RuleFinding]:
    return _scan(
        text,
        _UAN,
        "UAN",
        "rule:uan_context",
        context=_UAN_CTX,
        window=40,
        reject_repeated=True,
    )


def scan_passport(text: str) -> list[RuleFinding]:
    return _scan(
        text,
        _PASSPORT,
        "PASSPORT",
        "rule:passport_context",
        context=_PASSPORT_CTX,
        window=40,
        reject_repeated=True,
    )


def scan_epic(text: str) -> list[RuleFinding]:
    return _scan(
        text,
        _EPIC,
        "EPIC",
        "rule:epic_context",
        context=_EPIC_CTX,
        window=40,
        reject_repeated=True,
    )


def scan_driving_licence(text: str) -> list[RuleFinding]:
    return _scan(
        text,
        _DL,
        "DRIVING_LICENCE",
        "rule:dl_context",
        context=_DL_CTX,
        window=40,
        reject_repeated=True,
    )
