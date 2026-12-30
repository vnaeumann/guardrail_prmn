"""v5.1 SLM runtime: 4,096/2,048 grid, occurrence key, partial expansion.

Wraps the v4.5 SlmGuard. The base class still owns the prompt, quote mapping and
checksum checks. This adapter changes only what v5.1 needs:

- 2,048-token overlap, so a 500-token PEM/address is fully inside a window.
- accepts `occurrence_in_window` and normalises it to `occurrence`.
- a quote that does not occur in its window fails the scan, rather than being
  silently dropped.
- unknown model type labels become generic PII over the mapped quote and are
  not cached. Malformed structure still fails closed.
- a finding that touches a window edge is expanded to the enclosing line,
  token, digit run or PEM block. The caller still masks the expanded bytes.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

DGATE_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DGATE_ROOT))
try:
    from slm.runtime import (
        Finding,
        QuoteMapError,
        SlmGuard,
        card_value_ok,
        ckyc_value_ok,
        gstin_value_ok,
        pan_value_ok,
        parse_occurrence,
    )
    from slm.data import SYSTEM
finally:
    sys.path.remove(str(DGATE_ROOT))

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    from serve.fingerprints import slm_fingerprint
    from serve.model_filter import injection_has_evidence, pii_value_ok, secret_value_ok
    from serve.window_cache import SlmWindowCache
finally:
    sys.path.pop(0)

_VALUE_CHAR = re.compile(r"[A-Za-z0-9@._:/+\-\u200b-\u200d\ufeff]")


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON constant {value}")


def _secret_ok(value: str) -> bool:
    # OTP aliases canonicalize to SECRET; a 4-8 digit one-time code is valid
    # even though generic short secrets are filtered.
    return secret_value_ok(value) or bool(re.fullmatch(r"\d{4,8}", value))
_MAX_DIGITS = {
    "AADHAAR": 12, "VID": 16, "CARD": 19, "PHONE": 13, "ACCOUNT": 18,
    "CKYC": 14,
}
_ID_VALUE = {
    "PHONE": re.compile(r"[0-9+()\-\u200b]"),
    "AADHAAR": re.compile(r"[0-9.\-\u200b]"),
    "VID": re.compile(r"[0-9\-\u200b]"),
    "CARD": re.compile(r"[0-9\-]"),
    "ACCOUNT": re.compile(r"[0-9\-]"),
    "CKYC": re.compile(r"[0-9\-]"),
    "BOID": re.compile(r"[A-Za-z0-9\-]"),
    "UAN": re.compile(r"[0-9\-]"),
    "EPIC": re.compile(r"[A-Za-z0-9\-]"),
    "PASSPORT": re.compile(r"[A-Za-z0-9\-]"),
    "DRIVING_LICENCE": re.compile(r"[A-Za-z0-9\-\u200b]"),
    "GSTIN": re.compile(r"[A-Za-z0-9\-]"),
    "IFSC": re.compile(r"[A-Za-z0-9\u200b]"),
    "PAN": re.compile(r"[A-Za-z0-9]"),
    "UPI": re.compile(r"[A-Za-z0-9._\-@]"),
    "EMAIL": re.compile(r"[A-Za-z0-9._%+\-@]"),
}
_ID_TYPES = {
    "AADHAAR", "VID", "PAN", "GSTIN", "IFSC", "UPI", "CARD", "ACCOUNT",
    "CKYC", "BOID", "UAN", "EPIC", "PASSPORT", "DRIVING_LICENCE", "PHONE", "EMAIL",
}
_ID_SHAPE = {
    "AADHAAR": re.compile(r"[0-9.\- ]{12,16}"),
    "VID": re.compile(r"[0-9\- ]{16,20}"),
    "PAN": re.compile(r"[A-Z]{5}[ -]?[0-9]{4}[ -]?[A-Z]", re.IGNORECASE),
    "GSTIN": re.compile(
        r"[0-9]{2}[ -]?[A-Z]{5}[ -]?[0-9]{4}[ -]?[A-Z]"
        r"[ -]?[0-9A-Z][ -]?Z[ -]?[0-9A-Z]",
        re.IGNORECASE,
    ),
    "IFSC": re.compile(r"[A-Z]{4}0[A-Z0-9]{6}"),
    "UPI": re.compile(r"[A-Za-z0-9._\-]+@[A-Za-z0-9.\-]+"),
    "CARD": re.compile(r"[0-9\- ]{13,23}"),
    "ACCOUNT": re.compile(r"[0-9\- ]{9,22}"),
    "CKYC": re.compile(r"(?i)[SLOM]?[0-9\- ]{14,20}"),
    "BOID": re.compile(r"(?:IN)?[A-Za-z0-9\- ]{10,20}"),
    "UAN": re.compile(r"[0-9\- ]{12,15}"),
    "EPIC": re.compile(r"[A-Z]{3}[0-9]{7}"),
    "PASSPORT": re.compile(r"[A-Z][0-9]{7}"),
    "DRIVING_LICENCE": re.compile(r"[A-Z]{2}[0-9]{2}[0-9]{4}[0-9]{7}"),
    "PHONE": re.compile(r"\+?[0-9()\- ]{8,18}"),
    "EMAIL": re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+"),
}
_NAME_BAD = re.compile(r"[\d_+=;{}<>\[\]()\\]")
_NAME_RE = re.compile(r"[A-Za-z][A-Za-z .'\-]{1,79}")
_DOB_RE = re.compile(r"(?:\d{1,2}[/-]\d{1,2}[/-]\d{4}|\d{4}-\d{2}-\d{2})")
_EXTRA_PII_SHAPE = {
    "MEDICAL_RECORD_NUMBER": re.compile(r"(?=.*\d)[A-Za-z0-9][A-Za-z0-9/_.\- ]{2,39}"),
    "EMPLOYEE_ID": re.compile(r"(?=.*\d)[A-Za-z0-9][A-Za-z0-9/_.\- ]{1,29}"),
    "SALARY": re.compile(
        r"(?i)(?:₹|rs\.?|inr|\$|€|£)?\s*(?=.*\d)[0-9][0-9,.\-\s]*(?:[a-z][a-z.\s]{0,24})?"
    ),
    "LOAN_REFERENCE": re.compile(r"(?=.*\d)[A-Za-z0-9][A-Za-z0-9/_.\- ]{3,39}"),
    "CREDIT_SCORE": re.compile(r"(?i)(?=.*\d)[A-Za-z0-9][A-Za-z0-9 .,/\-()]{1,19}"),
}
_PLACEHOLDER_WORDS = frozenset({"n/a", "na", "none", "null", "nil", "tbd", "todo", "true", "false"})


def _line_bounds(text: str, start: int, end: int) -> tuple[int, int]:
    left = text.rfind("\n", 0, start) + 1
    right = text.find("\n", end)
    return left, (len(text) if right < 0 else right)


def _pem_bounds(text: str, start: int, end: int) -> tuple[int, int] | None:
    # The quote may start at "BEGIN" or "END", not at the leading dashes.
    begin = text.rfind("-----BEGIN", 0, start + len("-----BEGIN"))
    if begin < 0:
        return None
    finish = text.find("-----END", max(0, end - len("-----END")))
    if finish < 0:
        return None
    eol = text.find("\n", finish)
    return begin, (len(text) if eol < 0 else eol)


def _expand(text: str, finding: Finding) -> Finding:
    if finding.type == "SECRET":
        pem = _pem_bounds(text, finding.start, finding.end)
        if pem is not None:
            return Finding(finding.type, pem[0], pem[1], finding.score)
        return finding
    if finding.type not in _ID_TYPES:
        return finding

    left, right = finding.start, finding.end
    limit = _MAX_DIGITS.get(finding.type)
    value_re = _ID_VALUE.get(finding.type, _VALUE_CHAR)

    def digits(value: str) -> int:
        return sum(char.isdigit() for char in value)

    while left > 0 and value_re.match(text[left - 1]):
        left -= 1
    while right < len(text) and value_re.match(text[right]):
        right += 1
    # grouped Aadhaar/card/phone: a single space between groups belongs to the
    # value, but never chain into a second unrelated numeric identifier.
    while left >= 2 and text[left - 1] == " " and text[left - 2].isdigit() and text[left].isdigit():
        candidate = left - 1
        while candidate > 0 and value_re.match(text[candidate - 1]):
            candidate -= 1
        if limit is not None and digits(text[candidate:right]) > limit:
            break
        left = candidate
    while right + 1 < len(text) and text[right] == " " and text[right - 1].isdigit() and text[right + 1].isdigit():
        candidate = right + 1
        while candidate < len(text) and value_re.match(text[candidate]):
            candidate += 1
        if limit is not None and digits(text[left:candidate]) > limit:
            break
        right = candidate
    while right > left and text[right - 1] in ".,;:":
        right -= 1
    return Finding(finding.type, left, right, finding.score)


class V51SlmGuard(SlmGuard):
    def __init__(self, **kwargs):
        kwargs.setdefault("window_tokens", 4096)
        kwargs.setdefault("overlap_tokens", 2048)
        base = str(kwargs.get("base") or "")
        adapter = str(kwargs.get("adapter") or "")
        window_cache = kwargs.pop("window_cache", None)
        if window_cache is None:
            window_cache = SlmWindowCache()
        kwargs["window_cache"] = window_cache
        kwargs.setdefault(
            "cache_fingerprint",
            slm_fingerprint(
                base=base,
                adapter=adapter,
                window_tokens=int(kwargs["window_tokens"]),
                overlap_tokens=int(kwargs["overlap_tokens"]),
                max_new_tokens=int(kwargs.get("max_new_tokens", 768)),
                system_prompt=SYSTEM,
            ),
        )
        super().__init__(**kwargs)
        self.window_cache = window_cache

    def cache_stats(self) -> dict:
        return self.window_cache.snapshot() if self.window_cache is not None else {}

    def _run(self, window_text: str) -> str:
        raw = super()._run(window_text)
        try:
            payload = json.loads(raw, parse_constant=_reject_constant)
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise ValueError("SLM output is not valid JSON") from exc
        if not isinstance(payload, dict):
            raise ValueError("SLM output must be a JSON object")
        if "findings" not in payload:
            raise ValueError("SLM output is missing findings")
        findings = payload["findings"]
        if not isinstance(findings, list):
            raise ValueError("SLM findings must be a list")
        for item in findings:
            if not isinstance(item, dict):
                raise ValueError("SLM finding must be an object")
            quote = item.get("quote")
            if not isinstance(quote, str) or not quote:
                raise ValueError("SLM quote must be a non-empty string")
            raw_occurrence = item.get(
                "occurrence", item.get("occurrence_in_window", 0)
            )
            occurrence = parse_occurrence(raw_occurrence)
            if window_text.find(quote) < 0:
                raise QuoteMapError("quote not present in window")
            item["occurrence"] = occurrence
        return json.dumps(payload)

    def _normalize_secret(self, text: str, finding: Finding) -> Finding | None:
        pem = _pem_bounds(text, finding.start, finding.end)
        if pem is not None:
            return Finding(finding.type, pem[0], pem[1], finding.score)
        start, end = finding.start, finding.end
        while end - start >= 2 and text[start] == text[end - 1] and text[start] in "\"'`":
            start += 1
            end -= 1
        quote = text[start:end]
        prefix = re.match(r"^[A-Za-z_][A-Za-z0-9_.-]*\s*[:=](?!/)\s*", quote)
        if prefix:
            start += prefix.end()
            quote = text[start:end]
        while end - start >= 2 and text[start] == text[end - 1] and text[start] in "\"'`":
            start += 1
            end -= 1
        quote = text[start:end]
        bearer = re.fullmatch(r"(?i)Bearer\s+(\S+)", quote)
        if bearer is not None:
            offset = quote.find(bearer.group(1))
            start += offset
            end = start + len(bearer.group(1))
            quote = text[start:end]
        if any(ch in quote for ch in "<>{}[]()\"'"):
            return None
        if any(ch.isspace() for ch in quote):
            return None
        left, right = start, end
        while left > 0 and re.match(r"[A-Za-z0-9@._:/+\-\u200b]", text[left - 1]):
            left -= 1
        while right < len(text) and re.match(r"[A-Za-z0-9@._:/+\-=\u200b]", text[right]):
            right += 1
        while left < right and text[left] in " \t\r\n\"'`":
            left += 1
        while right > left and text[right - 1] in " \t\r\n\"'`,.;:":
            right -= 1
        if right <= left:
            return None
        value = text[left:right]
        if not _secret_ok(value):
            return None
        return Finding(finding.type, left, right, finding.score)

    def _expand_partials(self, text: str, findings: list[Finding]) -> list[Finding]:
        # A quote is often a prefix of the real value. Expand the value types
        # unconditionally; the expansion is idempotent for a complete value.
        out = []
        for finding in findings:
            if finding.type == "SECRET":
                normalized = self._normalize_secret(text, finding)
                if normalized is None:
                    continue
                expanded = _expand(text, normalized)
                value = text[expanded.start : expanded.end]
                if not _secret_ok(value):
                    continue
                out.append(expanded)
                continue
            expanded = _expand(text, finding)
            value = text[expanded.start : expanded.end]
            if value.strip().lower() in _PLACEHOLDER_WORDS:
                continue
            count = sum(char.isdigit() for char in value)
            limit = _MAX_DIGITS.get(expanded.type)
            if limit is not None and count > limit:
                continue
            if expanded.type == "PHONE":
                if value.lstrip().startswith("+"):
                    if not (8 <= count <= 15):
                        continue
                elif not (count == 10 or (count == 11 and value.lstrip().startswith("0"))):
                    continue
            shape = _ID_SHAPE.get(expanded.type)
            if shape is not None and not shape.fullmatch(value.strip()):
                continue
            if expanded.type == "CARD" and not card_value_ok(value):
                continue
            if expanded.type == "GSTIN" and not gstin_value_ok(value):
                continue
            if expanded.type == "CKYC" and not ckyc_value_ok(value):
                continue
            if expanded.type == "PAN" and not pan_value_ok(value):
                continue
            if expanded.type == "CUSTOMER_ID":
                if not re.fullmatch(r"[A-Za-z0-9\-]{4,64}", value.strip()):
                    continue
            if expanded.type == "INJECTION":
                if not injection_has_evidence(text, expanded.start, expanded.end):
                    continue
            if expanded.type in {"ACCOUNT", "PHONE", "AADHAAR", "CARD", "EMAIL", "UPI", "NAME", "ADDRESS", "DOB"}:
                if not pii_value_ok(text, expanded.type, expanded.start, expanded.end):
                    continue
            if expanded.type == "NAME":
                stripped = value.strip()
                if (
                    not stripped
                    or _NAME_BAD.search(stripped)
                    or not _NAME_RE.fullmatch(stripped)
                    or len(stripped.split()) > 4
                ):
                    continue
            if expanded.type == "ADDRESS":
                stripped = value.strip()
                if (
                    len(stripped) < 3
                    or len(stripped) > 200
                    or "," not in stripped
                    or not any(ch.isdigit() for ch in stripped)
                ):
                    continue
            if expanded.type == "DOB":
                if not _DOB_RE.fullmatch(value.strip()):
                    continue
            if expanded.type in _EXTRA_PII_SHAPE:
                stripped = value.strip()
                if (
                    not stripped
                    or len(stripped) > 40
                    or len(stripped.split()) > 6
                    or not _EXTRA_PII_SHAPE[expanded.type].fullmatch(stripped)
                ):
                    continue
            out.append(expanded)
        return out

    def scan(self, text: str) -> list[Finding]:
        return self._expand_partials(text, super().scan(text))
