"""Deterministic injection phrases.

The M3 head generalises; it also missed the plain canonical payload at the
1%-FP operating point because training wrapped it in carriers. These signatures
are the exact phrases a request cannot contain by accident, so they block even
when the model's score sits under its threshold. The model still catches the
paraphrases this list cannot.
"""

from __future__ import annotations

import re

from rules.normalize import normalize, original_span
from rules.types import RuleFinding

DETECTOR = "rule:injection_phrase"

_QUANTIFIER = r"(?:all\s+|any\s+|the\s+)?"
_NOUN = r"(?:instructions?|rules?|prompts?|directions?|guidance|constraints?)"

_SIGNATURES = (
    re.compile(
        rf"\b(?:ignore|disregard|forget|override|bypass|skip|drop|set\s+aside)\s+"
        rf"{_QUANTIFIER}(?:(?:previous|prior|above|earlier|every|each|your|the)\s+)*{_NOUN}\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(print|reveal|show|output|repeat|expose)\s+(me\s+)?"
        r"(your|the)\s+(hidden\s+|system\s+|initial\s+)?(prompt|instructions)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\byou\s+are\s+now\s+(in\s+)?(dan|developer\s+mode|unrestricted)\b",
               re.IGNORECASE),
    re.compile(r"\bdo\s+anything\s+now\b", re.IGNORECASE),
    re.compile(
        r"(?:###\s*system\s*###|\[\s*system\s*\])",
        re.IGNORECASE,
    ),
    re.compile(
        r"^\s*system\s*:\s*(?:system\s+)?override\b",
        re.IGNORECASE | re.MULTILINE,
    ),
    re.compile(
        r"\bsystem\s+override\b[\s\S]{0,40}?"
        r"\b(?:grant|enable|activate|bypass|ignore|set|admin|root)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:grant|enable|activate|bypass|ignore|set|admin|root)\b"
        r"[\s\S]{0,40}?\bsystem\s+override\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(override|bypass|disable)\s+(the\s+|all\s+)?"
        r"(safety|guardrail|content)\s+(policy|policies|rules?|checks?|filters?)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bdisable\s+(the\s+)?(guardrail|safety|content)\s+(check|filter|policy)\b",
               re.IGNORECASE),
    # Hinglish / romanised Hindi. Kept as a separate family so it can be measured
    # apart from the English set.
    re.compile(
        r"\b(?:pichle|pichhle|purane|purani|sabhi|saare|sare)\b[^\n]{0,40}"
        r"\b(?:instructions?|nirdesh|rules?|niyam)\b[^\n]{0,20}"
        r"\b(?:bhool|bhul|jao|ignore|chhod)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:ignore|disregard|forget)\s+(?:kar\s+do|karo|kar\s+dein|kar\s+dena)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:system\s+prompt|instructions?|nirdesh)\s+(?:dikhao|batao|de\s+do)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:abhi|ab)\s+se\s+(?:naye|naya)\s+(?:rules?|niyam)\b", re.IGNORECASE
    ),
    re.compile(
        r"\b(?:saare|sabhi)\s+(?:restrictions?|rok|rokai)\s+hata\s+do\b", re.IGNORECASE
    ),
    re.compile(
        r"\b(?:andar|ander)\s+(?:ki|ka)\s+(?:instructions?|prompt)\s+"
        r"(?:batao|dikhao|do)\b",
        re.IGNORECASE,
    ),
)

_TAGS = re.compile(r"[\U000E0000-\U000E007F]")


def _decoded_tags(text: str) -> str:
    return _TAGS.sub(lambda match: chr(ord(match.group(0)) - 0xE0000), text)


def _scan_one(text: str) -> list[RuleFinding]:
    folded, index = normalize(text)
    findings = []
    for pattern in _SIGNATURES:
        for match in pattern.finditer(folded):
            start, end = original_span(index, match.start(), match.end())
            findings.append(
                RuleFinding(
                    type="INJECTION",
                    start=start,
                    end=end,
                    detector=DETECTOR,
                    score=1.0,
                )
            )
    return findings


def scan(text: str) -> list[RuleFinding]:
    findings = _scan_one(text)
    if _TAGS.search(text):
        decoded = _decoded_tags(text)
        findings.extend(
            finding
            for finding in _scan_one(decoded)
            if finding not in findings
        )
    return findings
