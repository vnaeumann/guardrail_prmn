"""Org-confidential terms.

The list is configuration, not code: `policy/confidential.yaml` is read once at
startup. An empty or missing file means the rule is off, which is the honest
default for a repo with no org vocabulary configured.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from rules.normalize import normalize, original_span
from rules.types import RuleFinding

DEFAULT_PATH = Path(__file__).resolve().parents[1] / "policy" / "confidential.yaml"


def load_terms(path: Path | str | None = None) -> tuple[str, ...]:
    source = DEFAULT_PATH if path is None else Path(path)
    if not source.exists():
        return ()
    data = yaml.safe_load(source.read_text(encoding="utf-8")) or {}
    terms = data.get("terms") or []
    return tuple(str(term) for term in terms if str(term).strip())


def scan(text: str, terms: tuple[str, ...]) -> list[RuleFinding]:
    findings: list[RuleFinding] = []
    folded, index = normalize(text)
    for term in terms:
        pattern = re.compile(rf"(?<!\w){re.escape(term)}(?!\w)", re.IGNORECASE)
        for match in pattern.finditer(folded):
            start, end = original_span(index, match.start(), match.end())
            findings.append(
                RuleFinding("CONFIDENTIAL", start, end, "rule:confidential_list")
            )
    return findings
