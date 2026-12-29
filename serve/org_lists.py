"""Admin-managed org lists: codenames, customers and internal hosts.

Codenames and customers use the Unicode-tolerant whole-term matcher in
``serve.render.find_org_spans``. Internal hosts support exact hostnames and
``*.domain`` suffix patterns and are always masked in cloud lanes. Literal
tasks (rename, spell, quote, verbatim) on a listed codename/customer route to
the LOCAL lane when allowed by ``org_action``.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Iterable, Sequence

from .render import ORG_TYPE, find_org_spans

ORG_HOST_TYPE = "ORG_HOST"
_HOST_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9.-])[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?![A-Za-z0-9.-])"
)
_HOST_RE = re.compile(r"^(?:\*\.)?[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")
_LITERAL_TASK_RE = re.compile(
    r"(?i)\b(?:"
    r"rename|spelling|spell|quote|quoted|verbatim|literal(?:ly)?|"
    r"exact\s+(?:name|spelling|quote|text|word)|"
    r"suggest\s+(?:a\s+)?new\s+name|new\s+name\s+for|"
    r"write\s+out\s+the\s+(?:name|word|string)|"
    r"what\s+(?:is|was)\s+the\s+exact\s+(?:name|word|spelling)"
    r")\b"
)


def _clean_terms(values: Iterable[str] | None, label: str) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, str):
        raise ValueError(f"{label} must be a list of strings")
    out: list[str] = []
    seen: set[str] = set()
    for value in values:
        if not isinstance(value, str):
            raise ValueError(f"{label} must contain strings")
        name = value.strip()
        if not name:
            continue
        try:
            name.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(f"{label} contains invalid Unicode") from exc
        if name not in seen:
            seen.add(name)
            out.append(name)
    return tuple(out)


def _clean_hosts(values: Iterable[str] | None) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, str):
        raise ValueError("hosts must be a list of strings")
    out: list[str] = []
    seen: set[str] = set()
    for value in values:
        if not isinstance(value, str):
            raise ValueError("hosts must contain strings")
        host = value.strip().lower().rstrip(".")
        if not host:
            continue
        if len(host) > 253 or "://" in host or "/" in host or ":" in host:
            raise ValueError("invalid internal host entry")
        if not _HOST_RE.fullmatch(host):
            raise ValueError("invalid internal host entry")
        if host not in seen:
            seen.add(host)
            out.append(host)
    return tuple(out)


@dataclass(frozen=True)
class OrgLists:
    codenames: tuple[str, ...] = ()
    customers: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()

    @classmethod
    def from_values(
        cls,
        *,
        codenames: Iterable[str] | None = None,
        customers: Iterable[str] | None = None,
        hosts: Iterable[str] | None = None,
    ) -> "OrgLists":
        return cls(
            codenames=_clean_terms(codenames, "org_codenames"),
            customers=_clean_terms(customers, "org_customers"),
            hosts=_clean_hosts(hosts),
        )

    @property
    def terms(self) -> tuple[str, ...]:
        return self.codenames + self.customers

    def fingerprint(self) -> str:
        import json

        body = json.dumps(
            {
                "codenames": list(self.codenames),
                "customers": list(self.customers),
                "hosts": list(self.hosts),
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        return hashlib.sha256(body).hexdigest()

    def _host_spans(self, text: str) -> list[tuple[int, int, str]]:
        if not self.hosts:
            return []
        exact = {host for host in self.hosts if not host.startswith("*.")}
        suffixes = tuple(
            "." + host[2:] for host in self.hosts if host.startswith("*.")
        )
        spans: list[tuple[int, int, str]] = []
        for match in _HOST_TOKEN_RE.finditer(text):
            token = match.group(0).lower().rstrip(".")
            if not token or len(token) > 253:
                continue
            if token in exact or any(token.endswith(suffix) and len(token) > len(suffix) for suffix in suffixes):
                spans.append((match.start(), match.start() + len(token), ORG_HOST_TYPE))
        return spans

    def find_spans(self, text: str) -> list[tuple[int, int, str]]:
        if not isinstance(text, str) or not text:
            return []
        spans = list(find_org_spans(text, self.terms)) if self.terms else []
        spans.extend(self._host_spans(text))
        # Deduplicate/merge overlapping spans by first occurrence.
        spans.sort(key=lambda item: (item[0], -item[1], item[2]))
        merged: list[tuple[int, int, str]] = []
        for start, end, kind in spans:
            if merged and start < merged[-1][1]:
                prev_start, prev_end, prev_kind = merged[-1]
                # Prefer codename/customer kind over host kind on overlap.
                keep_kind = prev_kind if prev_kind != ORG_HOST_TYPE else kind
                merged[-1] = (prev_start, max(prev_end, end), keep_kind)
            else:
                merged.append((start, end, kind))
        return merged

    def has_any(self, text: str) -> bool:
        return bool(self.find_spans(text))

    def needs_literal(self, text: str) -> bool:
        return isinstance(text, str) and bool(_LITERAL_TASK_RE.search(text))

    def update(
        self,
        *,
        codenames: Iterable[str] | None = None,
        customers: Iterable[str] | None = None,
        hosts: Iterable[str] | None = None,
    ) -> "OrgLists":
        return OrgLists.from_values(
            codenames=self.codenames if codenames is None else codenames,
            customers=self.customers if customers is None else customers,
            hosts=self.hosts if hosts is None else hosts,
        )

    def snapshot(self) -> dict[str, int]:
        return {
            "codenames": len(self.codenames),
            "customers": len(self.customers),
            "hosts": len(self.hosts),
        }
