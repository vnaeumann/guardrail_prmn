"""Append-only value-free JSONL audit log.

Events carry only opaque IDs, actions/lanes, finding type counts, provider
metadata, cache stats, status and duration. Text, raw values, tags, hashes,
prompts, responses and API keys are never accepted. A write failure raises so
the gateway fails closed before egress.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Mapping

_FORBIDDEN_KEYS = frozenset(
    {
        "text", "content", "contents", "messages", "prompt", "prompts",
        "value", "values", "raw", "raw_value", "tag", "tags", "response",
        "response_body", "masked_text", "key", "api_key", "authorization",
    }
)


class AuditError(RuntimeError):
    """The audit event could not be written or validated."""


class AuditLog:
    def __init__(self, path: str | Path, *, clock=time.time) -> None:
        self.path = Path(path)
        self._clock = clock
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _check_forbidden(event: Mapping[str, Any]) -> None:
        seen: set[int] = set()

        def walk(value: Any) -> None:
            if isinstance(value, Mapping):
                ident = id(value)
                if ident in seen:
                    raise AuditError("audit event contains a cyclic mapping")
                seen.add(ident)
                for key, item in value.items():
                    if str(key).lower() in _FORBIDDEN_KEYS:
                        raise AuditError(
                            "audit event contains forbidden field: " + str(key)
                        )
                    walk(item)
                seen.remove(ident)
            elif isinstance(value, (list, tuple)):
                ident = id(value)
                if ident in seen:
                    raise AuditError("audit event contains a cyclic list")
                seen.add(ident)
                for item in value:
                    walk(item)
                seen.remove(ident)

        try:
            walk(event)
        except RecursionError as exc:
            raise AuditError("audit event nesting is too deep") from exc

    def write(self, event: Mapping[str, Any]) -> None:
        if not isinstance(event, Mapping):
            raise AuditError("audit event must be a mapping")
        self._check_forbidden(event)
        record = dict(event)
        record.setdefault("ts", round(float(self._clock()), 3))
        try:
            line = json.dumps(record, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
        except (TypeError, ValueError) as exc:
            raise AuditError("audit event is not JSON serializable") from exc
        with self._lock:
            try:
                fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    payload = (line + "\n").encode("utf-8")
                    written = 0
                    while written < len(payload):
                        chunk = os.write(fd, payload[written:])
                        if chunk <= 0:
                            raise OSError("short write to audit log")
                        written += chunk
                finally:
                    os.close(fd)
            except OSError as exc:
                raise AuditError("audit write failed") from exc
