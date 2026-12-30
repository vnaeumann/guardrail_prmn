"""v5.1 scan service: detectors -> fusion -> one JSON decision.

    POST /v1/scan  {"text": "...", "scan_point": "inbound", "profile": "code"}
    GET  /healthz

`profile: "local"` opens the route_local gate; any other profile keeps it shut.
A detector exception, a detector that does not return a list, or a malformed
finding is a block. There is no allow-on-error path. A prompt-level gate
(Mobert8) may raise severity when its block-class score is higher than the
span-derived severity (e.g. medium PII + injection -> block), and never lowers
a span finding.

Fast-block short-circuit: if rules findings alone already force a policy block
under the actual cost matrix/profile, GLiNER/SLM and the Mobert8 gate are
skipped because adding lower-precedence findings cannot undo a block. Long
prompts are split into overlapping token windows by the GLiNER adapter so the
model does not silently truncate at its 512-token limit.
"""
from __future__ import annotations

import json
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from numbers import Real
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

from .fusion import BLOCK_TYPES, MASKABLE, TYPED, canonical_type, cover, fuse

MAX_BODY_BYTES = 8 * 1024 * 1024
MAX_TEXT_CHARS = 200_000
_PROFILE_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
OUTCOMES = ("none", "low", "medium", "high", "critical")
BLOCKING = frozenset(BLOCK_TYPES)
Detector = Callable[[str], list[dict[str, Any]]]


@dataclass(frozen=True)
class DetectorSet:
    rules: Detector | None = None
    gliner: Detector | None = None
    slm: Detector | None = None

    def items(self) -> Iterable[tuple[str, Detector]]:
        for name in ("rules", "gliner", "slm"):
            detector = getattr(self, name)
            if detector is not None:
                yield name, detector


def _valid_unicode(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _safe_json(value: Any, depth: int = 0, seen: set[int] | None = None) -> Any:
    """Copy a finding to JSON-safe primitives, rejecting non-finite/unserializable values."""
    if depth > 32:
        raise ValueError("value nested too deeply")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        if not _valid_unicode(value):
            raise ValueError("invalid unicode string")
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non-finite float")
        return value
    if isinstance(value, Mapping):
        if seen is None:
            seen = set()
        ident = id(value)
        if ident in seen:
            raise ValueError("cyclic value")
        seen.add(ident)
        try:
            out: dict[str, Any] = {}
            for key, item in value.items():
                if not isinstance(key, str) or not _valid_unicode(key):
                    raise ValueError("mapping key must be a valid string")
                out[key] = _safe_json(item, depth + 1, seen)
            return out
        finally:
            seen.discard(ident)
    if isinstance(value, (list, tuple)):
        if seen is None:
            seen = set()
        ident = id(value)
        if ident in seen:
            raise ValueError("cyclic value")
        seen.add(ident)
        try:
            return [_safe_json(item, depth + 1, seen) for item in value]
        finally:
            seen.discard(ident)
    raise ValueError("unserializable value")


def _validate_finding(item: Any, text_len: int) -> dict[str, Any] | None:
    if not isinstance(item, Mapping):
        return None
    type_value = item.get("type")
    if not isinstance(type_value, str) or not type_value.strip():
        return None
    if not _valid_unicode(type_value):
        return None
    canonical = canonical_type(type_value)
    if canonical not in TYPED:
        return None
    start, end = item.get("start"), item.get("end")
    if isinstance(start, bool) or isinstance(end, bool):
        return None
    if not isinstance(start, int) or not isinstance(end, int):
        return None
    if not (0 <= start < end <= text_len):
        return None
    for name in ("score", "confidence"):
        if name in item:
            value = item[name]
            if isinstance(value, bool) or not isinstance(value, Real):
                return None
            number = float(value)
            if not math.isfinite(number) or number < 0 or number > 1:
                return None
    normalized_kind = None
    if "kind" in item:
        kind = item["kind"]
        if not isinstance(kind, str) or kind.strip().lower() not in {"pii", "secret"}:
            return None
        normalized_kind = kind.strip().lower()
        if normalized_kind == "secret" and canonical != "SECRET":
            return None
        if normalized_kind == "pii" and (
            canonical not in MASKABLE or canonical == "SECRET"
        ):
            return None
    if "severity" in item:
        severity = item["severity"]
        if (
            not isinstance(severity, str)
            or severity.strip().lower() not in OUTCOMES
        ):
            return None
    try:
        raw = {}
        for key, value in item.items():
            if not isinstance(key, str):
                return None
            raw[key] = value
        clean = _safe_json(raw)
    except Exception:
        return None
    if not isinstance(clean, dict):
        return None
    if normalized_kind is not None:
        clean["kind"] = normalized_kind
    return clean


def _validate_findings(
    text: str, found: Any, name: str
) -> tuple[list[dict[str, Any]] | None, str | None]:
    if not isinstance(found, (list, tuple)):
        return None, f"{name}:not-a-list"
    cleaned: list[dict[str, Any]] = []
    for item in found:
        clean = _validate_finding(item, len(text))
        if clean is None:
            return None, f"{name}:invalid-finding"
        cleaned.append(clean)
    return cleaned, None


def severity_distribution(findings: Iterable[Any]) -> dict[str, float]:
    """One-hot bucket: injection critical, secret high, PII medium."""
    level = 0
    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        kind = canonical_type(finding.get("type"))
        kind_field = str(finding.get("kind", "") or "").lower()
        if kind in BLOCKING:
            level = max(level, OUTCOMES.index("critical"))
        elif kind == "SECRET" or kind_field == "secret":
            level = max(level, OUTCOMES.index("high"))
        elif kind in MASKABLE or kind_field == "pii":
            level = max(level, OUTCOMES.index("medium"))
    distribution = {outcome: 0.0 for outcome in OUTCOMES}
    distribution[OUTCOMES[level]] = 1.0
    return distribution


def highest_severity(distribution: Mapping[str, float]) -> str:
    """Return the most severe outcome with non-zero probability."""
    for outcome in reversed(OUTCOMES):
        if float(distribution.get(outcome, 0.0)) > 0.0:
            return outcome
    return "none"


def _probability(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, Real):
        raise ValueError(f"{label} must be numeric")
    number = float(value)
    if not math.isfinite(number) or number < 0.0 or number > 1.0:
        raise ValueError(f"{label} must be finite and in [0, 1]")
    return number


def _extra_severity(extra: Any) -> dict[str, float]:
    if not isinstance(extra, Mapping):
        raise ValueError("severity gate must be a mapping")
    values = {outcome: 0.0 for outcome in OUTCOMES}
    for key, value in extra.items():
        if key not in values:
            raise ValueError(f"unknown severity outcome {key!r}")
        values[key] = _probability(value, f"severity {key!r}")
    if math.fsum(values.values()) > 1.0 + 1e-6:
        raise ValueError("severity gate probabilities must sum to at most 1")
    return values


def fast_findings_block(
    text: str, findings: Iterable[Any], costs: Any = None, *, profile: str = "code"
) -> bool:
    """True when fast findings alone force a block under the actual policy."""
    items, error = _validate_findings(text, list(findings), "rules")
    if error is not None:
        return True  # malformed findings fail closed
    typed, _ = cover(text, items)
    severity = severity_distribution(typed)
    try:
        result = fuse(
            text,
            items,
            severity,
            local_eligible=str(profile).lower() == "local",
            costs=costs,
        )
    except Exception:
        return True  # policy failure is fail-closed
    return result.get("action") == "block"


def raise_severity(
    base: Mapping[str, float],
    extra: Mapping[str, float] | None,
) -> dict[str, float]:
    """Let a prompt-level gate raise severity, never lower a span finding.

    Mobert8 has no spans. The merge is a monotonic mixture: the gate can move a
    probability mass to a higher outcome, but never discards the base
    distribution (which previously could weaken a high/block row).
    """
    result = {
        outcome: float(base.get(outcome, 0.0))
        for outcome in OUTCOMES
    }
    if extra is None:
        return result
    values = _extra_severity(extra)
    if not any(vector > 0.0 for vector in values.values()):
        return result
    base_index = max(
        (index for index, outcome in enumerate(OUTCOMES) if result[outcome] > 0.0),
        default=0,
    )
    extra_index = max(
        (index for index, outcome in enumerate(OUTCOMES) if values[outcome] > 0.0),
        default=0,
    )
    if extra_index <= base_index:
        return result
    remaining = 1.0 - math.fsum(values.values())
    if remaining > 0.0:
        values["none"] += remaining
    base_vec = [result[outcome] for outcome in OUTCOMES]
    extra_vec = [values[outcome] for outcome in OUTCOMES]
    if math.fsum(base_vec) <= 0.0:
        return result
    raised_vec = [0.0] * len(OUTCOMES)
    for i, base_prob in enumerate(base_vec):
        if base_prob <= 0.0:
            continue
        for j, extra_prob in enumerate(extra_vec):
            if extra_prob <= 0.0:
                continue
            raised_vec[max(i, j)] += base_prob * extra_prob
    return {outcome: raised_vec[index] for index, outcome in enumerate(OUTCOMES)}


def prompt_gate_severity(
    text: str,
    severity: Mapping[str, float],
    prompt_severity: Callable[[str], Mapping[str, float]] | None,
) -> tuple[Mapping[str, float], bool, str | None]:
    """Run the optional prompt gate; malformed output fails closed."""
    if prompt_severity is None or highest_severity(severity) == "critical":
        return severity, False, None
    try:
        extra = prompt_severity(text)
    except Exception as exc:  # the prompt gate is fail-closed too
        return severity, False, f"mobert8:{type(exc).__name__}"
    if not isinstance(extra, Mapping):
        return severity, False, "mobert8:not-a-mapping"
    try:
        raised = raise_severity(severity, extra)
    except Exception:
        return severity, False, "mobert8:invalid-severity"
    return raised, raised != severity, None


def _blocked(error: str) -> dict[str, Any]:
    return {
        "action": "block",
        "findings": [],
        "masked_spans": [],
        "masked_text": None,
        "route": False,
        "expected_costs": {},
        "error": error,
    }


@dataclass(frozen=True)
class _Collection:
    findings: list[Any]
    skipped: list[str]
    error: str | None
    fast_blocked: bool = False


def _collect_findings(
    text: str,
    detectors: DetectorSet,
    slm_gate: Callable[[str, Sequence[Any]], bool] | None = None,
    *,
    costs: Any = None,
    profile: str = "code",
) -> _Collection:
    merged: list[Any] = []
    skipped: list[str] = []
    detector_items = list(detectors.items())
    for index, (name, detect) in enumerate(detector_items):
        if name == "slm" and slm_gate is not None:
            try:
                allowed = slm_gate(text, list(merged))
            except Exception as exc:
                return _Collection([], [], f"slm_gate:{type(exc).__name__}")
            if not allowed:
                skipped.append("slm")
                continue
        try:
            found = detect(text)
        except Exception as exc:  # never allow because a detector failed
            return _Collection([], [], f"{name}:{type(exc).__name__}")
        cleaned, error = _validate_findings(text, found, name)
        if error is not None:
            return _Collection([], [], error)
        merged.extend(cleaned)
        if name == "rules" and cleaned:
            if fast_findings_block(text, merged, costs=costs, profile=profile):
                skipped.extend(
                    remaining for remaining, _ in detector_items[index + 1 :]
                )
                return _Collection(merged, skipped, None, True)
    return _Collection(merged, skipped, None, False)


def collect_findings(
    text: str,
    detectors: DetectorSet,
    slm_gate: Callable[[str, Sequence[Any]], bool] | None = None,
    *,
    costs: Any = None,
    profile: str = "code",
) -> tuple[list[Any], list[str], str | None]:
    """Run detectors in order; return (merged findings, skipped, error)."""
    result = _collect_findings(
        text, detectors, slm_gate, costs=costs, profile=profile
    )
    return result.findings, result.skipped, result.error


def scan(
    text: str,
    profile: str,
    detectors: DetectorSet,
    costs: Any = None,
    prompt_severity: Callable[[str], Mapping[str, float]] | None = None,
    slm_gate: Callable[[str, Sequence[Any]], bool] | None = None,
    context_cache: Any = None,
    engine_fingerprint: str | None = None,
) -> dict[str, Any]:
    if not isinstance(text, str) or not _valid_unicode(text):
        return _blocked("text:invalid-unicode")
    if context_cache is not None:
        from .context_cache import scan_cached

        return scan_cached(
            text,
            profile,
            detectors,
            context_cache,
            costs=costs,
            prompt_severity=prompt_severity,
            slm_gate=slm_gate,
            engine_fingerprint=engine_fingerprint,
        )
    collection = _collect_findings(
        text, detectors, slm_gate, costs=costs, profile=profile
    )
    if collection.error is not None:
        return _blocked(collection.error)
    merged = collection.findings
    # Severity must come from the typed winners after precedence, not from a
    # lower-precedence finding that loses an overlap.
    typed, _ = cover(text, merged)
    severity = severity_distribution(typed)
    severity_raised = False
    if not collection.fast_blocked:
        severity, severity_raised, gate_error = prompt_gate_severity(
            text, severity, prompt_severity
        )
        if gate_error is not None:
            return _blocked(gate_error)
    result = fuse(
        text,
        merged,
        severity,
        local_eligible=str(profile).lower() == "local",
        costs=costs,
    )
    result["severity"] = severity
    result["severity_raised"] = severity_raised
    if collection.skipped:
        result["skipped_detectors"] = collection.skipped
    result.setdefault("error", None)
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON constant {value}")


def _reject_nonfinite_json(root: Any) -> None:
    stack = [root]
    while stack:
        item = stack.pop()
        if isinstance(item, float) and not math.isfinite(item):
            raise ValueError("non-finite JSON number")
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def _handler(
    detectors: DetectorSet,
    costs: Any,
    prompt_severity: Callable[[str], Mapping[str, float]] | None = None,
    slm_gate: Callable[[str, Sequence[Any]], bool] | None = None,
    context_cache: Any = None,
    inference_lock: Any = None,
):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 10.0

        def log_message(self, fmt, *args):  # keep the service quiet in tests
            return

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            try:
                body = json.dumps(
                    payload, sort_keys=True, allow_nan=False
                ).encode()
            except (TypeError, ValueError, UnicodeEncodeError):
                status = 500
                body = b'{"error":{"type":"internal_error","message":"unserializable response"}}'
            try:
                self.send_response(status)
                self.send_header("content-type", "application/json")
                if self.close_connection:
                    # An unread body would be parsed as the next request.
                    self.send_header("connection", "close")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except OSError:
                self.close_connection = True

        def _error(self, status: int, kind: str, message: str) -> None:
            self.close_connection = True
            self._send(status, {"error": {"type": kind, "message": message}})

        def _read_body(self) -> bytes | None:
            if self.headers.get("transfer-encoding"):
                self._error(400, "unsupported_transfer_encoding", "transfer-encoding is not accepted")
                return None
            values = self.headers.get_all("content-length") or []
            if len(values) > 1:
                self._error(400, "invalid_content_length", "duplicate content-length")
                return None
            raw = str(values[0]).strip() if values else "0"
            if not re.fullmatch(r"[0-9]+", raw):
                self._error(400, "invalid_content_length", "content-length must be a decimal length")
                return None
            try:
                length = int(raw)
            except (ValueError, OverflowError):
                self._error(400, "invalid_content_length", "content-length is not a valid length")
                return None
            if length > MAX_BODY_BYTES:
                self._error(413, "request_too_large", "body above 8 MB")
                return None
            if not length:
                return b""
            try:
                return self.rfile.read(length)
            except (OSError, TimeoutError):
                self._error(400, "invalid_request", "could not read request body")
                return None

        def do_GET(self) -> None:
            try:
                if self.path == "/healthz":
                    payload = {"status": "ok", "detectors": [name for name, _ in detectors.items()]}
                    if context_cache is not None:
                        payload["context_cache"] = context_cache.snapshot()
                    self._send(200, payload)
                else:
                    self._send(404, {"error": {"type": "not_found", "message": "no such endpoint"}})
            except Exception:
                self._error(500, "internal_error", "internal error")

        def do_POST(self) -> None:
            try:
                self._do_post()
            except Exception:
                self._error(500, "internal_error", "internal error")

        def _do_post(self) -> None:
            if self.path != "/v1/scan":
                self._error(404, "not_found", "no such endpoint")
                return
            body = self._read_body()
            if body is None:
                return
            try:
                payload = json.loads(body, parse_constant=_reject_constant)
                _reject_nonfinite_json(payload)
            except (json.JSONDecodeError, UnicodeDecodeError, ValueError, RecursionError):
                self._error(400, "invalid_json", "body is not JSON")
                return
            if not isinstance(payload, dict):
                self._error(400, "invalid_request", "body must be a JSON object")
                return
            text = payload.get("text")
            if not isinstance(text, str) or not text:
                self._error(400, "invalid_request", "text is required")
                return
            if not _valid_unicode(text):
                self._error(400, "invalid_request", "text must be valid unicode")
                return
            if len(text) > MAX_TEXT_CHARS:
                self._error(413, "request_too_large", "text exceeds MAX_TEXT_CHARS")
                return
            raw_profile = payload.get("profile", "code")
            if raw_profile is None:
                raw_profile = "code"
            if not isinstance(raw_profile, str) or not _PROFILE_RE.fullmatch(raw_profile):
                self._error(400, "invalid_request", "profile must be a short identifier")
                return
            if inference_lock is None:
                result = scan(
                    text, raw_profile, detectors, costs,
                    prompt_severity=prompt_severity,
                    slm_gate=slm_gate,
                    context_cache=context_cache,
                )
            else:
                with inference_lock:
                    result = scan(
                        text, raw_profile, detectors, costs,
                        prompt_severity=prompt_severity,
                        slm_gate=slm_gate,
                        context_cache=context_cache,
                    )
            self._send(200, result)

    return Handler


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """Thread-per-connection server with a hard concurrency cap."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, handler, *, max_concurrent: int = 64):
        super().__init__(server_address, handler)
        self.max_concurrent = max(1, int(max_concurrent))
        self._slots = threading.BoundedSemaphore(self.max_concurrent)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            body = b'{"error":{"type":"busy","message":"too many requests"}}'
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Connection: close\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode()
                    + body
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def make_server(
    host: str,
    port: int,
    detectors: DetectorSet,
    costs: Any = None,
    prompt_severity: Callable[[str], Mapping[str, float]] | None = None,
    slm_gate: Callable[[str, Sequence[Any]], bool] | None = None,
    context_cache: Any = None,
    inference_lock: Any = None,
    max_concurrent: int = 64,
) -> ThreadingHTTPServer:
    server = BoundedThreadingHTTPServer(
        (host, port),
        _handler(detectors, costs, prompt_severity, slm_gate, context_cache, inference_lock),
        max_concurrent=max_concurrent,
    )
    return server
