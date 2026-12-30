"""OpenAI-compatible privacy gateway with lanes, stable tags, vault and audit.

The gateway never weakens a core scan result: any error, unknown action,
block-class finding or unconfigured provider fails closed. Requests pass
through a fail-closed egress check (host allowlist, raw-value leak check and an
optional re-scan of the rendered outbound text) before the provider is called.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import Counter
from contextlib import nullcontext
from dataclasses import dataclass, replace
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlparse

from .app import BoundedThreadingHTTPServer
from .audit import AuditError, AuditLog
from .cost import decide_switch
from .fusion import BLOCK_TYPES, canonical_type, cover
from .lanes import Lane, escalate, lane_for_action, lane_for_name
from .org_lists import ORG_HOST_TYPE, OrgLists
from .signing import RequestSignatureError, RequestSigner
from .render import (
    DEFAULT_MAX_RESTORE_CHARS,
    DEFAULT_MAX_RESTORE_TAGS,
    ORG_TYPE,
    RenderBudget,
    RenderError,
    escape_literal_tags,
    render_inbound,
    render_inbound_json,
    render_outbound,
)
from .session import ChatStore, ChatState, PrefixEntry, message_digest
from .vault import VaultError, VaultLimitError, StableTagVault
from .paths import resolve_repo_path

_CHAT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_PRINCIPAL_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,63}$")
_TOP_KEYS = frozenset({
    "providers", "allowed_cloud_hosts", "allowed_local_hosts", "auth_tokens",
    "org_codenames", "org_customers", "org_hosts", "org_action",
    "confirm_local", "tenant", "display_gate", "cost_aware_stickiness",
    "profile", "rescan_outbound",
    "max_body_bytes", "max_text_chars", "upstream_timeout", "vault_path",
    "audit_path", "gliner_onnx", "slm_base", "slm_adapter", "costs_yaml",
    "mobert8_run", "mobert8_mode", "mobert8_device", "mobert8_block",
    "slm_window_tokens", "slm_overlap_tokens",
    "context_cache", "context_cache_max_entries", "context_cache_ttl",
    "context_cache_overlap",
    "max_restore_chars", "max_restore_tags",
})
_PROVIDER_KEYS = frozenset({
    "name", "base_url", "model", "lanes", "input_cost", "output_cost",
    "cache_read_cost", "cache_write_cost", "api_key_env",
})
_TENANT_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_ALLOWED_ROLES = frozenset({
    "system", "user", "assistant", "tool", "function", "developer",
})
_ALLOWED_MESSAGE_KEYS = frozenset({
    "role", "content", "name", "tool_calls", "tool_call_id",
    "function_call", "refusal", "reasoning_content",
})
_ALLOWED_TOP_KEYS = frozenset({
    "messages", "model", "stream", "stream_options",
    "tools", "tool_choice", "parallel_tool_calls", "functions", "function_call",
    "temperature", "top_p", "n", "stop", "max_tokens", "max_completion_tokens",
    "presence_penalty", "frequency_penalty", "logit_bias", "logprobs",
    "top_logprobs", "seed", "user", "response_format", "reasoning_effort",
    "verbosity", "service_tier", "metadata", "store", "modalities", "audio",
    "prediction", "web_search_options", "prompt_cache_key",
    "safety_identifier", "reasoning",
})


class GatewayError(RuntimeError):
    """Configuration or upstream failure; messages carry no values."""


class ProviderError(GatewayError):
    pass


class _RequestRejected(Exception):
    def __init__(self, status: int = 400) -> None:
        super().__init__(str(status))
        self.status = status


class _ProcessBlock(Exception):
    def __init__(self, action: str, reason: str, kind: str) -> None:
        super().__init__(reason)
        self.action = action
        self.reason = reason
        self.kind = kind


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _has_surrogate(value: str) -> bool:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def _contains_surrogate(value: Any, depth: int = 0) -> bool:
    if depth > 64:
        return True
    if isinstance(value, str):
        return _has_surrogate(value)
    if isinstance(value, Mapping):
        return any(
            _contains_surrogate(key, depth + 1)
            or _contains_surrogate(item, depth + 1)
            for key, item in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_contains_surrogate(item, depth + 1) for item in value)
    return False


def _parse_bool(value: Any, default: bool, name: str) -> bool:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"1", "true", "yes", "on"}:
            return True
        if normalized in {"0", "false", "no", "off"}:
            return False
    raise GatewayError(f"{name} must be a boolean")


def _env_bool(value: str | None, default: bool, name: str = "boolean option") -> bool:
    return _parse_bool(value, default, name)


def _parse_int(
    value: Any, default: int, name: str, *, minimum: int | None = None
) -> int:
    if value is None or value == "":
        result = default
    elif isinstance(value, bool):
        raise GatewayError(f"{name} must be an integer")
    elif isinstance(value, str):
        if not re.fullmatch(r"[+-]?[0-9]+", value.strip()):
            raise GatewayError(f"{name} must be an integer")
        result = int(value.strip())
    elif isinstance(value, int):
        result = value
    else:
        raise GatewayError(f"{name} must be an integer")
    if minimum is not None and result < minimum:
        raise GatewayError(f"{name} must be >= {minimum}")
    return result


def _parse_float(
    value: Any,
    default: float,
    name: str,
    *,
    minimum: float | None = None,
    strictly_positive: bool = False,
) -> float:
    if value is None or value == "":
        result = default
    elif isinstance(value, bool):
        raise GatewayError(f"{name} must be a number")
    else:
        try:
            result = float(value)
        except (TypeError, ValueError) as exc:
            raise GatewayError(f"{name} must be a number") from exc
    if not math.isfinite(result):
        raise GatewayError(f"{name} must be finite")
    if strictly_positive and result <= 0:
        raise GatewayError(f"{name} must be positive")
    if minimum is not None and result < minimum:
        raise GatewayError(f"{name} must be >= {minimum}")
    return result


@dataclass(frozen=True)
class ProviderSpec:
    name: str
    base_url: str
    model: str
    lanes: frozenset[Lane]
    input_cost: float = 0.0
    output_cost: float = 0.0
    cache_read_cost: float | None = None
    cache_write_cost: float | None = None
    api_key_env: str | None = None

    def __post_init__(self) -> None:
        for label, cost in (
            ("input_cost", self.input_cost),
            ("output_cost", self.output_cost),
            ("cache_read_cost", self.cache_read_cost),
            ("cache_write_cost", self.cache_write_cost),
        ):
            if cost is None:
                continue
            if (
                isinstance(cost, bool)
                or not isinstance(cost, (int, float))
                or not math.isfinite(float(cost))
                or float(cost) < 0
            ):
                raise GatewayError(f"provider {label} must be finite and non-negative")

    @property
    def host(self) -> str:
        return (urlparse(self.base_url).hostname or "").lower()


@dataclass(frozen=True)
class GatewayConfig:
    providers: tuple[ProviderSpec, ...]
    allowed_cloud_hosts: frozenset[str]
    allowed_local_hosts: frozenset[str]
    auth_tokens: Mapping[str, str]
    org_codenames: tuple[str, ...] = ()
    org_customers: tuple[str, ...] = ()
    org_hosts: tuple[str, ...] = ()
    org_action: str = "mask"
    confirm_local: bool = False
    tenant: str = "default"
    display_gate: bool = False
    cost_aware_stickiness: bool = True
    profile: str = "code"
    rescan_outbound: bool = True
    max_body_bytes: int = 2 * 1024 * 1024
    max_text_chars: int = 100_000
    upstream_timeout: float = 30.0
    vault_path: str | None = None
    audit_path: str | None = None
    max_restore_chars: int = DEFAULT_MAX_RESTORE_CHARS
    max_restore_tags: int = DEFAULT_MAX_RESTORE_TAGS

    def provider_by_name(self, name: str | None) -> ProviderSpec | None:
        for provider in self.providers:
            if provider.name == name:
                return provider
        return None

    def eligible(self, provider: ProviderSpec, lane: Lane) -> bool:
        if lane is Lane.BLOCK or lane not in provider.lanes:
            return False
        if lane is Lane.LOCAL:
            return provider.host in self.allowed_local_hosts
        return (
            provider.host in self.allowed_cloud_hosts
            or provider.host in self.allowed_local_hosts
        )

    def select_provider(
        self,
        sticky_name: str | None,
        lane: Lane,
        *,
        input_tokens: int = 0,
        output_tokens: int = 0,
        expected_turns: int = 1,
    ) -> ProviderSpec | None:
        existing = self.provider_by_name(sticky_name)
        candidates = [p for p in self.providers if self.eligible(p, lane)]
        if not candidates:
            return None
        if (
            existing is not None
            and self.eligible(existing, lane)
            and self.cost_aware_stickiness
            and input_tokens > 0
            and (
                existing.cache_read_cost is not None
                or existing.cache_write_cost is not None
            )
        ):
            decision = decide_switch(
                existing,
                candidates,
                input_tokens=int(input_tokens),
                output_tokens=max(0, int(output_tokens)),
                turns=max(1, int(expected_turns)),
            )
            if decision is not None:
                chosen = self.provider_by_name(decision.chosen_name)
                if chosen is not None and self.eligible(chosen, lane):
                    return chosen
        if existing is not None and self.eligible(existing, lane):
            return existing
        return sorted(
            candidates,
            key=lambda p: (float(p.input_cost) + float(p.output_cost), p.name),
        )[0]

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> "GatewayConfig":
        if not isinstance(data, Mapping):
            raise GatewayError("config must be a JSON object")
        unknown = sorted(set(data) - _TOP_KEYS)
        if unknown:
            raise GatewayError("unknown config keys: " + ", ".join(unknown))
        raw_providers = data.get("providers")
        if not isinstance(raw_providers, list) or not raw_providers:
            raise GatewayError("providers must be a non-empty list")
        cloud_hosts = _hosts(data.get("allowed_cloud_hosts"))
        local_hosts = _hosts(data.get("allowed_local_hosts"))
        providers: list[ProviderSpec] = []
        names: set[str] = set()
        for item in raw_providers:
            if not isinstance(item, Mapping):
                raise GatewayError("provider must be an object")
            bad = sorted(set(item) - _PROVIDER_KEYS)
            if bad:
                raise GatewayError("unknown provider keys: " + ", ".join(bad))
            name = str(item.get("name") or "").strip()
            base_url = str(item.get("base_url") or "").strip()
            model = str(item.get("model") or "").strip()
            if not name or not model or not base_url:
                raise GatewayError("provider needs name, base_url and model")
            if name in names:
                raise GatewayError("duplicate provider name")
            names.add(name)
            parsed = urlparse(base_url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise GatewayError("provider base_url must be http(s) with a host")
            if parsed.username is not None or parsed.password is not None:
                raise GatewayError("provider base_url must not include credentials")
            raw_lanes = item.get("lanes")
            if not isinstance(raw_lanes, list) or not raw_lanes:
                raise GatewayError("provider lanes must be a non-empty list")
            lanes: set[Lane] = set()
            for value in raw_lanes:
                lane = lane_for_name(str(value))
                if lane is Lane.BLOCK:
                    raise GatewayError("BLOCK is not a routable provider lane")
                lanes.add(lane)
            host = (parsed.hostname or "").lower()
            if (lanes & {Lane.CLEAN, Lane.MASK}) and host not in cloud_hosts and host not in local_hosts:
                raise GatewayError("provider host is not in an allowed host list")
            if Lane.LOCAL in lanes and host not in local_hosts:
                raise GatewayError("local provider host is not in allowed_local_hosts")
            api_key_env = item.get("api_key_env")
            if api_key_env is not None and not isinstance(api_key_env, str):
                raise GatewayError("api_key_env must be a string")
            input_cost = _parse_float(
                item.get("input_cost", 0.0), 0.0, "input_cost", minimum=0.0
            )
            output_cost = _parse_float(
                item.get("output_cost", 0.0), 0.0, "output_cost", minimum=0.0
            )
            raw_cache_read = item.get("cache_read_cost")
            raw_cache_write = item.get("cache_write_cost")
            cache_read_cost = (
                _parse_float(raw_cache_read, 0.0, "cache_read_cost", minimum=0.0)
                if raw_cache_read is not None
                else None
            )
            cache_write_cost = (
                _parse_float(raw_cache_write, 0.0, "cache_write_cost", minimum=0.0)
                if raw_cache_write is not None
                else None
            )
            providers.append(
                ProviderSpec(
                    name=name,
                    base_url=base_url.rstrip("/"),
                    model=model,
                    lanes=frozenset(lanes),
                    input_cost=input_cost,
                    output_cost=output_cost,
                    cache_read_cost=cache_read_cost,
                    cache_write_cost=cache_write_cost,
                    api_key_env=api_key_env or None,
                )
            )
        tokens = data.get("auth_tokens")
        if not isinstance(tokens, Mapping) or not tokens:
            raise GatewayError("auth_tokens must be a non-empty token -> principal mapping")
        clean_tokens: dict[str, str] = {}
        for token, principal in tokens.items():
            if not isinstance(token, str) or not token or not isinstance(principal, str) or not principal:
                raise GatewayError("auth_tokens keys and values must be non-empty strings")
            if _has_surrogate(token):
                raise GatewayError("auth tokens must be valid Unicode")
            if not _PRINCIPAL_RE.fullmatch(principal):
                raise GatewayError("principal has invalid characters or length")
            clean_tokens[token] = principal
        org_action = str(data.get("org_action", "mask")).lower()
        if org_action not in ("mask", "local", "block"):
            raise GatewayError("org_action must be mask, local or block")
        org_raw = data.get("org_codenames", [])
        if not isinstance(org_raw, list) or not all(isinstance(x, str) for x in org_raw):
            raise GatewayError("org_codenames must be a list of strings")
        if any(_has_surrogate(name) for name in org_raw):
            raise GatewayError("org_codenames must be valid Unicode")
        org_customers_raw = data.get("org_customers", [])
        if not isinstance(org_customers_raw, list) or not all(
            isinstance(x, str) for x in org_customers_raw
        ):
            raise GatewayError("org_customers must be a list of strings")
        if any(_has_surrogate(name) for name in org_customers_raw):
            raise GatewayError("org_customers must be valid Unicode")
        org_hosts_raw = data.get("org_hosts", [])
        if not isinstance(org_hosts_raw, list) or not all(
            isinstance(x, str) for x in org_hosts_raw
        ):
            raise GatewayError("org_hosts must be a list of strings")
        try:
            OrgLists.from_values(
                codenames=org_raw,
                customers=org_customers_raw,
                hosts=org_hosts_raw,
            )
        except ValueError as exc:
            raise GatewayError(str(exc)) from exc
        confirm_local = _parse_bool(
            data.get("confirm_local", False), False, "confirm_local"
        )
        display_gate = _parse_bool(
            data.get("display_gate", False), False, "display_gate"
        )
        cost_aware_stickiness = _parse_bool(
            data.get("cost_aware_stickiness", True),
            True,
            "cost_aware_stickiness",
        )
        tenant = data.get("tenant", "default")
        if (
            not isinstance(tenant, str)
            or not _TENANT_RE.fullmatch(tenant)
            or _has_surrogate(tenant)
        ):
            raise GatewayError("tenant must be 1-64 characters of [A-Za-z0-9_.:-]")
        rescan = _parse_bool(
            data.get("rescan_outbound", True), True, "rescan_outbound"
        )
        max_body = _parse_int(
            data.get("max_body_bytes", 2 * 1024 * 1024),
            2 * 1024 * 1024,
            "max_body_bytes",
            minimum=1,
        )
        max_chars = _parse_int(
            data.get("max_text_chars", 100_000),
            100_000,
            "max_text_chars",
            minimum=1,
        )
        timeout = _parse_float(
            data.get("upstream_timeout", 30.0),
            30.0,
            "upstream_timeout",
            strictly_positive=True,
        )
        max_restore_chars = _parse_int(
            data.get("max_restore_chars", DEFAULT_MAX_RESTORE_CHARS),
            DEFAULT_MAX_RESTORE_CHARS,
            "max_restore_chars",
            minimum=1,
        )
        max_restore_tags = _parse_int(
            data.get("max_restore_tags", DEFAULT_MAX_RESTORE_TAGS),
            DEFAULT_MAX_RESTORE_TAGS,
            "max_restore_tags",
            minimum=1,
        )
        vault_path = data.get("vault_path")
        audit_path = data.get("audit_path")
        for opt in (vault_path, audit_path):
            if opt is not None and not isinstance(opt, str):
                raise GatewayError("paths must be strings")
        _scanner_option_values(data)
        return cls(
            providers=tuple(providers),
            allowed_cloud_hosts=cloud_hosts,
            allowed_local_hosts=local_hosts,
            auth_tokens=clean_tokens,
            org_codenames=tuple(org_raw),
            org_customers=tuple(org_customers_raw),
            org_hosts=tuple(org_hosts_raw),
            org_action=org_action,
            confirm_local=confirm_local,
            tenant=tenant,
            display_gate=display_gate,
            cost_aware_stickiness=cost_aware_stickiness,
            profile=str(data.get("profile", "code")),
            rescan_outbound=rescan,
            max_body_bytes=max_body,
            max_text_chars=max_chars,
            upstream_timeout=timeout,
            vault_path=vault_path,
            audit_path=audit_path,
            max_restore_chars=max_restore_chars,
            max_restore_tags=max_restore_tags,
        )


def _hosts(value: Any) -> frozenset[str]:
    if value is None:
        return frozenset()
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise GatewayError("host allowlists must be lists of strings")
    hosts: set[str] = set()
    for item in value:
        host = item.strip().lower()
        if not host or "/" in host or ":" in host:
            raise GatewayError("host allowlist entries must be bare hostnames")
        hosts.add(host)
    return frozenset(hosts)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        raise ProviderError("provider redirect rejected")


def _reject_json_constant(value: str) -> Any:
    raise ValueError("non-finite JSON number")


def _reject_json_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite JSON number")
    return number


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _strict_json_loads(data: str | bytes) -> Any:
    return json.loads(
        data,
        parse_constant=_reject_json_constant,
        parse_float=_reject_json_float,
        object_pairs_hook=_reject_duplicate_json_keys,
    )


_INDEX_RE = re.compile(r"^[0-9]{1,9}$")


def _parse_index(value: Any, *, name: str = "index") -> int:
    if isinstance(value, bool):
        raise ValueError(f"invalid {name}")
    if isinstance(value, int):
        if value < 0:
            raise ValueError(f"invalid {name}")
        return value
    raise ValueError(f"invalid {name}")


def post_chat(
    provider: ProviderSpec,
    payload: Mapping[str, Any],
    api_key: str | None,
    *,
    timeout: float = 30.0,
) -> dict[str, Any]:
    headers = {"content-type": "application/json"}
    if api_key:
        headers["authorization"] = f"Bearer {api_key}"
    request = urllib.request.Request(
        provider.base_url + "/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(8 * 1024 * 1024 + 1)
            if len(raw) > 8 * 1024 * 1024:
                raise ProviderError("upstream response too large")
            try:
                data = _strict_json_loads(raw)
            except (ValueError, RecursionError, UnicodeDecodeError) as exc:
                raise ProviderError("upstream_bad_json") from exc
    except ProviderError:
        raise
    except urllib.error.HTTPError as exc:
        raise ProviderError(f"upstream_http_{exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ProviderError("upstream_unreachable") from exc
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ProviderError("upstream_bad_json") from exc
    if not isinstance(data, dict):
        raise ProviderError("upstream_bad_response")
    return data


def _error_response(status: int, kind: str, message: str, code: str | None = None) -> tuple[int, dict]:
    err: dict[str, Any] = {"message": message, "type": kind}
    if code is not None:
        err["code"] = code
    return status, {"error": err}


def openai_sse_events(response: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Convert a full OpenAI chat completion into chat.completion.chunk events."""
    if not isinstance(response, Mapping):
        raise ValueError("response must be an object")
    events: list[dict[str, Any]] = []
    base = {
        "id": response.get("id") or "chatcmpl",
        "object": "chat.completion.chunk",
        "created": response.get("created"),
        "model": response.get("model"),
    }
    if _contains_surrogate(base):
        raise ValueError("response contains a lone surrogate")
    raw_choices = response.get("choices")
    if raw_choices is None:
        raw_choices = []
    if not isinstance(raw_choices, list):
        raise ValueError("choices must be a list")
    for position, choice in enumerate(raw_choices):
        if not isinstance(choice, Mapping):
            raise ValueError("choice must be an object")
        index = (
            _parse_index(choice["index"], name="choice index")
            if "index" in choice
            else position
        )
        message = choice.get("message")
        if message is None:
            message = {}
        if not isinstance(message, Mapping):
            raise ValueError("message must be an object")
        role = message.get("role") or "assistant"
        if not isinstance(role, str):
            raise ValueError("role must be a string")

        def chunk(delta: Mapping[str, Any], finish: str | None = None) -> dict[str, Any]:
            return {
                **base,
                "choices": [{"index": index, "delta": dict(delta), "finish_reason": finish}],
            }

        events.append(chunk({"role": role}))
        delta: dict[str, Any] = {}
        content = message.get("content")
        if content is not None and not isinstance(content, str):
            raise ValueError("content must be a string")
        if isinstance(content, str) and content != "":
            delta["content"] = content
        tool_calls = message.get("tool_calls")
        if tool_calls is not None:
            if not isinstance(tool_calls, list):
                raise ValueError("tool_calls must be a list")
            calls = []
            for call_index, call in enumerate(tool_calls):
                if not isinstance(call, Mapping):
                    raise ValueError("tool call must be an object")
                call_copy = dict(call)
                if "index" in call_copy:
                    call_index_value = _parse_index(
                        call_copy["index"], name="tool call index"
                    )
                else:
                    call_index_value = call_index
                call_copy["index"] = call_index_value
                calls.append(call_copy)
            if calls:
                delta["tool_calls"] = calls
        if delta:
            events.append(chunk(delta))
        finish = choice.get("finish_reason")
        if finish is None:
            finish = "tool_calls" if message.get("tool_calls") else "stop"
        elif not isinstance(finish, str):
            raise ValueError("finish_reason must be a string")
        events.append(chunk({}, finish))
    usage = response.get("usage")
    if usage is not None:
        if not isinstance(usage, Mapping):
            raise ValueError("usage must be an object")
        events.append({**base, "choices": [], "usage": dict(usage)})
    if _contains_surrogate(events):
        raise ValueError("response contains a lone surrogate")
    return events


def _collect_json_strings(value: Any, out: list[str], *, include_keys: bool = True) -> None:
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _collect_json_strings(item, out, include_keys=include_keys)
    elif isinstance(value, Mapping):
        for key, item in value.items():
            if include_keys and isinstance(key, str):
                out.append(key)
            _collect_json_strings(item, out, include_keys=include_keys)


def rendered_outbound_texts(
    messages: Sequence[Mapping[str, Any]],
    rendered_top: Mapping[str, Any] | None = None,
) -> list[str]:
    """All client-controlled outbound text fields for egress checks."""
    texts: list[str] = []
    for message in messages:
        if not isinstance(message, Mapping):
            continue
        content = message.get("content")
        if isinstance(content, str):
            texts.append(content)
        for key in ("name", "tool_call_id", "refusal", "reasoning_content"):
            value = message.get(key)
            if isinstance(value, str):
                texts.append(value)
        calls = message.get("tool_calls")
        if isinstance(calls, list):
            for call in calls:
                if not isinstance(call, Mapping):
                    continue
                if isinstance(call.get("id"), str):
                    texts.append(call["id"])
                function = call.get("function")
                if not isinstance(function, Mapping):
                    continue
                if isinstance(function.get("name"), str):
                    texts.append(function["name"])
                arguments = function.get("arguments")
                if isinstance(arguments, str):
                    texts.append(arguments)
                    try:
                        decoded = _strict_json_loads(arguments)
                    except (ValueError, RecursionError, UnicodeDecodeError):
                        decoded = None
                    if decoded is not None:
                        _collect_json_strings(decoded, texts, include_keys=True)
        function_call = message.get("function_call")
        if isinstance(function_call, Mapping):
            if isinstance(function_call.get("name"), str):
                texts.append(function_call["name"])
            arguments = function_call.get("arguments")
            if isinstance(arguments, str):
                texts.append(arguments)
                try:
                    decoded = _strict_json_loads(arguments)
                except (ValueError, RecursionError, UnicodeDecodeError):
                    decoded = None
                if decoded is not None:
                    _collect_json_strings(decoded, texts, include_keys=True)
    if rendered_top:
        for key, value in rendered_top.items():
            if isinstance(value, str):
                texts.append(value)
            else:
                _collect_json_strings(value, texts, include_keys=True)
    return texts


def rendered_outbound_text(messages: Sequence[Mapping[str, Any]]) -> str:
    """All outbound text that must pass egress verification (content + tool args)."""
    return "\n".join(rendered_outbound_texts(messages))


class _TextBudget:
    def __init__(self, max_text_chars: int, max_body_bytes: int) -> None:
        self.max_text_chars = int(max_text_chars)
        self.max_body_bytes = int(max_body_bytes)
        self.total = 0

    def add(self, text: str) -> None:
        if not isinstance(text, str):
            raise _RequestRejected(400)
        if _has_surrogate(text):
            raise _RequestRejected(400)
        if len(text) > self.max_text_chars:
            raise _RequestRejected(413)
        self.total += len(text)
        if self.total > self.max_body_bytes:
            raise _RequestRejected(413)


def _validate_json_tree(value: Any, budget: _TextBudget, depth: int = 0) -> None:
    if depth > 64:
        raise _RequestRejected(400)
    if isinstance(value, str):
        budget.add(value)
        return
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise _RequestRejected(400)
        return
    if isinstance(value, list):
        for item in value:
            _validate_json_tree(item, budget, depth + 1)
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise _RequestRejected(400)
            budget.add(key)
            _validate_json_tree(item, budget, depth + 1)
        return
    raise _RequestRejected(400)


def _validate_arguments_json(raw: str, budget: _TextBudget) -> None:
    if not isinstance(raw, str):
        raise _RequestRejected(400)
    budget.add(raw)
    try:
        parsed = _strict_json_loads(raw)
    except (ValueError, TypeError, RecursionError, UnicodeDecodeError) as exc:
        raise _RequestRejected(400) from exc
    _validate_json_tree(parsed, budget)


def _validate_tools_shape(value: Any) -> None:
    if not isinstance(value, list):
        raise _RequestRejected(400)
    for item in value:
        if not isinstance(item, Mapping):
            raise _RequestRejected(400)
        if set(item) - {"type", "function"}:
            raise _RequestRejected(400)
        if item.get("type") != "function":
            raise _RequestRejected(400)
        function = item.get("function")
        if not isinstance(function, Mapping):
            raise _RequestRejected(400)
        if set(function) - {"name", "description", "parameters", "strict"}:
            raise _RequestRejected(400)
        if not isinstance(function.get("name"), str):
            raise _RequestRejected(400)
        if "description" in function and not isinstance(function["description"], str):
            raise _RequestRejected(400)
        if "strict" in function and not isinstance(function["strict"], bool):
            raise _RequestRejected(400)


def _validate_functions_shape(value: Any) -> None:
    if not isinstance(value, list):
        raise _RequestRejected(400)
    for item in value:
        if not isinstance(item, Mapping):
            raise _RequestRejected(400)
        if set(item) - {"name", "description", "parameters"}:
            raise _RequestRejected(400)
        if not isinstance(item.get("name"), str):
            raise _RequestRejected(400)
        if "description" in item and not isinstance(item["description"], str):
            raise _RequestRejected(400)


def _validate_message(message: Mapping[str, Any], budget: _TextBudget) -> dict[str, Any]:
    if not isinstance(message, Mapping):
        raise _RequestRejected(400)
    if set(message) - _ALLOWED_MESSAGE_KEYS:
        raise _RequestRejected(400)
    role = message.get("role")
    if not isinstance(role, str) or role not in _ALLOWED_ROLES:
        raise _RequestRejected(400)
    budget.add(role)
    content = message.get("content")
    if content is not None:
        if not isinstance(content, str):
            raise _RequestRejected(400)
        budget.add(content)
    has_tool_calls = "tool_calls" in message
    has_function_call = "function_call" in message
    if content is None:
        if role != "assistant" or not (has_tool_calls or has_function_call):
            raise _RequestRejected(400)
    item: dict[str, Any] = {"role": role, "content": content}
    for key, value in message.items():
        if key in ("role", "content"):
            continue
        if key in ("name", "tool_call_id", "refusal", "reasoning_content"):
            if not isinstance(value, str):
                raise _RequestRejected(400)
            budget.add(value)
            item[key] = value
        elif key == "tool_calls":
            if role != "assistant":
                raise _RequestRejected(400)
            if not isinstance(value, list) or not value:
                raise _RequestRejected(400)
            calls: list[dict[str, Any]] = []
            for call in value:
                if not isinstance(call, Mapping):
                    raise _RequestRejected(400)
                if set(call) - {"id", "type", "function"}:
                    raise _RequestRejected(400)
                call_copy: dict[str, Any] = {}
                if "id" in call:
                    if not isinstance(call["id"], str):
                        raise _RequestRejected(400)
                    budget.add(call["id"])
                    call_copy["id"] = call["id"]
                if "type" in call:
                    if call["type"] != "function":
                        raise _RequestRejected(400)
                    call_copy["type"] = "function"
                function = call.get("function")
                if not isinstance(function, Mapping):
                    raise _RequestRejected(400)
                if set(function) - {"name", "arguments"}:
                    raise _RequestRejected(400)
                fn_name = function.get("name")
                fn_arguments = function.get("arguments")
                if not isinstance(fn_name, str) or not isinstance(fn_arguments, str):
                    raise _RequestRejected(400)
                budget.add(fn_name)
                _validate_arguments_json(fn_arguments, budget)
                call_copy["function"] = {
                    "name": fn_name,
                    "arguments": fn_arguments,
                }
                calls.append(call_copy)
            item["tool_calls"] = calls
        elif key == "function_call":
            if role != "assistant":
                raise _RequestRejected(400)
            if not isinstance(value, Mapping):
                raise _RequestRejected(400)
            if set(value) - {"name", "arguments"}:
                raise _RequestRejected(400)
            fn_name = value.get("name")
            fn_arguments = value.get("arguments")
            if not isinstance(fn_name, str) or not isinstance(fn_arguments, str):
                raise _RequestRejected(400)
            budget.add(fn_name)
            _validate_arguments_json(fn_arguments, budget)
            item["function_call"] = {
                "name": fn_name,
                "arguments": fn_arguments,
            }
    return item


def _validate_payload_mapping(
    payload: Mapping[str, Any], config: GatewayConfig
) -> tuple[int, dict[str, Any] | None]:
    if not isinstance(payload, Mapping):
        return 400, None
    if payload.get("stream") is True:
        return 400, None
    budget = _TextBudget(config.max_text_chars, config.max_body_bytes)
    try:
        messages = payload.get("messages")
        if not isinstance(messages, list) or not messages:
            raise _RequestRejected(400)
        clean_messages = [_validate_message(message, budget) for message in messages]
        if "stream" in payload and not isinstance(payload["stream"], bool):
            raise _RequestRejected(400)
        if "model" in payload:
            if not isinstance(payload["model"], str):
                raise _RequestRejected(400)
            budget.add(payload["model"])
        top_extra: dict[str, Any] = {}
        for key, value in payload.items():
            if key in ("messages", "model", "stream"):
                continue
            if not isinstance(key, str) or key not in _ALLOWED_TOP_KEYS:
                raise _RequestRejected(400)
            if key == "stream_options":
                _validate_json_tree(value, budget)
                continue
            if key == "tools":
                _validate_tools_shape(value)
            elif key == "functions":
                _validate_functions_shape(value)
            elif key == "tool_choice":
                if not isinstance(value, (str, Mapping)):
                    raise _RequestRejected(400)
            elif key == "function_call":
                if not isinstance(value, (str, Mapping)):
                    raise _RequestRejected(400)
            _validate_json_tree(value, budget)
            top_extra[key] = value
    except _RequestRejected as exc:
        return exc.status, None
    return 200, {"messages": clean_messages, "top_extra": top_extra}


def _validate_findings(raw: Any, text: str) -> tuple[list[dict[str, Any]] | None, str | None]:
    if not isinstance(raw, list):
        return None, "findings_not_list"
    findings: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            return None, "finding_not_mapping"
        kind = item.get("type")
        if not isinstance(kind, str) or not kind.strip():
            return None, "finding_invalid_type"
        start = item.get("start")
        end = item.get("end")
        if not _is_int(start) or not _is_int(end):
            return None, "finding_invalid_span"
        if not (0 <= start < end <= len(text)):
            return None, "finding_span_out_of_range"
        if "detector" in item and not isinstance(item.get("detector"), str):
            return None, "finding_invalid_detector"
        if item.get("score") is not None and not _is_number(item.get("score")):
            return None, "finding_invalid_score"
        findings.append(dict(item))
    return findings, None


class Gateway:
    _MINTED_TAG_RE = re.compile(r"<[A-Z][A-Z0-9_]*_[1-9][0-9]*>")

    def __init__(
        self,
        config: GatewayConfig,
        vault: StableTagVault,
        audit: AuditLog,
        scanner: Callable[[str], Mapping[str, Any]],
        *,
        provider_post: Callable[[ProviderSpec, Mapping[str, Any], str | None], Mapping[str, Any]] | None = None,
        chats: ChatStore | None = None,
        clock=time.time,
    ) -> None:
        if not callable(scanner):
            raise GatewayError("scanner must be callable")
        self.config = config
        self.vault = vault
        self.audit = audit
        self.scanner = scanner
        self._inference_lock = threading.Lock()
        self.chats = chats or ChatStore()
        self.clock = clock
        self._policy_lock = threading.RLock()
        self._org_generation = 0
        self.org_lists = OrgLists.from_values(
            codenames=config.org_codenames,
            customers=config.org_customers,
            hosts=config.org_hosts,
        )
        try:
            signing_key = vault.signing_key()
        except Exception as exc:
            raise GatewayError("vault signing key unavailable") from exc
        self.signer = RequestSigner(signing_key)
        self.policy_fp = self._compute_policy_fp()
        self.provider_post = provider_post or (
            lambda p, payload, key: post_chat(
                p, payload, key, timeout=config.upstream_timeout
            )
        )

    def _compute_policy_fp(self) -> str:
        root = Path(__file__).resolve().parents[1]
        digest = hashlib.sha256()
        for rel in ("policy/costs.yaml", "policy/policy.yaml", "policy/canonical.py"):
            path = root / rel
            try:
                digest.update(rel.encode("utf-8") + b"\0" + path.read_bytes() + b"\0")
            except OSError:
                digest.update(rel.encode("utf-8") + b"\0missing\0")
        try:
            org_fp = self.org_lists.fingerprint()
        except Exception:
            org_fp = ""
        config_body = json.dumps(
            {
                "org_action": self.config.org_action,
                "org_fp": org_fp,
                "profile": self.config.profile,
                "rescan_outbound": self.config.rescan_outbound,
                "confirm_local": self.config.confirm_local,
                "display_gate": self.config.display_gate,
                "tenant": self.config.tenant,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        digest.update(config_body)
        return digest.hexdigest()

    def update_org_lists(
        self,
        *,
        codenames: Any = None,
        customers: Any = None,
        hosts: Any = None,
    ) -> dict[str, int]:
        """Replace org lists at runtime and invalidate approved prefixes."""
        with self._policy_lock:
            try:
                updated = self.org_lists.update(
                    codenames=codenames,
                    customers=customers,
                    hosts=hosts,
                )
            except ValueError as exc:
                raise GatewayError(str(exc)) from exc
            self.org_lists = updated
            self._org_generation += 1
            self.chats.clear_prefixes()
            self.policy_fp = self._compute_policy_fp()
        return updated.snapshot()

    def authenticate(self, header: str | None) -> str | None:
        if not isinstance(header, str) or not header.startswith("Bearer "):
            return None
        token = header[len("Bearer "):].strip()
        if not token:
            return None
        try:
            token_bytes = token.encode("utf-8")
        except UnicodeEncodeError:
            return None
        for configured, principal in self.config.auth_tokens.items():
            try:
                configured_bytes = configured.encode("utf-8")
            except UnicodeEncodeError:
                continue
            if hmac.compare_digest(token_bytes, configured_bytes):
                return principal
        return None

    def cache_snapshot(self) -> dict[str, Any]:
        snapshot: dict[str, Any] = {}
        cache = getattr(self.scanner, "context_cache", None)
        if cache is not None:
            snapshot["context_cache"] = cache.snapshot()
        guard = getattr(self.scanner, "slm_guard", None)
        if guard is not None and hasattr(guard, "cache_stats"):
            snapshot["slm_window_cache"] = guard.cache_stats()
        m1_cache = getattr(self.scanner, "m1_cache", None)
        if m1_cache is not None and hasattr(m1_cache, "snapshot"):
            snapshot["m1_score_cache"] = m1_cache.snapshot()
        return snapshot

    def _audit(self, event: Mapping[str, Any]) -> bool:
        try:
            self.audit.write({"ts": round(float(self.clock()), 3), **dict(event)})
            return True
        except AuditError:
            return False

    def _vault_chat_id(self, principal: str, chat_id: str) -> str:
        tenant = self.config.tenant
        if tenant == "default":
            return f"{principal}:{chat_id}"
        raw = json.dumps(
            [tenant, principal, chat_id],
            ensure_ascii=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return "@" + hashlib.sha256(raw).hexdigest()

    def _scan_field(
        self,
        text: str,
        finding_types: set[str],
    ) -> tuple[
        str | None, list[dict[str, Any]] | None, str, Lane,
        list[tuple[int, int, str]], str | None, str | None,
    ]:
        if not isinstance(text, str):
            return None, None, "block", Lane.BLOCK, [], "invalid_text", "block"
        if _has_surrogate(text):
            return None, None, "block", Lane.BLOCK, [], "invalid_surrogate", "block"
        text = escape_literal_tags(text)
        result = None
        try:
            with self._inference_lock:
                result = self.scanner(text)
        except Exception as exc:
            return text, None, "block", Lane.BLOCK, [], type(exc).__name__, "block"
        if not isinstance(result, Mapping):
            return text, None, "block", Lane.BLOCK, [], "scan_not_a_mapping", "block"
        if result.get("error"):
            return text, None, "block", Lane.BLOCK, [], str(result.get("error")), "block"
        findings_list, finding_error = _validate_findings(
            result.get("findings"), text
        )
        if finding_error is not None or findings_list is None:
            return (
                text, None, "block", Lane.BLOCK, [],
                finding_error or "invalid_findings", "block",
            )
        action = str(result.get("action") or "").strip().lower()
        if action not in {"allow", "mask", "route_local", "block"}:
            return (
                text, None, action or "block", Lane.BLOCK, [],
                "scan_unknown_action", "block",
            )
        lane = lane_for_action(action)
        if action == "allow" and findings_list:
            return (
                text, None, action, Lane.BLOCK, [],
                "inconsistent_allow_findings", "block",
            )
        if action in ("mask", "route_local"):
            if any(
                canonical_type(item.get("type")) in BLOCK_TYPES
                for item in findings_list
            ):
                return (
                    text, None, action, Lane.BLOCK, [],
                    "block_class_not_maskable", "block",
                )
            if any(
                canonical_type(item.get("type")) == "SECRET"
                for item in findings_list
            ):
                return (
                    text, None, action, Lane.BLOCK, [],
                    "secret_mask_not_allowed", "block",
                )
            if not findings_list:
                return (
                    text, None, action, Lane.BLOCK, [],
                    "no_maskable_findings", "block",
                )
            _, mask_spans = cover(text, findings_list)
            if not mask_spans:
                return (
                    text, None, action, Lane.BLOCK, [],
                    "no_maskable_findings", "block",
                )
        finding_types.update(
            str(item.get("type"))
            for item in findings_list
            if item.get("type")
        )
        org_spans = self.org_lists.find_spans(text)
        if org_spans:
            named = any(kind != ORG_HOST_TYPE for _, _, kind in org_spans)
            host = any(kind == ORG_HOST_TYPE for _, _, kind in org_spans)
            finding_types.update(kind for _, _, kind in org_spans)
            org_lane = Lane.MASK if host else Lane.CLEAN
            if named:
                if self.config.org_action == "block":
                    org_lane = escalate(org_lane, Lane.BLOCK)
                elif self.org_lists.needs_literal(text):
                    org_lane = escalate(org_lane, Lane.LOCAL)
                else:
                    org_lane = escalate(
                        org_lane,
                        {
                            "mask": Lane.MASK,
                            "local": Lane.LOCAL,
                            "block": Lane.BLOCK,
                        }[self.config.org_action],
                    )
            lane = escalate(lane, org_lane)
        if lane is Lane.BLOCK:
            return text, findings_list, action, Lane.BLOCK, org_spans, "policy_block", "block"
        return text, findings_list, action, lane, org_spans, None, None

    def _process_text(
        self,
        text: str,
        vault_chat: str,
        finding_types: set[str],
        *,
        origin: str | None = None,
    ) -> tuple[str | None, str, Lane, str | None, str | None]:
        """Scan and optionally mask one text field.

        Returns (rendered, action, lane, error_reason, error_kind); error_kind
        is 'block' (403), 'vault' (503) or 'render' (502).
        """
        (
            safe_text, findings_list, action, lane, org_spans, reason, kind,
        ) = self._scan_field(text, finding_types)
        if reason is not None or safe_text is None or findings_list is None:
            return None, action, Lane.BLOCK, reason or "blocked", kind or "block"
        if lane is Lane.BLOCK:
            return None, action, Lane.BLOCK, "policy_block", "block"
        if lane is Lane.CLEAN:
            return safe_text, action, lane, None, None
        extra_spans = org_spans
        if lane is Lane.LOCAL and self.org_lists.needs_literal(safe_text):
            # Literal rename/spell/quote tasks need the listed name on the
            # on-prem model; internal hosts remain masked even locally.
            extra_spans = [
                span for span in org_spans if span[2] == ORG_HOST_TYPE
            ]
        try:
            rendered, _ = render_outbound(
                safe_text,
                findings_list if action in ("mask", "route_local") else [],
                self.vault,
                vault_chat,
                extra_spans=extra_spans,
                origin=origin,
            )
        except VaultLimitError:
            return None, action, Lane.BLOCK, "vault_limit_exceeded", "render"
        except RenderError:
            return None, action, Lane.BLOCK, "render_failed", "render"
        except VaultError as exc:
            return None, action, Lane.BLOCK, type(exc).__name__, "vault"
        return rendered, action, lane, None, None

    def _precheck_text(
        self,
        text: str,
        finding_types: set[str],
        state: dict[str, Any],
    ) -> None:
        """Scan a serialized representation for block findings side effects."""
        (
            _safe_text, _findings, action, lane, _org_spans, reason, kind,
        ) = self._scan_field(text, finding_types)
        if reason is not None:
            raise _ProcessBlock(action, reason, kind or "block")
        if lane >= state.get("lane", Lane.CLEAN):
            state["lane"] = lane
            state["action"] = action

    def _render_text(
        self,
        text: str,
        vault_chat: str,
        finding_types: set[str],
        state: dict[str, Any],
        *,
        origin: str | None = None,
    ) -> str:
        if not isinstance(text, str):
            raise RenderError("text field must be a string")
        rendered, action, lane, reason, kind = self._process_text(
            text, vault_chat, finding_types, origin=origin
        )
        if reason is not None or rendered is None:
            raise _ProcessBlock(action, reason or "blocked", kind or "block")
        tags_in_text = len(self._MINTED_TAG_RE.findall(rendered))
        if tags_in_text:
            state["vault_used"] = True
            state["tags"] = int(state.get("tags", 0)) + tags_in_text
            if state["tags"] > 512:
                raise RenderError("too many tags in one message")
        if lane >= state.get("lane", Lane.CLEAN):
            state["lane"] = lane
            state["action"] = action
        return rendered

    def _render_any(
        self,
        value: Any,
        vault_chat: str,
        finding_types: set[str],
        state: dict[str, Any],
        *,
        origin: str | None = None,
    ) -> Any:
        if isinstance(value, str):
            return self._render_text(value, vault_chat, finding_types, state, origin=origin)
        if isinstance(value, list):
            return [
                self._render_any(item, vault_chat, finding_types, state, origin=origin)
                for item in value
            ]
        if isinstance(value, dict):
            out: dict[str, Any] = {}
            for key, item in value.items():
                new_key = self._render_text(key, vault_chat, finding_types, state, origin=origin)
                new_value = self._render_any(
                    item, vault_chat, finding_types, state, origin=origin
                )
                if new_key in out:
                    raise RenderError("duplicate JSON key after masking")
                out[new_key] = new_value
            return out
        if value is None or isinstance(value, bool) or _is_int(value) or isinstance(value, float):
            return value
        raise RenderError("unsupported JSON value")

    def _render_arguments(
        self,
        raw: str,
        vault_chat: str,
        finding_types: set[str],
        state: dict[str, Any],
        *,
        origin: str | None = None,
    ) -> str:
        if not isinstance(raw, str):
            raise RenderError("tool arguments must be a JSON string")
        self._precheck_text(raw, finding_types, state)
        try:
            parsed = _strict_json_loads(raw)
        except (ValueError, TypeError, RecursionError, UnicodeDecodeError) as exc:
            raise RenderError("tool arguments are not valid JSON") from exc
        rendered = self._render_any(parsed, vault_chat, finding_types, state, origin=origin)
        try:
            serialized = json.dumps(
                rendered, ensure_ascii=False, separators=(",", ":"), allow_nan=False
            )
        except (TypeError, ValueError, RecursionError) as exc:
            raise RenderError("tool arguments cannot be serialized") from exc
        if _has_surrogate(serialized):
            raise RenderError("tool arguments contain a lone surrogate")
        return serialized

    def _render_message_extra(
        self,
        raw_extra: Mapping[str, Any],
        vault_chat: str,
        finding_types: set[str],
        state: dict[str, Any],
        *,
        origin: str | None = None,
    ) -> dict[str, Any]:
        extra: dict[str, Any] = {}
        for key, value in raw_extra.items():
            if key in ("name", "tool_call_id", "refusal", "reasoning_content"):
                extra[key] = self._render_text(
                    value, vault_chat, finding_types, state, origin=origin
                )
            elif key == "tool_calls":
                calls: list[dict[str, Any]] = []
                for call in value:
                    call_copy: dict[str, Any] = {}
                    if "id" in call:
                        call_copy["id"] = self._render_text(
                            call["id"], vault_chat, finding_types, state, origin=origin
                        )
                    if "type" in call:
                        call_copy["type"] = call["type"]
                    function = call["function"]
                    call_copy["function"] = {
                        "name": self._render_text(
                            function["name"], vault_chat, finding_types, state, origin=origin
                        ),
                        "arguments": self._render_arguments(
                            function["arguments"], vault_chat, finding_types, state,
                            origin=origin,
                        ),
                    }
                    calls.append(call_copy)
                extra["tool_calls"] = calls
            elif key == "function_call":
                extra["function_call"] = {
                    "name": self._render_text(
                        value["name"], vault_chat, finding_types, state, origin=origin
                    ),
                    "arguments": self._render_arguments(
                        value["arguments"], vault_chat, finding_types, state,
                        origin=origin,
                    ),
                }
            else:
                raise RenderError("unsupported message field")
        return extra

    def _render_top_extra(
        self,
        top_extra: Mapping[str, Any],
        vault_chat: str,
        finding_types: set[str],
        state: dict[str, Any],
        *,
        origin: str | None = None,
    ) -> dict[str, Any]:
        rendered: dict[str, Any] = {}
        for key, value in top_extra.items():
            rendered[key] = self._render_any(
                value, vault_chat, finding_types, state, origin=origin
            )
        return rendered

    def _blocked_response(
        self,
        request_id: str,
        principal: str,
        chat_id: str,
        action: str,
        finding_types: set[str],
        provider: ProviderSpec | None,
        matched: int,
        message_count: int,
        started: float,
        reason: str,
        kind: str,
    ) -> tuple[int, dict[str, Any]]:
        self._write_audit(
            request_id, principal, chat_id, action, Lane.BLOCK,
            finding_types, provider, matched, message_count, started,
            "blocked", reason,
        )
        if kind == "vault":
            return _error_response(
                503, "vault_error", "unable to mask request safely", "vault_error"
            )
        if kind == "render":
            return _error_response(
                502, "render_error", "request could not be rendered safely",
                "render_error",
            )
        return _error_response(
            403, "content_blocked", "request blocked by policy", "blocked"
        )

    def process(
        self,
        payload: Mapping[str, Any],
        principal: str,
        *,
        chat_id: str = "default",
        partial: bool = False,
        confirm: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        started = time.perf_counter()
        request_id = uuid.uuid4().hex
        if not isinstance(chat_id, str) or not _CHAT_RE.fullmatch(chat_id):
            return _error_response(400, "invalid_request", "chat id must be a short identifier")
        status, validated = _validate_payload_mapping(payload, self.config)
        if validated is None:
            if status == 413:
                return _error_response(413, "request_too_large", "request is too large")
            return _error_response(400, "invalid_request", "invalid chat completion request")
        messages = validated["messages"]
        top_extra = validated["top_extra"]
        chat = self.chats.get(principal, chat_id)
        vault_chat = self._vault_chat_id(principal, chat_id)
        with chat.lock:
            with self._policy_lock:
                org_generation = self._org_generation
            try:
                marker = self.vault.generation(vault_chat)
            except VaultError as exc:
                return self._blocked_response(
                    request_id, principal, chat_id, "block", set(), None,
                    0, len(messages), started, type(exc).__name__, "vault",
                )
            if chat.vault_marker != marker:
                chat.prefixes = []
                chat.vault_marker = marker
            prefix_entries = chat.match_prefix_entries(messages)
            matched = len(prefix_entries)
            pending_entries = list(prefix_entries)
            request_lane = Lane.CLEAN
            for entry in prefix_entries:
                request_lane = escalate(request_lane, entry.lane)
            prior_lane = request_lane
            finding_types: set[str] = set()
            expected_marker = marker
            vault_used = False

            def refresh_marker() -> None:
                nonlocal expected_marker
                try:
                    current = self.vault.generation(vault_chat)
                except VaultError as exc:
                    raise _ProcessBlock(
                        "block", "vault_integrity_check_failed", "vault"
                    ) from exc
                if expected_marker is None:
                    if current is None:
                        if vault_used:
                            raise _ProcessBlock(
                                "block", "vault_state_changed", "vault"
                            )
                        return
                    expected_marker = current
                    return
                if current != expected_marker:
                    raise _ProcessBlock("block", "vault_state_changed", "vault")

            batch = (
                self.vault.batch()
                if callable(getattr(self.vault, "batch", None))
                else nullcontext()
            )
            try:
                with batch:
                    for message in messages[matched:]:
                        role = str(message["role"])
                        raw_content = message.get("content")
                        raw_extra = {
                            key: value for key, value in message.items()
                            if key not in ("role", "content")
                        }
                        state: dict[str, Any] = {
                            "action": "allow", "lane": Lane.CLEAN,
                        }
                        message_origin = principal if role == "user" else None
                        rendered_content = (
                            self._render_text(
                                raw_content, vault_chat, finding_types, state,
                                origin=message_origin,
                            )
                            if raw_content is not None else None
                        )
                        rendered_extra = (
                            self._render_message_extra(
                                raw_extra, vault_chat, finding_types, state,
                                origin=message_origin,
                            )
                            if raw_extra else {}
                        )
                        vault_used = vault_used or bool(state.get("vault_used"))
                        refresh_marker()
                        message_action = state["action"]
                        message_lane = state["lane"]
                        request_lane = escalate(request_lane, message_lane)
                        digest = message_digest(
                            role,
                            raw_content if isinstance(raw_content, str) else None,
                            raw_extra,
                        )
                        pending_entries.append(
                            PrefixEntry(
                                digest, role, rendered_content, message_action,
                                message_lane, rendered_extra,
                            )
                        )
                    top_state: dict[str, Any] = {
                        "action": "allow", "lane": Lane.CLEAN,
                    }
                    rendered_top = (
                        self._render_top_extra(
                            top_extra, vault_chat, finding_types, top_state
                        )
                        if top_extra else {}
                    )
                    vault_used = vault_used or bool(top_state.get("vault_used"))
                    refresh_marker()
                    if top_state["lane"] != Lane.CLEAN:
                        request_lane = escalate(request_lane, top_state["lane"])
            except _ProcessBlock as blocked:
                return self._blocked_response(
                    request_id, principal, chat_id, blocked.action,
                    finding_types, None, matched, len(messages), started,
                    blocked.reason, blocked.kind,
                )
            except RenderError:
                return self._blocked_response(
                    request_id, principal, chat_id, "block", finding_types,
                    None, matched, len(messages), started,
                    "render_error", "render",
                )
            except VaultError as exc:
                return self._blocked_response(
                    request_id, principal, chat_id, "block", finding_types,
                    None, matched, len(messages), started,
                    type(exc).__name__, "vault",
                )

            estimated_chars = sum(
                len(str(message.get("content") or "")) for message in messages
            ) + len(json.dumps(rendered_top, ensure_ascii=False))
            estimated_input_tokens = max(1, estimated_chars // 4)
            provider = self.config.select_provider(
                chat.provider_name,
                request_lane,
                input_tokens=estimated_input_tokens,
                output_tokens=256,
                expected_turns=1,
            )
            if provider is None:
                return self._blocked_response(
                    request_id, principal, chat_id, "block", finding_types,
                    None, matched, len(messages), started,
                    "no_eligible_provider", "block",
                )

            action_name = {
                Lane.CLEAN: "allow",
                Lane.MASK: "mask",
                Lane.LOCAL: "route_local",
                Lane.BLOCK: "block",
            }[request_lane]
            lane_changed = request_lane != prior_lane
            if (
                self.config.confirm_local
                and request_lane is Lane.LOCAL
                and str(confirm or "").strip().lower() != "local"
            ):
                if not self._write_audit(
                    request_id, principal, chat_id, action_name,
                    Lane.LOCAL, finding_types, provider, matched, len(messages),
                    started, "confirmation_required",
                    "local_confirmation_required",
                    event="confirmation_requested",
                    lane_changed=lane_changed,
                ):
                    return _error_response(
                        503, "audit_unavailable", "audit log write failed"
                    )
                return _error_response(
                    409,
                    "confirmation_required",
                    "This request uses an internal name that stays inside the organisation, so it will be answered by the in-house model. Continue?",
                    "local_confirmation_required",
                )
            if (
                self.config.confirm_local
                and request_lane is Lane.LOCAL
                and str(confirm or "").strip().lower() == "local"
            ):
                if not self._write_audit(
                    request_id, principal, chat_id, action_name,
                    Lane.LOCAL, finding_types, provider, matched, len(messages),
                    started, "confirmed", None,
                    event="user_confirmed",
                    lane_changed=lane_changed,
                ):
                    return _error_response(
                        503, "audit_unavailable", "audit log write failed"
                    )

            api_key: str | None = None
            if provider.api_key_env:
                api_key = os.environ.get(provider.api_key_env)
                if not api_key:
                    self._write_audit(
                        request_id, principal, chat_id, "block", Lane.BLOCK,
                        finding_types, provider, matched, len(messages), started,
                        "blocked", "missing_provider_key",
                    )
                    return _error_response(503, "configuration_error", "provider credentials are not configured")

            rendered_messages = [
                {"role": entry.role, "content": entry.rendered, **entry.extra}
                for entry in pending_entries
            ]
            upstream_payload = dict(rendered_top)
            upstream_payload.update({
                "model": provider.model,
                "messages": rendered_messages,
                "stream": False,
            })
            try:
                serialized_payload = json.dumps(
                    upstream_payload, ensure_ascii=False, sort_keys=True,
                    allow_nan=False,
                )
            except (TypeError, ValueError, RecursionError):
                return self._blocked_response(
                    request_id, principal, chat_id, "block", finding_types,
                    provider, matched, len(messages), started,
                    "outbound_serialize_failed", "render",
                )
            outbound_texts = rendered_outbound_texts(
                rendered_messages, rendered_top
            )
            allowed_local_literals: set[str] = set()
            if request_lane is Lane.LOCAL:
                local_text = "\n".join(outbound_texts)
                for start, end, kind in self.org_lists.find_spans(local_text):
                    if kind != ORG_HOST_TYPE and start < end:
                        allowed_local_literals.add(local_text[start:end])
            egress_error = self._egress_check(
                outbound_texts, vault_chat, serialized=serialized_payload,
                allowed_raw_values=allowed_local_literals,
            )
            if egress_error is not None:
                self._write_audit(
                    request_id, principal, chat_id, "block", Lane.BLOCK,
                    finding_types, provider, matched, len(messages), started,
                    "blocked", egress_error,
                )
                return _error_response(
                    403, "content_blocked", "egress verification failed",
                    egress_error,
                )

            minted_tags = set(self._MINTED_TAG_RE.findall(serialized_payload))
            values_protected = len(minted_tags)
            request_sequence = int(chat.sequence) + 1
            history_digest = str(chat.history_digest)
            try:
                prepared = self.signer.prepare(
                    upstream_payload,
                    chat_id=vault_chat,
                    sequence=request_sequence,
                    lane=request_lane.name,
                    history_digest=history_digest,
                )
                self.signer.verify(
                    prepared,
                    upstream_payload,
                    chat_id=vault_chat,
                    sequence=request_sequence,
                    lane=request_lane.name,
                    history_digest=history_digest,
                )
            except RequestSignatureError:
                self._write_audit(
                    request_id, principal, chat_id, "block", Lane.BLOCK,
                    finding_types, provider, matched, len(messages), started,
                    "blocked", "request_signature_failed",
                    event="blocked", lane_changed=lane_changed,
                )
                return _error_response(
                    403, "content_blocked", "request signature verification failed",
                    "request_signature_failed",
                )
            if not self._write_audit(
                request_id, principal, chat_id, action_name,
                request_lane, finding_types, provider, matched, len(messages),
                started, "forward", None,
                values_protected=values_protected,
                lane_changed=lane_changed,
                request_sequence=prepared.sequence,
                signed=True,
            ):
                return _error_response(503, "audit_unavailable", "audit log write failed")

            try:
                self.signer.verify(
                    prepared,
                    upstream_payload,
                    chat_id=vault_chat,
                    sequence=request_sequence,
                    lane=request_lane.name,
                    history_digest=history_digest,
                )
            except RequestSignatureError:
                self._write_audit(
                    request_id, principal, chat_id, "block", Lane.BLOCK,
                    finding_types, provider, matched, len(messages), started,
                    "blocked", "request_signature_failed",
                    event="blocked", lane_changed=lane_changed,
                )
                return _error_response(
                    403, "content_blocked", "request signature verification failed",
                    "request_signature_failed",
                )
            try:
                upstream = self.provider_post(provider, upstream_payload, api_key)
            except Exception:
                self._write_audit(
                    request_id, principal, chat_id, action_name, request_lane,
                    finding_types, provider, matched, len(messages), started,
                    "upstream_error", "provider_request_failed",
                )
                return _error_response(502, "upstream_error", "provider request failed")
            allowed_tags = minted_tags
            try:
                restored_choices = self._restore_choices(
                    upstream,
                    role="other" if partial else "author",
                    chat_id=vault_chat,
                    allowed_tags=allowed_tags,
                    principal=principal,
                    display_gate=self.config.display_gate,
                )
            except RenderError:
                self._write_audit(
                    request_id, principal, chat_id, action_name, request_lane,
                    finding_types, provider, matched, len(messages), started,
                    "render_error", "inbound_render_failed",
                )
                return _error_response(502, "render_error", "provider response could not be restored safely")
            if restored_choices is None:
                self._write_audit(
                    request_id, principal, chat_id, action_name, request_lane,
                    finding_types, provider, matched, len(messages), started,
                    "upstream_error", "provider_invalid_response",
                )
                return _error_response(502, "upstream_error", "provider returned an invalid response")
            try:
                post_marker = self.vault.generation(vault_chat)
            except VaultError:
                post_marker = None
            with self._policy_lock:
                org_changed = org_generation != self._org_generation
                if (
                    not org_changed
                    and post_marker == expected_marker
                ):
                    chat.store_prefix(pending_entries)
            if post_marker != expected_marker or org_changed:
                chat.prefixes = []
            if post_marker != expected_marker:
                chat.vault_marker = post_marker
            else:
                chat.provider_name = provider.name
                chat.vault_marker = post_marker
                chat.sequence = prepared.sequence
                chat.history_digest = self.signer.next_history(prepared)
            response = {
                "id": f"chatcmpl-{request_id}",
                "object": "chat.completion",
                "created": int(self.clock()),
                "model": provider.model,
                "choices": restored_choices,
                "dgate": {
                    "tenant": self.config.tenant,
                    "lane": request_lane.name,
                    "action": action_name,
                    "values_protected": values_protected,
                    "signed": True,
                    "request_sequence": prepared.sequence,
                },
            }
            if isinstance(upstream.get("usage"), Mapping):
                response["usage"] = dict(upstream["usage"])
            if isinstance(upstream.get("system_fingerprint"), str):
                response["system_fingerprint"] = upstream["system_fingerprint"]
            return 200, response

    def _validate_request(
        self, payload: Mapping[str, Any]
    ) -> tuple[int, list[dict[str, Any]] | None]:
        status, validated = _validate_payload_mapping(payload, self.config)
        if validated is None:
            return status, None
        return 200, validated["messages"]

    def _egress_check(
        self,
        outbound_text: str | Sequence[str],
        vault_chat: str,
        *,
        serialized: str | None = None,
        allowed_raw_values: set[str] | None = None,
    ) -> str | None:
        if isinstance(outbound_text, str):
            texts = [outbound_text]
        else:
            texts = [text for text in outbound_text if isinstance(text, str)]
        if serialized is None:
            serialized = "\n".join(texts)
        raw_blob = serialized + "\n" + "\n".join(texts)
        try:
            if self.vault.leaks_raw(
                vault_chat, raw_blob, allowed_values=allowed_raw_values or ()
            ):
                return "raw_value_leak"
        except VaultError:
            return "vault_check_failed"
        if self.config.rescan_outbound:
            scan_texts = list(texts)
            if len(scan_texts) > 1:
                combined = "".join(scan_texts)
                if combined not in scan_texts:
                    scan_texts.append(combined)
            for text in scan_texts:
                try:
                    with self._inference_lock:
                        result = self.scanner(text)
                except Exception as exc:
                    return "egress_rescan_" + type(exc).__name__
                if not isinstance(result, Mapping) or result.get("error"):
                    return "egress_rescan_error"
                findings, finding_error = _validate_findings(
                    result.get("findings"), text
                )
                if finding_error is not None:
                    return "egress_rescan_invalid_findings"
                if str(result.get("action") or "").strip().lower() != "allow":
                    return "egress_rescan_finding"
                if findings:
                    return "egress_rescan_finding"
        return None

    def _restore_choices(
        self,
        upstream: Mapping[str, Any],
        *,
        role: str,
        chat_id: str,
        allowed_tags: set[str] | None = None,
        principal: str | None = None,
        display_gate: bool = False,
    ) -> list[dict[str, Any]] | None:
        if not isinstance(upstream, Mapping):
            return None
        choices = upstream.get("choices")
        if not isinstance(choices, list) or not choices:
            return None
        budget = RenderBudget(
            self.config.max_restore_chars, self.config.max_restore_tags
        )
        restored: list[dict[str, Any]] = []
        for position, choice in enumerate(choices):
            if not isinstance(choice, Mapping):
                return None
            index = position
            if "index" in choice:
                try:
                    index = _parse_index(choice["index"], name="choice index")
                except ValueError:
                    return None
            message = choice.get("message")
            if not isinstance(message, Mapping):
                return None
            msg = dict(message)
            content = msg.get("content")
            if content is not None and not isinstance(content, str):
                return None
            if isinstance(content, str):
                msg["content"] = render_inbound(
                    content, role=role, chat_id=chat_id, vault=self.vault,
                    budget=budget, allowed_tags=allowed_tags,
                    principal=principal, display_gate=display_gate,
                )
            refusal = msg.get("refusal")
            if refusal is not None:
                if not isinstance(refusal, str):
                    return None
                msg["refusal"] = render_inbound(
                    refusal, role=role, chat_id=chat_id, vault=self.vault,
                    budget=budget, allowed_tags=allowed_tags,
                    principal=principal, display_gate=display_gate,
                )
            if "name" in msg and msg["name"] is not None:
                if not isinstance(msg["name"], str):
                    return None
                msg["name"] = render_inbound(
                    msg["name"], role=role, chat_id=chat_id, vault=self.vault,
                    budget=budget, allowed_tags=allowed_tags,
                    principal=principal, display_gate=display_gate,
                )
            if "reasoning_content" in msg and msg["reasoning_content"] is not None:
                if not isinstance(msg["reasoning_content"], str):
                    return None
                msg["reasoning_content"] = render_inbound(
                    msg["reasoning_content"], role=role, chat_id=chat_id,
                    vault=self.vault, budget=budget, allowed_tags=allowed_tags,
                    principal=principal, display_gate=display_gate,
                )
            tool_calls = msg.get("tool_calls")
            if tool_calls is not None:
                if not isinstance(tool_calls, list):
                    return None
                restored_calls = []
                for tool_call in tool_calls:
                    if not isinstance(tool_call, Mapping):
                        return None
                    tc = dict(tool_call)
                    if "index" in tc:
                        try:
                            tc["index"] = _parse_index(
                                tc["index"], name="tool call index"
                            )
                        except ValueError:
                            return None
                    if "id" in tc:
                        if not isinstance(tc["id"], str):
                            return None
                        tc["id"] = render_inbound(
                            tc["id"], role=role, chat_id=chat_id,
                            vault=self.vault, budget=budget,
                            allowed_tags=allowed_tags,
                            principal=principal, display_gate=display_gate,
                        )
                    if "type" in tc and not isinstance(tc["type"], str):
                        return None
                    function = tc.get("function")
                    if function is not None:
                        if not isinstance(function, Mapping):
                            return None
                        fn = dict(function)
                        if "name" in fn:
                            if not isinstance(fn["name"], str):
                                return None
                            fn["name"] = render_inbound(
                                fn["name"], role=role, chat_id=chat_id,
                                vault=self.vault, budget=budget,
                                allowed_tags=allowed_tags,
                                principal=principal, display_gate=display_gate,
                            )
                        if "arguments" in fn:
                            if not isinstance(fn["arguments"], str):
                                raise RenderError(
                                    "tool arguments must be a string"
                                )
                            fn["arguments"] = render_inbound_json(
                                fn["arguments"], role=role, chat_id=chat_id,
                                vault=self.vault, budget=budget,
                                allowed_tags=allowed_tags,
                                principal=principal, display_gate=display_gate,
                            )
                        tc["function"] = fn
                    restored_calls.append(tc)
                msg["tool_calls"] = restored_calls
            function_call = msg.get("function_call")
            if function_call is not None:
                if not isinstance(function_call, Mapping):
                    return None
                fc = dict(function_call)
                if "name" in fc:
                    if not isinstance(fc["name"], str):
                        return None
                    fc["name"] = render_inbound(
                        fc["name"], role=role, chat_id=chat_id,
                        vault=self.vault, budget=budget,
                        allowed_tags=allowed_tags,
                        principal=principal, display_gate=display_gate,
                    )
                if "arguments" in fc:
                    if not isinstance(fc["arguments"], str):
                        raise RenderError("function arguments must be a string")
                    fc["arguments"] = render_inbound_json(
                        fc["arguments"], role=role, chat_id=chat_id,
                        vault=self.vault, budget=budget,
                        allowed_tags=allowed_tags,
                        principal=principal, display_gate=display_gate,
                    )
                msg["function_call"] = fc
            if (
                content is None
                and not msg.get("tool_calls")
                and not msg.get("function_call")
                and not isinstance(refusal, str)
            ):
                return None
            if _contains_surrogate(msg):
                return None
            out = {key: value for key, value in choice.items() if key != "message"}
            out["index"] = index
            out.setdefault(
                "finish_reason",
                "tool_calls" if msg.get("tool_calls") else (
                    "function_call" if msg.get("function_call") else "stop"
                ),
            )
            out["message"] = msg
            restored.append(out)
        return restored

    def _write_audit(
        self,
        request_id: str,
        principal: str,
        chat_id: str,
        action: str,
        lane: Lane,
        finding_types: set[str],
        provider: ProviderSpec | None,
        matched: int,
        message_count: int,
        started: float,
        status: str,
        error_class: str | None,
        *,
        event: str | None = None,
        values_protected: int = 0,
        lane_changed: bool = False,
        request_sequence: int | None = None,
        signed: bool = False,
    ) -> bool:
        host = provider.host if provider is not None else None
        record = {
            "request_id": request_id,
            "tenant": str(self.config.tenant),
            "principal": str(principal),
            "chat_id": str(chat_id),
            "action": str(action),
            "lane": lane.name,
            "event": str(event or ("routed" if status == "forward" else status)),
            "lane_changed": bool(lane_changed),
            "values_protected": int(values_protected),
            "policy_fp": str(self.policy_fp),
            "request_sequence": request_sequence,
            "signed": bool(signed),
            "finding_types": sorted(finding_types),
            "provider": provider.name if provider is not None else None,
            "model": provider.model if provider is not None else None,
            "host": host,
            "cache_prefix_messages": int(matched),
            "message_count": int(message_count),
            "status": str(status),
            "error_class": error_class,
            "duration_ms": round((time.perf_counter() - started) * 1000, 2),
        }
        return self._audit(record)


class _DeadlineReader:
    """Buffered-reader wrapper enforcing one total per-request deadline."""

    def __init__(self, stream: Any, handler: "_GatewayHandler") -> None:
        self._stream = stream
        self._handler = handler

    def _arm(self) -> None:
        remaining = self._handler._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("request deadline exceeded")
        try:
            self._handler.connection.settimeout(remaining)
        except OSError as exc:
            raise TimeoutError("request deadline exceeded") from exc

    def readline(self, size: int = -1) -> bytes:
        limit = None if size is None or size < 0 else int(size)
        chunks = bytearray()
        while limit is None or len(chunks) < limit:
            self._arm()
            chunk = self._stream.read(1)
            if not chunk:
                break
            chunks.extend(chunk)
            if chunk == b"\n":
                break
        return bytes(chunks)

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            chunks: list[bytes] = []
            while True:
                self._arm()
                reader = getattr(self._stream, "read1", self._stream.read)
                chunk = reader(65536)
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks)
        remaining = int(size)
        chunks = []
        while remaining > 0:
            self._arm()
            reader = getattr(self._stream, "read1", self._stream.read)
            chunk = reader(min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def close(self) -> None:
        self._stream.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


class _GatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    request_deadline = 10.0

    def setup(self) -> None:
        super().setup()
        self._deadline = time.monotonic() + float(self.request_deadline)
        try:
            self.connection.settimeout(float(self.request_deadline))
        except OSError:
            pass
        self._raw_rfile = self.rfile
        self.rfile = _DeadlineReader(self.rfile, self)

    def log_message(self, fmt, *args):
        return

    def _send(self, status: int, payload: Mapping[str, Any]) -> None:
        self.close_connection = True
        try:
            body = json.dumps(payload, sort_keys=True, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, OverflowError, UnicodeEncodeError):
            status = 500
            body = (
                b'{"error":{"message":"unserializable response",'
                b'"type":"internal_error"}}'
            )
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("connection", "close")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def _error(self, status: int, kind: str, message: str, code: str | None = None) -> None:
        self.close_connection = True
        status, payload = _error_response(status, kind, message, code)
        self._send(status, payload)

    def _read_body(self) -> bytes | None:
        if self.headers.get("transfer-encoding") is not None:
            self._error(400, "unsupported_transfer_encoding", "transfer-encoding is not accepted")
            return None
        values = self.headers.get_all("content-length") or []
        if len(values) > 1:
            self._error(400, "invalid_content_length", "duplicate content-length is not accepted")
            return None
        raw = values[0].strip() if values else "0"
        if not re.fullmatch(r"[0-9]+", raw):
            self._error(400, "invalid_content_length", "content-length must be a decimal length")
            return None
        try:
            length = int(raw)
        except (ValueError, OverflowError):
            self._error(400, "invalid_content_length", "content-length is not a valid length")
            return None
        if length > self.server.gateway.config.max_body_bytes:
            self._error(413, "request_too_large", "body too large")
            return None
        if not length:
            return b""
        try:
            body = self.rfile.read(length)
        except (TimeoutError, OSError):
            self.close_connection = True
            return None
        if len(body) != length:
            self._error(400, "invalid_request", "incomplete request body")
            return None
        return body

    def _send_sse(self, response: Mapping[str, Any]) -> None:
        try:
            events = openai_sse_events(response)
            chunks = [
                ("data: " + json.dumps(
                    event, separators=(",", ":"), allow_nan=False
                ) + "\n\n").encode("utf-8")
                for event in events
            ]
            chunks.append(b"data: [DONE]\n\n")
        except (ValueError, TypeError, KeyError, OverflowError, RecursionError,
                UnicodeEncodeError):
            self._error(502, "upstream_error", "provider returned an invalid response")
            return
        self.close_connection = True
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("cache-control", "no-cache")
        self.send_header("connection", "close")
        self.end_headers()
        try:
            for chunk in chunks:
                self.wfile.write(chunk)
            self.wfile.flush()
        except Exception:
            pass

    def do_GET(self) -> None:
        try:
            self._do_get()
        except Exception:
            self._error(500, "internal_error", "internal error")

    def _do_get(self) -> None:
        gateway = self.server.gateway
        if self.path == "/healthz":
            auth_header = self.headers.get("authorization")
            principal = None
            if auth_header is not None:
                principal = gateway.authenticate(auth_header)
                if principal is None:
                    self._error(401, "authentication_error", "a valid bearer token is required")
                    return
            payload: dict[str, Any] = {
                "status": "ok",
                "service": "dgate-gateway",
                "vault": gateway.vault.snapshot(),
                "chats": gateway.chats.snapshot(),
            }
            if principal is not None:
                payload["caches"] = gateway.cache_snapshot()
            self._send(200, payload)
        elif self.path == "/v1/models":
            if gateway.authenticate(self.headers.get("authorization")) is None:
                self._error(401, "authentication_error", "a valid bearer token is required")
                return
            data = []
            for provider in gateway.config.providers:
                data.append({
                    "id": provider.model,
                    "object": "model",
                    "created": 0,
                    "owned_by": provider.name,
                })
            self._send(200, {"object": "list", "data": data})
        else:
            self._send(404, {"error": {"type": "not_found", "message": "no such endpoint"}})

    def do_POST(self) -> None:
        try:
            self._do_post()
        except Exception:
            self._error(500, "internal_error", "internal error")

    def _do_post(self) -> None:
        gateway = self.server.gateway
        if self.path != "/v1/chat/completions":
            self._error(404, "not_found", "no such endpoint")
            return
        principal = gateway.authenticate(self.headers.get("authorization"))
        if principal is None:
            self._error(401, "authentication_error", "a valid bearer token is required")
            return
        chat_id = self.headers.get("x-dgate-chat", "default")
        if not _CHAT_RE.fullmatch(chat_id):
            self._error(400, "invalid_request", "invalid chat id")
            return
        partial = self.headers.get("x-dgate-partial", "").strip().lower() in {"1", "true", "yes"}
        confirm = (
            self.headers.get("x-dgate-confirm")
            or self.headers.get("x-ainxt-confirm")
        )
        body = self._read_body()
        if body is None:
            return
        try:
            payload = _strict_json_loads(body)
        except (ValueError, RecursionError, UnicodeDecodeError, TypeError):
            self._error(400, "invalid_json", "body is not JSON")
            return
        if not isinstance(payload, dict):
            self._error(400, "invalid_request", "body must be a JSON object")
            return
        stream = payload.get("stream") is True
        if stream:
            # Upstream is called non-streaming so tags can be restored fail-closed
            # before emitting SSE chunks to the client.
            payload = {**payload, "stream": False}
        status, result = gateway.process(
            payload, principal, chat_id=chat_id, partial=partial, confirm=confirm
        )
        if status == 200 and stream:
            self._send_sse(result)
        else:
            self._send(status, result)


def make_gateway_server(
    host: str, port: int, gateway: Gateway, *, max_concurrent: int = 64
) -> BoundedThreadingHTTPServer:
    server = BoundedThreadingHTTPServer(
        (host, port), _GatewayHandler, max_concurrent=max_concurrent
    )
    server.gateway = gateway  # type: ignore[attr-defined]
    return server


def load_config(path: str | Path) -> GatewayConfig:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return GatewayConfig.from_mapping(data)


def load_env_file(path: str | Path) -> None:
    """Load simple KEY=VALUE lines into os.environ without overriding shell vars."""
    source = Path(path)
    if not source.exists():
        return
    for line in source.read_text(encoding="utf-8").splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        if text.startswith("export "):
            text = text[7:].strip()
        if "=" not in text:
            continue
        key, value = text.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key:
            os.environ.setdefault(key, value)


def _normalize_upstream_url(raw: str) -> str:
    url = raw.strip().rstrip("/")
    if url.endswith("/chat/completions"):
        url = url[: -len("/chat/completions")]
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise GatewayError("DGATE_UPSTREAM_URL must be an http(s) URL")
    if parsed.username is not None or parsed.password is not None:
        raise GatewayError("DGATE_UPSTREAM_URL must not include credentials")
    return url


def _csv(value: str | None) -> list[str]:
    return [part.strip() for part in str(value or "").split(",") if part.strip()]


def config_from_env(environ: Mapping[str, str] | None = None) -> GatewayConfig:
    """Build a GatewayConfig from environment variables / a .env file."""
    env = os.environ if environ is None else environ

    def upstream_url() -> str:
        raw = (
            env.get("DGATE_UPSTREAM_URL")
            or env.get("DGATE_UPSTREAM_BASE_URL")
            or env.get("OPENAI_BASE_URL")
        )
        if not raw:
            raise GatewayError("DGATE_UPSTREAM_URL is required (or pass --config)")
        return _normalize_upstream_url(raw)

    def upstream_model() -> str:
        raw = (
            env.get("DGATE_UPSTREAM_MODEL")
            or env.get("OPENAI_MODEL")
            or env.get("DGATE_MODEL")
        )
        if not raw:
            raise GatewayError("DGATE_UPSTREAM_MODEL is required")
        return str(raw)

    base = upstream_url()
    model = upstream_model()
    cloud_hosts = set(_csv(env.get("DGATE_ALLOWED_CLOUD_HOSTS")))
    local_hosts = set(_csv(env.get("DGATE_ALLOWED_LOCAL_HOSTS")))
    cloud_host = (urlparse(base).hostname or "").lower()
    if cloud_hosts and cloud_host not in cloud_hosts:
        raise GatewayError("DGATE_UPSTREAM_URL host is not in DGATE_ALLOWED_CLOUD_HOSTS")
    cloud_hosts.add(cloud_host)
    upstream_key = env.get("DGATE_UPSTREAM_API_KEY")
    upstream_provider: dict[str, Any] = {
        "name": env.get("DGATE_UPSTREAM_NAME") or "upstream",
        "base_url": base,
        "model": model,
        "lanes": _csv(env.get("DGATE_UPSTREAM_LANES")) or ["clean", "mask"],
        "input_cost": env.get("DGATE_UPSTREAM_INPUT_COST", "0") or "0",
        "output_cost": env.get("DGATE_UPSTREAM_OUTPUT_COST", "0") or "0",
        "api_key_env": "DGATE_UPSTREAM_API_KEY" if upstream_key else None,
    }
    for source_key, target_key in (
        ("DGATE_UPSTREAM_CACHE_READ_COST", "cache_read_cost"),
        ("DGATE_UPSTREAM_CACHE_WRITE_COST", "cache_write_cost"),
    ):
        if env.get(source_key) is not None:
            upstream_provider[target_key] = env.get(source_key)
    providers: list[dict[str, Any]] = [upstream_provider]
    local_raw = str(env.get("DGATE_LOCAL_URL") or "").strip()
    if local_raw:
        local_base = _normalize_upstream_url(local_raw)
        local_model = str(env.get("DGATE_LOCAL_MODEL") or "").strip()
        if not local_model:
            raise GatewayError("DGATE_LOCAL_MODEL is required when DGATE_LOCAL_URL is set")
        local_host = (urlparse(local_base).hostname or "").lower()
        if local_hosts and local_host not in local_hosts:
            raise GatewayError("DGATE_LOCAL_URL host is not in DGATE_ALLOWED_LOCAL_HOSTS")
        local_hosts.add(local_host)
        local_key = env.get("DGATE_LOCAL_API_KEY")
        local_provider: dict[str, Any] = {
            "name": env.get("DGATE_LOCAL_NAME") or "local",
            "base_url": local_base,
            "model": local_model,
            "lanes": _csv(env.get("DGATE_LOCAL_LANES")) or ["local"],
            "input_cost": env.get("DGATE_LOCAL_INPUT_COST", "0") or "0",
            "output_cost": env.get("DGATE_LOCAL_OUTPUT_COST", "0") or "0",
            "api_key_env": "DGATE_LOCAL_API_KEY" if local_key else None,
        }
        for source_key, target_key in (
            ("DGATE_LOCAL_CACHE_READ_COST", "cache_read_cost"),
            ("DGATE_LOCAL_CACHE_WRITE_COST", "cache_write_cost"),
        ):
            if env.get(source_key) is not None:
                local_provider[target_key] = env.get(source_key)
        providers.append(local_provider)
    tokens: dict[str, str] = {}
    for item in _csv(env.get("DGATE_AUTH_TOKENS")):
        if ":" in item:
            token, principal = item.split(":", 1)
            if token.strip() and principal.strip():
                tokens[token.strip()] = principal.strip()
    if not tokens:
        single = str(env.get("DGATE_AUTH_TOKEN") or "").strip()
        if single:
            tokens[single] = str(env.get("DGATE_PRINCIPAL") or "owner")
    if not tokens:
        raise GatewayError("DGATE_AUTH_TOKEN or DGATE_AUTH_TOKENS is required")
    _env_bool(env.get("DGATE_MOBERT8_BLOCK"), False, "DGATE_MOBERT8_BLOCK")
    _env_bool(env.get("DGATE_CONTEXT_CACHE"), True, "DGATE_CONTEXT_CACHE")
    data = {
        "providers": providers,
        "allowed_cloud_hosts": sorted(cloud_hosts),
        "allowed_local_hosts": sorted(local_hosts),
        "auth_tokens": tokens,
        "org_codenames": _csv(env.get("DGATE_ORG_CODENAMES")),
        "org_customers": _csv(env.get("DGATE_ORG_CUSTOMERS")),
        "org_hosts": _csv(env.get("DGATE_ORG_HOSTS")),
        "org_action": str(env.get("DGATE_ORG_ACTION") or "mask"),
        "confirm_local": _env_bool(
            env.get("DGATE_CONFIRM_LOCAL"), False, "DGATE_CONFIRM_LOCAL"
        ),
        "tenant": str(env.get("DGATE_TENANT") or "default"),
        "display_gate": _env_bool(
            env.get("DGATE_DISPLAY_GATE"), False, "DGATE_DISPLAY_GATE"
        ),
        "cost_aware_stickiness": _env_bool(
            env.get("DGATE_COST_AWARE_STICKINESS"),
            True,
            "DGATE_COST_AWARE_STICKINESS",
        ),
        "profile": str(env.get("DGATE_PROFILE") or "code"),
        "rescan_outbound": _env_bool(
            env.get("DGATE_RESCAN_OUTBOUND"), True, "DGATE_RESCAN_OUTBOUND"
        ),
        "max_body_bytes": env.get("DGATE_MAX_BODY_BYTES", "2097152"),
        "max_text_chars": env.get("DGATE_MAX_TEXT_CHARS", "100000"),
        "max_restore_chars": env.get("DGATE_MAX_RESTORE_CHARS", "262144"),
        "max_restore_tags": env.get("DGATE_MAX_RESTORE_TAGS", "256"),
        "upstream_timeout": env.get("DGATE_UPSTREAM_TIMEOUT", "30"),
        "audit_path": env.get("DGATE_AUDIT_PATH") or "audit/gateway.jsonl",
        "vault_path": env.get("DGATE_VAULT_PATH") or None,
    }
    return GatewayConfig.from_mapping(data)

def _scanner_option_values(config: Mapping[str, Any]) -> dict[str, Any]:
    window = _parse_int(
        config.get("slm_window_tokens", 4096), 4096,
        "slm_window_tokens", minimum=1,
    )
    overlap = _parse_int(
        config.get("slm_overlap_tokens", 2048), 2048,
        "slm_overlap_tokens", minimum=0,
    )
    if overlap >= window:
        raise GatewayError("slm_overlap_tokens must be less than slm_window_tokens")
    cache_max = _parse_int(
        config.get("context_cache_max_entries", 128), 128,
        "context_cache_max_entries", minimum=1,
    )
    cache_ttl = _parse_float(
        config.get("context_cache_ttl", 900.0), 900.0,
        "context_cache_ttl", strictly_positive=True,
    )
    cache_overlap = _parse_int(
        config.get("context_cache_overlap", 512), 512,
        "context_cache_overlap", minimum=128,
    )
    mobert8_block = _parse_bool(
        config.get("mobert8_block"), False, "mobert8_block"
    )
    context_cache = _parse_bool(
        config.get("context_cache"), True, "context_cache"
    )
    return {
        "slm_window_tokens": window,
        "slm_overlap_tokens": overlap,
        "context_cache_max_entries": cache_max,
        "context_cache_ttl": cache_ttl,
        "context_cache_overlap": cache_overlap,
        "mobert8_block": mobert8_block,
        "context_cache": context_cache,
    }


def scanner_options_from_env(environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    env = os.environ if environ is None else environ
    options = _scanner_option_values({
        "slm_window_tokens": env.get("DGATE_SLM_WINDOW_TOKENS"),
        "slm_overlap_tokens": env.get("DGATE_SLM_OVERLAP_TOKENS"),
        "context_cache_max_entries": env.get("DGATE_CONTEXT_CACHE_MAX_ENTRIES"),
        "context_cache_ttl": env.get("DGATE_CONTEXT_CACHE_TTL"),
        "context_cache_overlap": env.get("DGATE_CONTEXT_CACHE_OVERLAP"),
        "mobert8_block": _env_bool(
            env.get("DGATE_MOBERT8_BLOCK"), False, "DGATE_MOBERT8_BLOCK"
        ),
        "context_cache": _env_bool(
            env.get("DGATE_CONTEXT_CACHE"), True, "DGATE_CONTEXT_CACHE"
        ),
    })
    def path_value(key: str) -> str | None:
        raw = env.get(key)
        return str(resolve_repo_path(raw)) if raw else None

    return {
        "gliner_onnx": path_value("DGATE_GLINER_ONNX"),
        "slm_base": path_value("DGATE_SLM_BASE"),
        "slm_adapter": path_value("DGATE_SLM_ADAPTER"),
        "mobert8_run": path_value("DGATE_MOBERT8_RUN"),
        "mobert8_mode": env.get("DGATE_MOBERT8_MODE") or "headtail",
        "mobert8_device": env.get("DGATE_MOBERT8_DEVICE") or "auto",
        "mobert8_block": options["mobert8_block"],
        "costs_yaml": path_value("DGATE_COSTS_YAML"),
        "profile": env.get("DGATE_PROFILE") or "code",
        "slm_window_tokens": options["slm_window_tokens"],
        "slm_overlap_tokens": options["slm_overlap_tokens"],
        "context_cache": options["context_cache"],
        "context_cache_max_entries": options["context_cache_max_entries"],
        "context_cache_ttl": options["context_cache_ttl"],
        "context_cache_overlap": options["context_cache_overlap"],
    }


def build_scanner_from_config(config: Mapping[str, Any]) -> Callable[[str], Mapping[str, Any]]:
    """Build the v5.1 scan callable from explicit model paths (no defaults)."""
    if not isinstance(config, Mapping):
        raise GatewayError("scanner options must be an object")
    options = _scanner_option_values(config)
    from rules.detect import detect
    from serve.app import DetectorSet, scan
    from serve.model_filter import clean_gliner_findings
    from serve.rule_extra import scan_variants
    from serve.rule_filter import filter_rule_findings

    def rules_detector(text: str) -> list[dict]:
        return [
            {"type": f.type, "start": int(f.start), "end": int(f.end),
             "detector": f.detector, "score": float(f.score)}
            for f in filter_rule_findings(text, detect(text)) + scan_variants(text)
        ]

    detectors_kwargs: dict[str, Any] = {"rules": rules_detector}
    gliner_onnx = config.get("gliner_onnx")
    if gliner_onnx:
        gliner_onnx = str(resolve_repo_path(str(gliner_onnx)))
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "_gliner_infer", Path(__file__).with_name("gliner_infer.py")
        )
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        model = module.load(Path(str(gliner_onnx)))
        labels = module.LABELS
        inverse = {label: name for name, label in labels.items()}

        def gliner_detector(text: str) -> list[dict]:
            found = [
                {"type": inverse[e["label"]], "start": int(e["start"]),
                 "end": int(e["end"]), "detector": "gliner:pii_spans",
                 "score": float(e.get("score", 0.0))}
                for e in model.predict_entities(text, list(labels.values()), threshold=0.5)
                if e["label"] in inverse
            ]
            return clean_gliner_findings(text, found)

        detectors_kwargs["gliner"] = gliner_detector
    slm_base = config.get("slm_base")
    slm_adapter = config.get("slm_adapter")
    slm_guard = None
    m1_cache = None
    if slm_base and slm_adapter:
        from serve.slm_adapter import V51SlmGuard

        slm_base = str(resolve_repo_path(str(slm_base)))
        slm_adapter = str(resolve_repo_path(str(slm_adapter)))
        guard = V51SlmGuard(
            base=slm_base,
            adapter=slm_adapter,
            window_tokens=options["slm_window_tokens"],
            overlap_tokens=options["slm_overlap_tokens"],
        )
        slm_guard = guard

        def slm_detector(text: str) -> list[dict]:
            return [
                {"type": f.type, "start": int(f.start), "end": int(f.end),
                 "detector": "slm:slm", "score": float(f.score)}
                for f in guard.scan(text)
            ]

        detectors_kwargs["slm"] = slm_detector
    detectors = DetectorSet(**detectors_kwargs)
    profile = str(config.get("profile", "code"))
    cost_path = config.get("costs_yaml")
    if cost_path:
        cost_path = str(resolve_repo_path(str(cost_path)))
    mobert8_run = config.get("mobert8_run")
    if mobert8_run:
        mobert8_run = str(resolve_repo_path(str(mobert8_run)))
    mobert8_block = options["mobert8_block"]
    context_cache = None
    if options["context_cache"]:
        from policy.decision import as_cost_matrix
        from serve.context_cache import ContextCache
        from serve.fingerprints import artifact_fingerprint, engine_fingerprint

        cost_source = cost_path or (Path(__file__).resolve().parents[1] / "policy" / "costs.yaml")
        costs_sha = as_cost_matrix(cost_source).sha256
        root = Path(__file__).resolve().parents[1]
        rules_revision = artifact_fingerprint([
            root / "rules",
            root / "policy" / "costs.yaml",
            root / "policy" / "policy.yaml",
            root / "serve" / "fusion.py",
            root / "serve" / "cascade.py",
            root / "serve" / "rule_filter.py",
            root / "serve" / "rule_extra.py",
            root / "serve" / "model_filter.py",
        ])
        model_stamps: list[str | Path] = []
        if gliner_onnx:
            model_stamps.append(str(gliner_onnx))
        if slm_base and slm_adapter:
            model_stamps.extend([Path(str(slm_base)) / "config.json", str(slm_adapter)])
        if mobert8_run:
            model_stamps.extend([
                Path(str(mobert8_run)) / "onnx",
                Path(str(mobert8_run)) / "best" / "model.pt",
            ])
        cache_fp = engine_fingerprint(
            detectors=list(detectors_kwargs),
            rules_revision=rules_revision,
            costs_sha=costs_sha,
            profile=profile,
            model_stamps=model_stamps,
        )
        context_cache = ContextCache(
            max_entries=options["context_cache_max_entries"],
            ttl_seconds=options["context_cache_ttl"],
            overlap_chars=options["context_cache_overlap"],
            engine_fingerprint=cache_fp,
        )
    prompt_severity = None
    if mobert8_run:
        from serve.cascade import decide_gate
        from serve.fingerprints import artifact_fingerprint
        from serve.mobert8_adapter import Mobert8Scorer, mobert8_severity
        from serve.window_cache import M1ScoreCache

        scorer = Mobert8Scorer(
            run_dir=str(mobert8_run),
            mode=str(config.get("mobert8_mode", "headtail")),
            device=str(config.get("mobert8_device", "auto")),
        )
        m1_cache = M1ScoreCache(max_entries=128)
        m1_fp = artifact_fingerprint([scorer.run_dir / "onnx", scorer.run_dir / "best/model.pt"])

        def prompt_severity(text: str) -> Mapping[str, float]:
            cached = m1_cache.get(text, m1_fp)
            if cached is None:
                cached = scorer.score(text)
                m1_cache.put(text, m1_fp, cached)
            return mobert8_severity(cached, scorer.thresholds)

    def slm_gate(text: str, fast: list) -> bool:
        from serve.cascade import decide_gate

        return decide_gate(
            text,
            fast,
            profile=profile,
            costs=cost_path,
            m1_severity=prompt_severity,
        ).run_slm

    def scanner(text: str) -> Mapping[str, Any]:
        return scan(
            text,
            profile,
            detectors,
            cost_path,
            prompt_severity=prompt_severity if mobert8_block else None,
            slm_gate=slm_gate if "slm" in detectors_kwargs else None,
            context_cache=context_cache,
        )

    scanner.context_cache = context_cache  # type: ignore[attr-defined]
    scanner.slm_guard = slm_guard  # type: ignore[attr-defined]
    scanner.m1_cache = m1_cache  # type: ignore[attr-defined]
    return scanner


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m serve.gateway")
    parser.add_argument("--config", default=None, help="JSON gateway config (optional; otherwise env/.env)")
    parser.add_argument(
        "--env-file", default=None,
        help="key=value env file (default .env in repository root)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="bind host")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--max-concurrent", type=int, default=None)
    parser.add_argument(
        "--confirm-local",
        action="store_true",
        help="require x-dgate-confirm: local (or x-ainxt-confirm: local) before LOCAL routing",
    )
    parser.add_argument(
        "--display-gate",
        action="store_true",
        help="restore full values only on plain prose lines for the author",
    )
    parser.add_argument(
        "--audit-log",
        default=None,
        help="override audit JSONL path",
    )
    args = parser.parse_args(argv)
    env_path = (
        Path(args.env_file)
        if args.env_file
        else Path(__file__).resolve().parents[1] / ".env"
    )
    load_env_file(env_path)
    max_concurrent = _parse_int(
        args.max_concurrent
        if args.max_concurrent is not None
        else os.environ.get("DGATE_MAX_CONCURRENT"),
        64,
        "DGATE_MAX_CONCURRENT",
        minimum=1,
    )
    if args.config:
        raw = json.loads(Path(args.config).read_text(encoding="utf-8"))
        config = GatewayConfig.from_mapping(raw)
    else:
        raw = scanner_options_from_env()
        config = config_from_env()
    if args.confirm_local:
        config = replace(config, confirm_local=True)
    if args.display_gate:
        config = replace(config, display_gate=True)
    audit_path = args.audit_log or config.audit_path or "audit/gateway.jsonl"
    vault = StableTagVault(path=config.vault_path)
    audit = AuditLog(audit_path)
    gateway = Gateway(config, vault, audit, build_scanner_from_config(raw))
    server = make_gateway_server(
        args.host, args.port, gateway, max_concurrent=max_concurrent
    )
    print(f"dgate gateway listening on {args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
