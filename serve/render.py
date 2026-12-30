"""Outbound stable-tag rendering and inbound author/partial restoration."""
from __future__ import annotations

import json
import re
import unicodedata
from contextlib import nullcontext
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Iterable, Mapping, Sequence

from .display_gate import iter_line_prose
from .fusion import MASKABLE, cover
from .vault import VaultError

ORG_TYPE = "ORG"
# Some models escape angle brackets in Markdown (``\\<EMAIL_1\\>``); restore
# those too so an escaped tag does not leak back to the developer.
_RESTORE_TAG_RE = re.compile(r"\\?<([A-Z][A-Z0-9_]*?)_([1-9][0-9]*)\\?>")
_SUPPORTED_KINDS = MASKABLE | {ORG_TYPE}

DEFAULT_MAX_RESTORE_CHARS = 262_144
DEFAULT_MAX_RESTORE_TAGS = 256
MAX_TAGS_PER_TEXT = 256


class RenderError(RuntimeError):
    """Unknown gateway tag or invalid render request."""


@dataclass
class RenderBudget:
    """Shared response budget across content, refusal and tool arguments."""

    max_chars: int = DEFAULT_MAX_RESTORE_CHARS
    max_tags: int = DEFAULT_MAX_RESTORE_TAGS
    chars: int = 0
    tags: int = 0

    def __post_init__(self) -> None:
        if (
            isinstance(self.max_chars, bool)
            or not isinstance(self.max_chars, int)
            or self.max_chars < 1
            or isinstance(self.max_tags, bool)
            or not isinstance(self.max_tags, int)
            or self.max_tags < 0
        ):
            raise RenderError("invalid render budget")

    def consume(self, chars: int, tags: int = 0) -> None:
        if chars < 0 or tags < 0:
            raise RenderError("invalid render budget use")
        if self.chars + chars > self.max_chars or self.tags + tags > self.max_tags:
            raise RenderError("render budget exceeded")
        self.chars += chars
        self.tags += tags


def _has_surrogate(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def _require_text(text: Any, what: str = "text") -> str:
    if not isinstance(text, str):
        raise RenderError(f"{what} must be a string")
    if _has_surrogate(text):
        raise RenderError(f"{what} contains a lone surrogate")
    return text


def _reject_constant(value: str) -> Any:
    raise ValueError("non-finite JSON number")


def _no_duplicate_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _strict_json_loads(raw: str) -> Any:
    try:
        return json.loads(
            raw,
            parse_constant=_reject_constant,
            object_pairs_hook=_no_duplicate_object,
        )
    except (ValueError, TypeError, RecursionError, UnicodeDecodeError) as exc:
        raise RenderError("arguments are not valid JSON") from exc


def _is_word_char(char: str) -> bool:
    return bool(char) and (char.isalnum() or char == "_")


def _normalize_match_text(text: str) -> tuple[str, list[tuple[int, int]]]:
    """Fold case/NFKC, drop format controls and separators, keep offset map."""
    chars: list[str] = []
    origins: list[tuple[int, int]] = []
    for index, char in enumerate(text):
        if unicodedata.category(char) == "Cf":
            continue
        expanded = unicodedata.normalize("NFKC", char).casefold()
        for item in expanded:
            if item.isalnum():
                chars.append(item)
                origins.append((index, index + 1))
    return "".join(chars), origins


@lru_cache(maxsize=8192)
def _normalized_codename(name: str) -> str:
    normalized, _ = _normalize_match_text(name)
    return normalized


@lru_cache(maxsize=128)
def _org_pattern(terms: tuple[str, ...]) -> re.Pattern[str] | None:
    needles: list[tuple[int, str]] = []
    for raw in terms:
        name = _normalized_codename(raw)
        if name:
            needles.append((len(name), name))
    needles = sorted(set(needles), key=lambda item: (-item[0], item[1]))
    if not needles:
        return None
    return re.compile("|".join(re.escape(name) for _, name in needles))


def find_org_spans(text: str, codenames: Iterable[str]) -> list[tuple[int, int, str]]:
    """Case-insensitive codename matches tolerant of Unicode controls/separators.

    The normalized matcher is cached per term tuple so repeated gateway scans
    and large admin org lists do not rebuild the regex or re-normalize terms on
    every text field.
    """
    if not isinstance(text, str):
        return []
    terms = tuple(str(raw).strip() for raw in codenames)
    pattern = _org_pattern(terms)
    if pattern is None:
        return []
    normalized, origins = _normalize_match_text(text)
    spans: list[tuple[int, int, str]] = []
    for match in pattern.finditer(normalized):
        if match.start() >= len(origins) or match.end() <= match.start():
            continue
        start = origins[match.start()][0]
        end = origins[match.end() - 1][1]
        if start > 0 and _is_word_char(text[start - 1]):
            continue
        if end < len(text) and _is_word_char(text[end]):
            continue
        spans.append((start, end, ORG_TYPE))
    return spans


def _label(text: str, typed: Sequence[Mapping[str, Any]], start: int, end: int) -> str:
    maskable = [
        finding
        for finding in typed
        if str(finding["type"]).upper() in MASKABLE
    ]
    for finding in maskable:
        if finding["start"] <= start and finding["end"] >= end:
            return str(finding["type"]).upper()
    for finding in maskable:
        if max(finding["start"], start) < min(finding["end"], end):
            return str(finding["type"]).upper()
    return "PII"


def render_outbound(
    text: str,
    findings: Sequence[Mapping[str, Any]],
    vault: Any,
    chat_id: str,
    *,
    extra_spans: Sequence[tuple[int, int, str]] = (),
    origin: str | None = None,
) -> tuple[str, list[dict[str, Any]]]:
    """Replace maskable spans with stable per-value ``<TYPE_N>`` tags.

    ``findings`` is the v5.1 fused finding list; ``cover`` produces the same
    merged mask intervals as the core contract. ``extra_spans`` carries
    gateway-only masks such as org codenames.
    """
    _require_text(text)
    typed, spans = cover(text, findings)
    intervals: list[tuple[int, int, str]] = []
    for start, end in spans:
        kind = _label(text, typed, start, end)
        if kind in _SUPPORTED_KINDS:
            intervals.append((start, end, kind))
    for start, end, kind in extra_spans:
        if (
            isinstance(start, bool) or isinstance(end, bool)
            or not isinstance(start, int) or not isinstance(end, int)
            or not (0 <= start < end <= len(text))
        ):
            raise RenderError("invalid extra span")
        label = str(kind).upper()
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,31}", label):
            raise RenderError("invalid extra span type")
        intervals.append((start, end, label))
    intervals.sort(key=lambda item: (item[0], -item[1]))
    merged: list[tuple[int, int, str]] = []
    for start, end, kind in intervals:
        if merged and start < merged[-1][1]:
            prev_start, prev_end, prev_kind = merged[-1]
            if prev_kind == ORG_TYPE and kind != ORG_TYPE:
                prev_kind = kind
            merged[-1] = (prev_start, max(prev_end, end), prev_kind)
        else:
            merged.append((start, end, kind))
    if len(merged) > MAX_TAGS_PER_TEXT:
        raise RenderError("too many mask spans")
    parts: list[str] = []
    cursor = 0
    rendered_spans: list[dict[str, Any]] = []
    batch = vault.batch() if callable(getattr(vault, "batch", None)) else nullcontext()
    with batch:
        for start, end, kind in merged:
            if start < cursor:
                continue
            value = text[start:end]
            if _has_surrogate(value):
                raise RenderError("masked value contains a lone surrogate")
            if origin is not None:
                try:
                    tag = vault.intern(chat_id, kind, value, origin=origin)
                except TypeError:
                    tag = vault.intern(chat_id, kind, value)
            else:
                tag = vault.intern(chat_id, kind, value)
            parts.append(text[cursor:start])
            parts.append(tag)
            rendered_spans.append({"type": kind, "start": start, "end": end})
            cursor = end
    parts.append(text[cursor:])
    return "".join(parts), rendered_spans


_LITERAL_TAG_SENTINEL_RE = re.compile(r"#DGATE_LITERAL#([0-9a-f]{1,512})#")


def escape_literal_tags(text: str) -> str:
    """Neutralize client-supplied gateway-tag-shaped text before egress."""
    if not isinstance(text, str) or "<" not in text:
        return text

    def replace(match: re.Match[str]) -> str:
        encoded = match.group(0).encode("utf-8").hex()
        return f"#DGATE_LITERAL#{encoded}#"

    return _RESTORE_TAG_RE.sub(replace, text)


def unescape_literal_tags(text: str) -> str:
    if not isinstance(text, str) or "#DGATE_LITERAL#" not in text:
        return text

    def replace(match: re.Match[str]) -> str:
        try:
            raw = bytes.fromhex(match.group(1)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return match.group(0)
        if _has_surrogate(raw) or not _RESTORE_TAG_RE.fullmatch(raw):
            return match.group(0)
        return raw

    return _LITERAL_TAG_SENTINEL_RE.sub(replace, text)


def _restore_match(
    match: re.Match[str],
    *,
    role: str,
    chat_id: str,
    vault: Any,
    allowed_tags: set[str] | None = None,
    principal: str | None = None,
    display_gate: bool = False,
) -> str:
    tag = f"<{match.group(1)}_{match.group(2)}>"
    if allowed_tags is not None and tag not in allowed_tags:
        raise RenderError("gateway tag was not minted for this outbound turn")
    try:
        if role == "author":
            if display_gate and hasattr(vault, "may_display"):
                if not vault.may_display(
                    chat_id, tag, principal, require_origin=True
                ):
                    return vault.partial(chat_id, tag)
            _, value = vault.resolve(chat_id, tag)
            return value
        return vault.partial(chat_id, tag)
    except VaultError as exc:
        raise RenderError("unknown gateway tag in response") from exc


def _restore_segment(
    text: str,
    *,
    role: str,
    chat_id: str,
    vault: Any,
    budget: RenderBudget,
    allowed_tags: set[str] | None,
    principal: str | None,
    display_gate: bool,
) -> str:
    parts: list[str] = []
    pos = 0
    for match in _RESTORE_TAG_RE.finditer(text):
        literal = unescape_literal_tags(text[pos:match.start()])
        budget.consume(len(literal), 0)
        value = unescape_literal_tags(
            _restore_match(
                match, role=role, chat_id=chat_id, vault=vault,
                allowed_tags=allowed_tags, principal=principal,
                display_gate=display_gate,
            )
        )
        if _has_surrogate(value):
            raise RenderError("restored value contains a lone surrogate")
        budget.consume(len(value), 1)
        parts.append(literal)
        parts.append(value)
        pos = match.end()
    tail = unescape_literal_tags(text[pos:])
    budget.consume(len(tail), 0)
    parts.append(tail)
    return "".join(parts)


def _restore_text(
    text: str,
    *,
    role: str,
    chat_id: str,
    vault: Any,
    budget: RenderBudget,
    allowed_tags: set[str] | None = None,
    principal: str | None = None,
    display_gate: bool = False,
) -> str:
    if not display_gate or role != "author":
        return _restore_segment(
            text, role=role, chat_id=chat_id, vault=vault, budget=budget,
            allowed_tags=allowed_tags, principal=principal,
            display_gate=display_gate,
        )
    parts: list[str] = []
    for line, prose in iter_line_prose(text):
        line_role = "author" if prose else "other"
        parts.append(
            _restore_segment(
                line, role=line_role, chat_id=chat_id, vault=vault,
                budget=budget, allowed_tags=allowed_tags, principal=principal,
                display_gate=display_gate,
            )
        )
    if not text:
        return ""
    return "".join(parts)


def render_inbound(
    text: str,
    *,
    role: str,
    chat_id: str,
    vault: Any,
    budget: RenderBudget | None = None,
    allowed_tags: set[str] | None = None,
    principal: str | None = None,
    display_gate: bool = False,
) -> str:
    """Restore gateway tags for the author, or conservative partials for others."""
    if role not in ("author", "other"):
        raise RenderError("role must be 'author' or 'other'")
    _require_text(text, "response content")
    if budget is None:
        budget = RenderBudget()
    return _restore_text(
        text, role=role, chat_id=chat_id, vault=vault, budget=budget,
        allowed_tags=allowed_tags, principal=principal,
        display_gate=display_gate,
    )


def render_inbound_json(
    raw: str,
    *,
    role: str,
    chat_id: str,
    vault: Any,
    budget: RenderBudget | None = None,
    allowed_tags: set[str] | None = None,
    principal: str | None = None,
    display_gate: bool = False,
) -> str:
    """Restore tags inside JSON string leaves and re-serialize valid JSON."""
    if role not in ("author", "other"):
        raise RenderError("role must be 'author' or 'other'")
    _require_text(raw, "tool arguments")
    if budget is None:
        budget = RenderBudget()
    parsed = _strict_json_loads(raw)
    reserved_chars = len(raw)

    def restore_leaf(value: str) -> str:
        nonlocal reserved_chars
        parts: list[str] = []
        pos = 0
        leaf_role = "other" if display_gate else role
        for match in _RESTORE_TAG_RE.finditer(value):
            literal = unescape_literal_tags(value[pos:match.start()])
            replacement = unescape_literal_tags(
                _restore_match(
                    match, role=leaf_role, chat_id=chat_id, vault=vault,
                    allowed_tags=allowed_tags, principal=principal,
                    display_gate=display_gate,
                )
            )
            if _has_surrogate(replacement):
                raise RenderError("restored value contains a lone surrogate")
            budget.consume(0, 1)
            extra = len(literal) + len(replacement) - len(unescape_literal_tags(match.group(0)))
            reserved_chars += max(extra, 0)
            if budget.chars + reserved_chars > budget.max_chars:
                raise RenderError("render budget exceeded")
            parts.append(literal)
            parts.append(replacement)
            pos = match.end()
        tail = unescape_literal_tags(value[pos:])
        reserved_chars += len(tail)
        if budget.chars + reserved_chars > budget.max_chars:
            raise RenderError("render budget exceeded")
        parts.append(tail)
        return "".join(parts)

    def walk(value: Any) -> Any:
        if isinstance(value, str):
            if _has_surrogate(value):
                raise RenderError("arguments contain a lone surrogate")
            return restore_leaf(value)
        if isinstance(value, list):
            return [walk(item) for item in value]
        if isinstance(value, dict):
            out: dict[str, Any] = {}
            for key, item in value.items():
                new_key = walk(key)
                if new_key in out:
                    raise RenderError("duplicate key after restoring tool arguments")
                out[new_key] = walk(item)
            return out
        return value

    restored = walk(parsed)
    try:
        serialized = json.dumps(
            restored, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        )
    except (TypeError, ValueError, RecursionError) as exc:
        raise RenderError("restored tool arguments cannot be serialized") from exc
    if _has_surrogate(serialized):
        raise RenderError("restored tool arguments contain a lone surrogate")
    budget.consume(len(serialized), 0)
    return serialized
