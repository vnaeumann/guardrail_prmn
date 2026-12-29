"""Per-chat state: sticky route selection and approved message-prefix cache.

The prefix cache stores only a SHA-256 digest of each incoming message and the
rendered content that was sent upstream. It never stores raw PII values for
masked messages and no hash is written to logs or disk. Any edit, missing entry
or config/model fingerprint change forces a full rescan from that message.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .lanes import Lane


def message_digest(role: str, content: str | None, extra: Mapping[str, Any] | None = None) -> str:
    payload = json.dumps(
        {"role": str(role), "content": content if isinstance(content, str) else None,
         "extra": dict(extra or {})},
        sort_keys=True, ensure_ascii=True, separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class PrefixEntry:
    digest: str
    role: str
    rendered: str | None
    action: str
    lane: Lane
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class ChatState:
    principal: str
    chat_id: str
    created: float
    last_used: float
    provider_name: str | None = None
    vault_marker: Any = None
    # Signed-request sequence and committed-history digest; advanced only after
    # a successful upstream response.
    sequence: int = 0
    history_digest: str = "0" * 64
    # Branching approved-prefix cache: clients interleave title/compaction calls
    # with main conversation calls that have different system prompts, so one
    # linear prefix would evict the other chain on every turn.
    prefixes: list[list[PrefixEntry]] = field(default_factory=list)
    lock: threading.RLock = field(default_factory=threading.RLock)

    @property
    def prefix(self) -> list[PrefixEntry]:
        return self.prefixes[0] if self.prefixes else []

    def match_prefix_entries(self, messages: Sequence[Mapping[str, Any]]) -> list[PrefixEntry]:
        """Longest unchanged approved prefix across retained branches."""
        best: list[PrefixEntry] = []
        for branch in self.prefixes:
            matched: list[PrefixEntry] = []
            for entry, message in zip(branch, messages):
                role = str(message.get("role") or "")
                content = message.get("content")
                if content is not None and not isinstance(content, str):
                    break
                extra = {k: v for k, v in message.items() if k not in ("role", "content")}
                if entry.role != role or entry.digest != message_digest(role, content, extra):
                    break
                matched.append(entry)
            if len(matched) > len(best):
                best = matched
        return best

    def match_prefix(self, messages: Sequence[Mapping[str, Any]]) -> int:
        """Length of the longest unchanged approved prefix."""
        return len(self.match_prefix_entries(messages))

    def store_prefix(self, entries: list[PrefixEntry], *, max_branches: int = 8) -> None:
        if not entries:
            return
        head = entries[0].digest
        kept = [branch for branch in self.prefixes if not (branch and branch[0].digest == head)]
        kept.insert(0, list(entries))
        self.prefixes = kept[:max_branches]

    def append_prefix(
        self,
        role: str,
        content: str | None,
        rendered: str | None,
        action: str,
        lane: Lane,
        extra: Mapping[str, Any] | None = None,
    ) -> None:
        if not self.prefixes:
            self.prefixes = [[]]
        self.prefixes[0].append(
            PrefixEntry(message_digest(role, content, extra), role, rendered, action, lane, dict(extra or {}))
        )


class ChatStore:
    """Bounded TTL/LRU store of chat sessions keyed by (principal, chat_id)."""

    def __init__(
        self,
        *,
        max_chats: int = 512,
        ttl_seconds: float = 1800.0,
        clock=time.time,
    ) -> None:
        if max_chats <= 0:
            raise ValueError("max_chats must be positive")
        self.max_chats = int(max_chats)
        self.ttl_seconds = float(ttl_seconds)
        self._clock = clock
        self._lock = threading.Lock()
        self._chats: OrderedDict[tuple[str, str], ChatState] = OrderedDict()

    def _prune_locked(self, now: float) -> None:
        if self.ttl_seconds <= 0:
            return
        stale = [
            key for key, chat in self._chats.items()
            if now - chat.last_used > self.ttl_seconds
        ]
        for key in stale:
            self._chats.pop(key, None)
        while len(self._chats) > self.max_chats:
            self._chats.popitem(last=False)

    def get(self, principal: str, chat_id: str) -> ChatState:
        now = self._clock()
        key = (str(principal), str(chat_id))
        with self._lock:
            self._prune_locked(now)
            chat = self._chats.get(key)
            if chat is None:
                chat = ChatState(key[0], key[1], now, now)
                self._chats[key] = chat
            chat.last_used = now
            self._chats.move_to_end(key)
            return chat

    def delete(self, principal: str, chat_id: str) -> None:
        with self._lock:
            self._chats.pop((str(principal), str(chat_id)), None)

    def clear_prefixes(self) -> None:
        """Invalidate approved rendered prefixes after an admin policy update."""
        with self._lock:
            for chat in self._chats.values():
                chat.prefixes = []

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            self._prune_locked(self._clock())
            return {
                "chats": len(self._chats),
                "max_chats": self.max_chats,
                "ttl_seconds": self.ttl_seconds,
                "cached_messages": sum(
                    sum(len(branch) for branch in chat.prefixes)
                    for chat in self._chats.values()
                ),
            }
