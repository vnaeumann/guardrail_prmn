"""Encrypted per-chat vault and stable per-value tags.

Outbound masking maps each distinct value to ``<TYPE_N>`` (sequential per
type inside a chat) so repeated turns send byte-identical provider prefixes
while the author can still restore exact values. Values are stored
AES-256-GCM encrypted with a key from ``DGATE_VAULT_KEY``; the tag, kind and
chat id are bound as AAD and file metadata is authenticated with an HMAC.
No value hashes are written to disk, logs or tags.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import itertools
import json
import math
import os
import re
import secrets
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ModuleNotFoundError as exc:  # pragma: no cover - dependency guard
    raise ImportError(
        "serve.vault requires the 'cryptography' package (pip install cryptography)"
    ) from exc

TAG_RE = re.compile(r"^<([A-Z][A-Z0-9_]*?)_([1-9][0-9]*)>$")
_GATEWAY_TAG_RE = re.compile(r"\\?<([A-Z][A-Z0-9_]*?)_([1-9][0-9]*)\\?>")
_KIND_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,31}$")
_CHAT_RE = re.compile(r"^[A-Za-z0-9_.:@\-]{1,128}$")
_VAULT_VERSION = 2
MAX_VALUE_CHARS = 4096
MAX_ENTRIES_PER_CHAT = 4096
_INSTANCE_COUNTER = itertools.count(1)


class VaultError(RuntimeError):
    """Missing key, corrupt vault, unknown tag or failed decryption."""


class VaultLimitError(VaultError):
    """Vault value/entry budget exceeded."""


def parse_key(raw: str | bytes | None) -> bytes:
    if raw is None:
        raw = os.environ.get("DGATE_VAULT_KEY")
    if raw is None or raw == "":
        raise VaultError("DGATE_VAULT_KEY is required")
    if isinstance(raw, bytes):
        if len(raw) != 32:
            raise VaultError("vault key must be 32 bytes")
        return raw
    text = raw.strip()
    key: bytes | None = None
    if re.fullmatch(r"[0-9a-fA-F]{64}", text):
        key = bytes.fromhex(text)
    else:
        padded = text + "=" * (-len(text) % 4)
        for decoder in (base64.urlsafe_b64decode, base64.b64decode):
            try:
                candidate = decoder(padded.encode("ascii"))
            except (binascii.Error, ValueError, UnicodeEncodeError):
                continue
            if len(candidate) == 32:
                key = candidate
                break
    if key is None or len(key) != 32:
        raise VaultError("vault key must be 32 bytes as hex or base64")
    return key


@dataclass(frozen=True)
class _Entry:
    kind: str
    nonce: bytes
    ciphertext: bytes
    origins: tuple[str, ...] = ()


class _ChatVault:
    def __init__(self, created: float, token: int) -> None:
        self.created = created
        self.last_used = created
        self.token = token
        self.next: dict[str, int] = {}
        self.entries: dict[str, _Entry] = {}
        # In-memory plaintext index for O(1) dedup; never serialized or logged.
        self.index: dict[tuple[str, str], str] = {}


def _finite_nonnegative_number(value) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("invalid number")
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise ValueError("invalid number")
    return number


def _reject_json_constant(value: str):
    raise ValueError("non-finite JSON number")


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


class StableTagVault:
    """Process-local or atomically persisted encrypted chat vault."""

    def __init__(
        self,
        key: str | bytes | None = None,
        *,
        path: str | Path | None = None,
        max_chats: int = 256,
        ttl_seconds: float = 3600.0,
        max_value_chars: int = MAX_VALUE_CHARS,
        max_entries_per_chat: int = MAX_ENTRIES_PER_CHAT,
        clock=time.time,
    ) -> None:
        if max_chats <= 0:
            raise VaultError("max_chats must be positive")
        if max_value_chars <= 0:
            raise VaultError("max_value_chars must be positive")
        if max_entries_per_chat <= 0:
            raise VaultError("max_entries_per_chat must be positive")
        self._key = parse_key(key)
        self._aead = AESGCM(self._key)
        self._meta_key = hmac.new(
            self._key, b"dgate-vault-metadata-v2", hashlib.sha256
        ).digest()
        self._instance_id = next(_INSTANCE_COUNTER)
        self._token_counter = itertools.count(1)
        self.path = Path(path) if path is not None else None
        self.max_chats = int(max_chats)
        self.ttl_seconds = float(ttl_seconds)
        self.max_value_chars = int(max_value_chars)
        self.max_entries_per_chat = int(max_entries_per_chat)
        self._clock = clock
        self._lock = threading.RLock()
        self._chats: OrderedDict[str, _ChatVault] = OrderedDict()
        self._load_error: str | None = None
        self._batch_depth = 0
        self._batch_undo: list[
            tuple[str, str, str, int | None, bool, _ChatVault, _Entry | None]
        ] = []
        self._batch_dirty = False
        if self.path is not None and self.path.exists():
            self._load_locked()

    @staticmethod
    def _validate_chat(chat_id: str) -> str:
        if not isinstance(chat_id, str) or not _CHAT_RE.fullmatch(chat_id):
            raise VaultError("chat_id must be a short opaque identifier")
        return chat_id

    @staticmethod
    def _validate_kind(kind: str) -> str:
        name = str(kind).upper()
        if not _KIND_RE.fullmatch(name):
            raise VaultError("invalid tag type")
        return name

    @staticmethod
    def _validate_origin(origin: str | None) -> str | None:
        if origin is None:
            return None
        if not isinstance(origin, str) or not origin or len(origin) > 128:
            raise VaultError("invalid vault origin")
        if "\0" in origin:
            raise VaultError("invalid vault origin")
        try:
            origin.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise VaultError("invalid vault origin") from exc
        return origin

    @staticmethod
    def _normalize_origins(origins: object) -> tuple[str, ...]:
        if origins is None:
            return ()
        if not isinstance(origins, (list, tuple)):
            raise VaultError("invalid vault origins")
        out: set[str] = set()
        for item in origins:
            if not isinstance(item, str) or not item or len(item) > 128 or "\0" in item:
                raise VaultError("invalid vault origins")
            out.add(item)
        return tuple(sorted(out))

    @classmethod
    def _aad(
        cls,
        chat_id: str,
        tag: str,
        kind: str,
        origins: tuple[str, ...] = (),
    ) -> bytes:
        base = chat_id + "\0" + tag + "\0" + kind
        if origins:
            base += "\0origins\0" + "\0".join(sorted(set(origins)))
        return base.encode("utf-8")

    @staticmethod
    def _reject_surrogate(value: str) -> None:
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise VaultError("vault value contains a lone surrogate") from exc

    def signing_key(self) -> bytes:
        """Derive the outbound-request signing key from the vault key."""
        return hmac.new(
            self._key, b"dgate-request-signing-v1", hashlib.sha256
        ).digest()

    def _require_healthy_locked(self) -> None:
        if self._load_error is not None:
            raise VaultError(self._load_error)

    def _prune_locked(self, now: float) -> None:
        if self.ttl_seconds > 0:
            stale = [
                chat_id for chat_id, chat in self._chats.items()
                if now - chat.last_used > self.ttl_seconds
            ]
            for chat_id in stale:
                self._chats.pop(chat_id, None)
        while len(self._chats) > self.max_chats:
            self._chats.popitem(last=False)

    def _chat_locked(
        self, chat_id: str, *, create: bool = True
    ) -> tuple[_ChatVault | None, bool]:
        now = self._clock()
        chat_id = self._validate_chat(chat_id)
        self._prune_locked(now)
        chat = self._chats.get(chat_id)
        created = False
        if chat is None:
            if not create:
                return None, False
            chat = _ChatVault(now, next(self._token_counter))
            self._chats[chat_id] = chat
            created = True
            self._prune_locked(now)
        chat.last_used = now
        self._chats.move_to_end(chat_id)
        return chat, created

    def generation(self, chat_id: str):
        """Opaque marker for an existing chat vault; changes on eviction."""
        with self._lock:
            self._require_healthy_locked()
            chat, _ = self._chat_locked(chat_id, create=False)
            if chat is None:
                return None
            return (self._instance_id, chat.token)

    @contextmanager
    def batch(self):
        """Defer persistence until the outermost batch exits."""
        with self._lock:
            self._require_healthy_locked()
            self._batch_depth += 1
            outer = self._batch_depth == 1
            if outer:
                self._batch_undo = []
                self._batch_dirty = False
            try:
                yield
            except BaseException:
                self._batch_depth -= 1
                if self._batch_depth == 0:
                    undo = self._batch_undo
                    self._batch_undo = []
                    self._batch_dirty = False
                    self._rollback_locked(undo)
                raise
            else:
                self._batch_depth -= 1
                if self._batch_depth == 0:
                    undo = self._batch_undo
                    dirty = self._batch_dirty
                    self._batch_undo = []
                    self._batch_dirty = False
                    if dirty:
                        try:
                            self._save_locked()
                        except Exception as exc:
                            self._rollback_locked(undo)
                            if isinstance(exc, VaultError):
                                raise
                            raise VaultError("vault persistence failed") from exc

    def _rollback_locked(
        self,
        undo: list[
            tuple[str, str, str, int | None, bool, _ChatVault, _Entry | None]
        ],
    ) -> None:
        for chat_id, tag, kind, previous_next, created, chat, previous_entry in reversed(undo):
            if previous_entry is None:
                chat.entries.pop(tag, None)
                entry = None
                # Rebuild index lazily only for the removed entry.
                for key, value_tag in list(chat.index.items()):
                    if value_tag == tag:
                        entry = key
                        break
                if entry is not None:
                    chat.index.pop(entry, None)
                if previous_next is None:
                    chat.next.pop(kind, None)
                else:
                    chat.next[kind] = previous_next
                if created and not chat.entries and not chat.next:
                    self._chats.pop(chat_id, None)
            else:
                chat.entries[tag] = previous_entry
                if previous_next is not None:
                    chat.next[kind] = previous_next

    def intern(
        self,
        chat_id: str,
        kind: str,
        value: str,
        *,
        origin: str | None = None,
    ) -> str:
        kind = self._validate_kind(kind)
        origin = self._validate_origin(origin)
        if not isinstance(value, str) or not value:
            raise VaultError("vault value must be a non-empty string")
        self._reject_surrogate(value)
        if len(value) > self.max_value_chars:
            raise VaultLimitError("vault value exceeds maximum length")
        with self._lock:
            self._require_healthy_locked()
            chat, created = self._chat_locked(chat_id, create=True)
            assert chat is not None
            index_key = (kind, value)
            existing = chat.index.get(index_key)
            if existing is not None and existing in chat.entries:
                existing_entry = chat.entries[existing]
                if origin is not None and origin not in existing_entry.origins:
                    origins = tuple(sorted(set(existing_entry.origins) | {origin}))
                    nonce = os.urandom(12)
                    ciphertext = self._aead.encrypt(
                        nonce,
                        value.encode("utf-8"),
                        self._aad(chat_id, existing, kind, origins),
                    )
                    chat.entries[existing] = _Entry(
                        kind, nonce, ciphertext, origins
                    )
                    if self._batch_depth > 0:
                        self._batch_undo.append(
                            (chat_id, existing, kind, None, False, chat, existing_entry)
                        )
                        self._batch_dirty = True
                    else:
                        try:
                            self._save_locked()
                        except Exception as exc:
                            chat.entries[existing] = existing_entry
                            if isinstance(exc, VaultError):
                                raise
                            raise VaultError("vault persistence failed") from exc
                return existing
            chat.index.pop(index_key, None)
            if len(chat.entries) >= self.max_entries_per_chat:
                raise VaultLimitError("vault entry limit exceeded")
            number = chat.next.get(kind, 1)
            tag = f"<{kind}_{number}>"
            origins = (origin,) if origin is not None else ()
            nonce = os.urandom(12)
            ciphertext = self._aead.encrypt(
                nonce,
                value.encode("utf-8"),
                self._aad(chat_id, tag, kind, origins),
            )
            previous_next = chat.next.get(kind)
            chat.next[kind] = number + 1
            chat.entries[tag] = _Entry(kind, nonce, ciphertext, origins)
            chat.index[index_key] = tag
            if self._batch_depth > 0:
                self._batch_undo.append(
                    (chat_id, tag, kind, previous_next, created, chat, None)
                )
                self._batch_dirty = True
                return tag
            try:
                self._save_locked()
            except Exception as exc:
                chat.entries.pop(tag, None)
                chat.index.pop(index_key, None)
                if previous_next is None:
                    chat.next.pop(kind, None)
                else:
                    chat.next[kind] = previous_next
                if created and not chat.entries and not chat.next:
                    self._chats.pop(chat_id, None)
                if isinstance(exc, VaultError):
                    raise
                raise VaultError("vault persistence failed") from exc
            return tag

    def _decrypt(self, chat_id: str, tag: str, entry: _Entry) -> str:
        try:
            raw = self._aead.decrypt(
                entry.nonce,
                entry.ciphertext,
                self._aad(chat_id, tag, entry.kind, entry.origins),
            )
        except InvalidTag as exc:
            raise VaultError("vault integrity check failed") from exc
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise VaultError("vault value is not UTF-8") from exc

    def resolve(self, chat_id: str, tag: str) -> tuple[str, str]:
        with self._lock:
            self._require_healthy_locked()
            chat, _ = self._chat_locked(chat_id, create=False)
            if chat is None or tag not in chat.entries:
                raise VaultError("unknown or expired vault tag")
            entry = chat.entries[tag]
            return entry.kind, self._decrypt(chat_id, tag, entry)

    def may_display(
        self,
        chat_id: str,
        tag: str,
        principal: str | None,
        *,
        require_origin: bool = False,
    ) -> bool:
        """Whether ``principal`` may receive the full value for ``tag``."""
        with self._lock:
            self._require_healthy_locked()
            chat, _ = self._chat_locked(chat_id, create=False)
            if chat is None or tag not in chat.entries:
                raise VaultError("unknown or expired vault tag")
            entry = chat.entries[tag]
            if not entry.origins:
                return not require_origin
            return isinstance(principal, str) and principal in entry.origins

    def partial(self, chat_id: str, tag: str) -> str:
        kind, value = self.resolve(chat_id, tag)
        if kind == "EMAIL":
            if "@" in value:
                local, domain = value.rsplit("@", 1)
                if domain:
                    if len(local) >= 2:
                        return local[:1] + "***@" + domain
                    return "***@" + domain
            return f"<{kind}>"
        if kind == "NAME":
            first = next((ch for ch in value if ch.isalpha()), "")
            return (first + "***") if first else f"<{kind}>"
        if kind in {
            "PHONE", "AADHAAR", "VID", "PAN", "GSTIN", "IFSC", "UPI", "CARD",
            "ACCOUNT", "CKYC", "BOID", "UAN", "EPIC", "PASSPORT",
            "DRIVING_LICENCE", "CUSTOMER_ID", "SSN", "NATIONAL_ID", "IP",
        }:
            return "***" + value[-2:] if len(value) >= 4 else f"<{kind}>"
        return f"<{kind}>"

    def leaks_raw(
        self,
        chat_id: str,
        text: str,
        *,
        allowed_values: object = (),
    ) -> bool:
        """True if any decrypted value occurs as a token in ``text``.

        Generated gateway tags are stripped first so short values cannot match
        inside tag names such as ``EMAIL``. ``allowed_values`` lets the LOCAL
        literal-routing path permit explicitly listed org names on-prem while
        still checking all other vault values.
        """
        if not isinstance(text, str):
            return False
        allowed = (
            set(allowed_values)
            if isinstance(allowed_values, (set, frozenset, list, tuple))
            else set()
        )
        cleaned = _GATEWAY_TAG_RE.sub(" ", text)
        with self._lock:
            self._require_healthy_locked()
            chat, _ = self._chat_locked(chat_id, create=False)
            if chat is None:
                return False
            for tag, entry in chat.entries.items():
                value = self._decrypt(chat_id, tag, entry)
                if not value or value in allowed:
                    continue
                pattern = (
                    r"(?<![A-Za-z0-9_])" + re.escape(value) + r"(?![A-Za-z0-9_])"
                )
                try:
                    if re.search(pattern, cleaned):
                        return True
                except re.error:
                    if value in cleaned:
                        return True
            return False

    def delete_chat(self, chat_id: str) -> None:
        with self._lock:
            self._require_healthy_locked()
            key = self._validate_chat(chat_id)
            previous = self._chats.pop(key, None)
            if previous is not None:
                try:
                    self._save_locked()
                except Exception as exc:
                    self._chats[key] = previous
                    if isinstance(exc, VaultError):
                        raise
                    raise VaultError("vault persistence failed") from exc

    def snapshot(self) -> dict:
        with self._lock:
            if self._load_error is not None:
                return {
                    "chats": 0,
                    "entries": 0,
                    "max_chats": self.max_chats,
                    "ttl_seconds": self.ttl_seconds,
                    "persistent": self.path is not None,
                    "integrity": "failed",
                }
            self._prune_locked(self._clock())
            return {
                "chats": len(self._chats),
                "entries": sum(len(chat.entries) for chat in self._chats.values()),
                "max_chats": self.max_chats,
                "ttl_seconds": self.ttl_seconds,
                "persistent": self.path is not None,
                "integrity": "ok",
            }

    def _metadata_mac(self, chats: dict) -> str:
        body = json.dumps(
            {"version": _VAULT_VERSION, "chats": chats},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
        return hmac.new(self._meta_key, body, hashlib.sha256).hexdigest()

    def _mark_unhealthy(self) -> None:
        self._load_error = "vault integrity check failed"
        self._chats = OrderedDict()

    def _load_locked(self) -> None:
        assert self.path is not None
        try:
            payload = json.loads(
                self.path.read_text(encoding="utf-8"),
                parse_constant=_reject_json_constant,
                object_pairs_hook=_reject_duplicate_keys,
            )
        except VaultError:
            raise
        except Exception as exc:
            raise VaultError("vault file is corrupt") from exc
        try:
            if not isinstance(payload, dict):
                raise VaultError("unsupported vault file")
            if payload.get("version") != _VAULT_VERSION:
                raise VaultError("unsupported vault file")
            chats = payload.get("chats")
            raw_mac = payload.get("mac")
            if not isinstance(chats, dict) or not isinstance(raw_mac, str):
                raise VaultError("vault file is corrupt")
            try:
                expected = self._metadata_mac(chats)
            except (TypeError, ValueError) as exc:
                raise VaultError("vault file is corrupt") from exc
            if not hmac.compare_digest(raw_mac, expected):
                self._mark_unhealthy()
                return
            loaded: OrderedDict[str, _ChatVault] = OrderedDict()
            for chat_id, raw in chats.items():
                self._validate_chat(chat_id)
                if not isinstance(raw, dict):
                    raise VaultError("invalid vault chat record")
                try:
                    created = _finite_nonnegative_number(raw.get("created", 0.0))
                    last_used = _finite_nonnegative_number(
                        raw.get("last_used", created)
                    )
                except ValueError as exc:
                    raise VaultError("invalid vault timestamps") from exc
                chat = _ChatVault(created, next(self._token_counter))
                chat.last_used = last_used
                next_map = raw.get("next") or {}
                if not isinstance(next_map, dict):
                    raise VaultError("invalid vault next map")
                for kind, number in next_map.items():
                    clean_kind = self._validate_kind(kind)
                    if (
                        isinstance(number, bool)
                        or not isinstance(number, int)
                        or number < 1
                    ):
                        raise VaultError("invalid vault next counter")
                    if clean_kind in chat.next:
                        raise VaultError("duplicate vault next kind")
                    chat.next[clean_kind] = number
                entries = raw.get("entries") or {}
                if not isinstance(entries, dict):
                    raise VaultError("invalid vault entries")
                for tag, entry in entries.items():
                    if not isinstance(tag, str):
                        raise VaultError("invalid vault tag")
                    tag_match = TAG_RE.fullmatch(tag)
                    if not tag_match:
                        raise VaultError("invalid vault tag")
                    if not isinstance(entry, dict):
                        raise VaultError("invalid vault entry")
                    kind = self._validate_kind(str(entry.get("kind") or ""))
                    if kind != tag_match.group(1):
                        self._mark_unhealthy()
                        return
                    try:
                        nonce = base64.b64decode(
                            str(entry.get("nonce") or ""), validate=True
                        )
                        ct = base64.b64decode(
                            str(entry.get("ciphertext") or ""), validate=True
                        )
                    except (binascii.Error, ValueError) as exc:
                        raise VaultError("invalid vault ciphertext") from exc
                    if len(nonce) != 12 or not ct:
                        raise VaultError("invalid vault ciphertext")
                    origins = self._normalize_origins(entry.get("origins"))
                    chat.entries[tag] = _Entry(kind, nonce, ct, origins)
                max_numbers: dict[str, int] = {}
                for tag, entry in chat.entries.items():
                    match = TAG_RE.fullmatch(tag)
                    assert match is not None
                    number = int(match.group(2))
                    if entry.kind != match.group(1):
                        self._mark_unhealthy()
                        return
                    if number >= chat.next.get(entry.kind, 0):
                        self._mark_unhealthy()
                        return
                    max_numbers[entry.kind] = max(
                        max_numbers.get(entry.kind, 0), number
                    )
                for kind, number in chat.next.items():
                    if number <= max_numbers.get(kind, 0):
                        self._mark_unhealthy()
                        return
                for tag, entry in chat.entries.items():
                    try:
                        plain = self._decrypt(chat_id, tag, entry)
                    except VaultError:
                        self._mark_unhealthy()
                        return
                    if (entry.kind, plain) in chat.index:
                        self._mark_unhealthy()
                        return
                    chat.index[(entry.kind, plain)] = tag
                loaded[chat_id] = chat
            self._chats = loaded
            self._prune_locked(self._clock())
        except VaultError:
            raise
        except Exception as exc:
            raise VaultError("vault file is corrupt") from exc

    def _save_locked(self) -> None:
        if self.path is None:
            return
        self._require_healthy_locked()
        chats = {
            chat_id: {
                "created": chat.created,
                "last_used": chat.last_used,
                "next": dict(sorted(chat.next.items())),
                "entries": {
                    tag: {
                        "kind": entry.kind,
                        "nonce": base64.b64encode(entry.nonce).decode("ascii"),
                        "ciphertext": base64.b64encode(entry.ciphertext).decode("ascii"),
                        **({"origins": list(entry.origins)} if entry.origins else {}),
                    }
                    for tag, entry in sorted(chat.entries.items())
                },
            }
            for chat_id, chat in self._chats.items()
        }
        payload = {
            "version": _VAULT_VERSION,
            "chats": chats,
            "mac": self._metadata_mac(chats),
        }
        serialized = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
        parent = self.path.parent
        parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        tmp: Path | None = None
        fd: int | None = None
        for _ in range(16):
            candidate = parent / (
                f".{self.path.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
            )
            try:
                fd = os.open(candidate, flags, 0o600)
                tmp = candidate
                break
            except FileExistsError:
                continue
        if fd is None or tmp is None:
            raise VaultError("vault temp file creation failed")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(serialized)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
            try:
                dir_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
