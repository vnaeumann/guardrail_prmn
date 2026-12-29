"""Signed outbound requests and committed-history chain for the gateway.

``PreparedRequest`` binds the masked outbound payload hash, chat, sequence,
lane and committed-history digest with an HMAC. The gateway verifies the
signature immediately before transport and advances the per-chat history
digest only after a successful upstream response. Payload hashes and
signatures stay in memory; raw values never enter this module.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any, Mapping

_HISTORY_ZERO = "0" * 64


class RequestSignatureError(RuntimeError):
    """Outbound request signature/history verification failed."""


def signing_key_from_material(material: str | bytes) -> bytes:
    raw = material.encode("utf-8") if isinstance(material, str) else bytes(material)
    if not raw:
        raise ValueError("signing material must not be empty")
    return hmac.new(raw, b"dgate-request-signing-v1", hashlib.sha256).digest()


def canonical_payload_hash(payload: Mapping[str, Any]) -> str:
    if not isinstance(payload, Mapping):
        raise RequestSignatureError("payload must be a mapping")
    try:
        encoded = json.dumps(
            payload,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise RequestSignatureError("payload cannot be canonicalized") from exc
    return hashlib.sha256(encoded).hexdigest()


def advance_history(previous_digest: str, *, sequence: int, payload_hash: str) -> str:
    if not isinstance(previous_digest, str) or len(previous_digest) != 64:
        raise RequestSignatureError("invalid previous history digest")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise RequestSignatureError("sequence must be a positive integer")
    if not isinstance(payload_hash, str) or len(payload_hash) != 64:
        raise RequestSignatureError("invalid payload hash")
    material = f"{previous_digest}\0{sequence}\0{payload_hash}".encode("ascii")
    return hashlib.sha256(material).hexdigest()


@dataclass(frozen=True)
class PreparedRequest:
    chat_id: str
    sequence: int
    lane: str
    payload_hash: str
    history_digest: str
    signature: str


class RequestSigner:
    def __init__(self, key: bytes) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
            raise ValueError("signing key must be at least 16 bytes")
        self._key = bytes(key)

    def _message(
        self,
        *,
        chat_id: str,
        sequence: int,
        lane: str,
        payload_hash: str,
        history_digest: str,
    ) -> bytes:
        return (
            "dgate-request-v1\0"
            f"{chat_id}\0{sequence}\0{lane}\0{payload_hash}\0{history_digest}"
        ).encode("utf-8")

    def prepare(
        self,
        payload: Mapping[str, Any],
        *,
        chat_id: str,
        sequence: int,
        lane: str,
        history_digest: str,
    ) -> PreparedRequest:
        if not isinstance(chat_id, str) or not chat_id:
            raise RequestSignatureError("chat_id must be a non-empty string")
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
            raise RequestSignatureError("sequence must be a positive integer")
        if not isinstance(lane, str) or not lane:
            raise RequestSignatureError("lane must be a non-empty string")
        if not isinstance(history_digest, str) or len(history_digest) != 64:
            raise RequestSignatureError("invalid history digest")
        payload_hash = canonical_payload_hash(payload)
        message = self._message(
            chat_id=chat_id,
            sequence=sequence,
            lane=lane,
            payload_hash=payload_hash,
            history_digest=history_digest,
        )
        signature = hmac.new(self._key, message, hashlib.sha256).hexdigest()
        return PreparedRequest(
            chat_id=chat_id,
            sequence=sequence,
            lane=lane,
            payload_hash=payload_hash,
            history_digest=history_digest,
            signature=signature,
        )

    def verify(
        self,
        prepared: PreparedRequest,
        payload: Mapping[str, Any],
        *,
        chat_id: str,
        sequence: int,
        lane: str,
        history_digest: str,
    ) -> None:
        if not isinstance(prepared, PreparedRequest):
            raise RequestSignatureError("prepared request type is invalid")
        if (
            prepared.chat_id != chat_id
            or prepared.sequence != sequence
            or prepared.lane != lane
            or prepared.history_digest != history_digest
        ):
            raise RequestSignatureError("request metadata changed after prepare")
        payload_hash = canonical_payload_hash(payload)
        if not hmac.compare_digest(prepared.payload_hash, payload_hash):
            raise RequestSignatureError("payload changed after prepare")
        message = self._message(
            chat_id=chat_id,
            sequence=sequence,
            lane=lane,
            payload_hash=payload_hash,
            history_digest=history_digest,
        )
        expected = hmac.new(self._key, message, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(prepared.signature, expected):
            raise RequestSignatureError("request signature verification failed")

    @staticmethod
    def next_history(prepared: PreparedRequest) -> str:
        return advance_history(
            prepared.history_digest,
            sequence=prepared.sequence,
            payload_hash=prepared.payload_hash,
        )


def initial_history() -> str:
    return _HISTORY_ZERO
