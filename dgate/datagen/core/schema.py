"""Row schema for the v5.1 corpus.

Span offsets are Unicode code-point offsets, the same unit as Python slicing:
a span's value is exactly ``text[start:end]``. Only the SHA-256 of a value is
stored. Hash mismatches are reported without the value or its hash.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Action = Literal["allow", "mask", "route_local", "block"]
Severity = Literal["none", "low", "medium", "high", "critical"]
LabelRung = Literal["L0", "L1", "L2", "L3", "L4"]
ValueClass = Literal["reserved_test", "random_valid", "lookalike", "shape_only"]

HASH_RE = r"^[0-9a-f]{64}$"
Sha256 = Annotated[str, Field(pattern=HASH_RE)]


def sha256_hex(data: str | bytes) -> str:
    """Hash UTF-8 text or bytes; the only value representation we keep."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


class _Model(BaseModel):
    # hide_input_in_errors stops Pydantic echoing raw text in error messages.
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class Generator(_Model):
    name: str = Field(min_length=1)
    version: str = Field(min_length=1)
    params: dict[str, Any] = Field(default_factory=dict)


class Span(_Model):
    start: int = Field(ge=0)
    end: int = Field(gt=0)
    type: str = Field(min_length=1)
    value_sha256: Sha256
    validity: str = Field(min_length=1)
    value_class: ValueClass
    action: Action

    @model_validator(mode="after")
    def _ordered(self) -> "Span":
        if self.end <= self.start:
            raise ValueError("span end must exceed start")
        return self


class Label(_Model):
    action: Action
    severity: Severity
    label_rung: LabelRung
    labeler_ids: list[str] = Field(default_factory=list)
    policy_version: str = Field(min_length=1)


class Provenance(_Model):
    teacher_model: str | None
    teacher_revision: str | None
    teacher_licence: str | None
    grandteacher: str | None
    permission_ref: str | None
    decoding: str | None
    prompt_sha256: Annotated[str, Field(pattern=HASH_RE)] | None

    @model_validator(mode="after")
    def _permission(self) -> "Provenance":
        if self.teacher_model and not (self.teacher_licence and self.permission_ref):
            raise ValueError("teacher rows need teacher_licence and permission_ref")
        return self


class Licence(_Model):
    provider: str = Field(min_length=1)
    spdx_id: str = Field(min_length=1)
    commercial_ok: bool
    source_url: str = Field(min_length=1)


class Row(_Model):
    row_id: str = Field(min_length=1)
    corpus_version: str = Field(min_length=1)
    split: str = Field(min_length=1)
    family: str = Field(min_length=1)
    generator: Generator
    template_id: str = Field(min_length=1)
    seed: Sha256
    text: str = Field(min_length=1)
    size_kb: float = Field(gt=0)
    tokens: dict[str, int] = Field(default_factory=dict)
    spans: list[Span] = Field(default_factory=list)
    label: Label
    provenance: Provenance
    licence: Licence
    artefact_sha256: list[Sha256] = Field(default_factory=list)
    text_sha256: Sha256

    @model_validator(mode="after")
    def _consistent(self) -> "Row":
        expected_kb = len(self.text.encode("utf-8")) / 1024
        if abs(self.size_kb - expected_kb) > 0.001:
            raise ValueError("size_kb does not match the UTF-8 length of text")
        if self.text_sha256 != sha256_hex(self.text):
            raise ValueError("text_sha256 does not match text")
        for index, span in enumerate(self.spans):
            if span.end > len(self.text):
                raise ValueError(f"span {index} ends past the text")
            if span.value_sha256 != sha256_hex(self.text[span.start : span.end]):
                raise ValueError(f"span {index} value_sha256 does not match text")
        if any(count < 0 for count in self.tokens.values()):
            raise ValueError("token counts must be non-negative")
        return self


def export_json_schema(path: str | Path | None = None) -> dict[str, Any]:
    """Return Row's JSON Schema and optionally write it as UTF-8 JSON."""
    schema = Row.model_json_schema()
    if path is not None:
        Path(path).write_text(
            json.dumps(schema, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    return schema
