"""Generator registry.

A generator is a function ``(rng, params) -> dict`` returning ``text``,
``template_id``, ``spans`` and optionally ``family``, ``tokens``, ``label``,
``provenance`` and ``artefact_sha256``. Spans carry the raw ``value``; the
builder hashes it and never stores it.
"""

from __future__ import annotations

import inspect
from dataclasses import dataclass
from typing import Any, Callable

from pydantic import BaseModel


@dataclass(frozen=True)
class GeneratorSpec:
    name: str
    version: str
    params_model: type[BaseModel]
    func: Callable[..., dict[str, Any]]

    @property
    def code_path(self) -> str:
        return inspect.getsourcefile(self.func) or "unknown"


_REGISTRY: dict[str, GeneratorSpec] = {}


def generator(
    name: str, version: str, params_model: type[BaseModel]
) -> Callable[[Callable[..., dict[str, Any]]], Callable[..., dict[str, Any]]]:
    """Register a generator; duplicate names are rejected immediately."""
    if not name or not version:
        raise ValueError("generator name and version must be non-empty")
    if not (isinstance(params_model, type) and issubclass(params_model, BaseModel)):
        raise TypeError("params_model must be a pydantic BaseModel subclass")
    if name in _REGISTRY:
        raise ValueError(f"generator {name!r} is already registered")

    def register(func: Callable[..., dict[str, Any]]) -> Callable[..., dict[str, Any]]:
        if name in _REGISTRY:
            raise ValueError(f"generator {name!r} is already registered")
        _REGISTRY[name] = GeneratorSpec(name, version, params_model, func)
        return func

    return register


def get_generator(name: str) -> GeneratorSpec:
    try:
        return _REGISTRY[name]
    except KeyError:
        known = ", ".join(sorted(_REGISTRY)) or "none"
        raise ValueError(f"unknown generator {name!r}; known: {known}") from None


def list_generators() -> list[dict[str, Any]]:
    """Serialisable inventory: name, version, parameter schema and code path."""
    return [
        {
            "name": spec.name,
            "version": spec.version,
            "parameters": spec.params_model.model_json_schema(),
            "code_path": spec.code_path,
        }
        for spec in sorted(_REGISTRY.values(), key=lambda spec: spec.name)
    ]
