"""Local model artifact manifest, path resolution and completeness checks."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[1]
# The old 349 MB int8 export collapsed GLiNER span recall; full export is ~1.1 GB.
GLINER_FULL_MIN_BYTES = 1_000_000_000

ARTIFACTS: tuple[dict[str, Any], ...] = (
    {
        "name": "qwen",
        "label": "SLM base Qwen3.5-0.8B",
        "env": "DGATE_SLM_BASE",
        "default": "models/Qwen3.5-0.8B",
        "files": (
            "config.json",
            "tokenizer.json",
            "tokenizer_config.json",
            "model.safetensors.index.json",
            "chat_template.jinja",
        ),
        "globs": ("*.safetensors",),
    },
    {
        "name": "adapter",
        "label": "SLM LoRA adapter",
        "env": "DGATE_SLM_ADAPTER",
        "default": "models/slm-lora",
        "files": ("adapter_config.json", "adapter_model.safetensors"),
    },
    {
        "name": "gliner",
        "label": "GLiNER ONNX",
        "env": "DGATE_GLINER_ONNX",
        "default": "models/gliner/model.onnx",
        "file": True,
        "files": ("gliner_config.json", "tokenizer.json", "tokenizer_config.json"),
    },
    {
        "name": "mobert8",
        "label": "Mobert8 run",
        "env": "DGATE_MOBERT8_RUN",
        "default": "models/mobert8",
        "files": (
            "onnx/export.json",
            "onnx/encoder/config.json",
            "onnx/encoder/model.safetensors",
            "onnx/encoder/tokenizer.json",
            "onnx/encoder/tokenizer_config.json",
            "best/model.pt",
        ),
    },
)
ARTIFACT_BY_NAME = {spec["name"]: spec for spec in ARTIFACTS}


def resolve_repo_path(value: str | Path, root: Path = ROOT) -> Path:
    path = Path(value).expanduser()
    return path if path.is_absolute() else Path(root) / path


def artifact_path(
    name: str,
    env: Mapping[str, str] | None = None,
    *,
    root: Path = ROOT,
) -> Path:
    spec = ARTIFACT_BY_NAME[name]
    values = os.environ if env is None else env
    raw = values.get(spec["env"]) or spec["default"]
    return resolve_repo_path(raw, root)


def missing_parts(name: str, path: Path) -> list[str]:
    spec = ARTIFACT_BY_NAME[name]
    path = Path(path)
    if spec.get("file"):
        if not path.exists():
            return ["missing file"]
        if not path.is_file():
            return ["path is not a file"]
        minimum = GLINER_FULL_MIN_BYTES if name == "gliner" else 0
        if path.stat().st_size < minimum:
            return ["old or truncated export"]
        base = path.parent
    else:
        if not path.exists():
            return ["missing directory"]
        if not path.is_dir():
            return ["path is not a directory"]
        base = path
    missing: list[str] = []
    for rel in spec.get("files", ()):
        item = base / rel
        if not item.is_file() or item.stat().st_size == 0:
            missing.append(rel)
    for pattern in spec.get("globs", ()):
        if not any(
            item.is_file() and item.stat().st_size > 0
            for item in base.glob(pattern)
        ):
            missing.append(pattern)
    return missing


def artifact_complete(
    name: str,
    env: Mapping[str, str] | None = None,
    *,
    root: Path = ROOT,
) -> bool:
    return not missing_parts(name, artifact_path(name, env, root=root))
