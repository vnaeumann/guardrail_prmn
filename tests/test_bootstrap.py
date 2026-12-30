from __future__ import annotations

import importlib.util
from pathlib import Path

from serve import paths

ROOT = Path(__file__).resolve().parents[1]


def _module():
    spec = importlib.util.spec_from_file_location(
        "_bootstrap", ROOT / "scripts/bootstrap.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def _write_complete_artifacts(root: Path) -> None:
    files = {
        "qwen": {
            "config.json": b"{}",
            "tokenizer.json": b"{}",
            "tokenizer_config.json": b"{}",
            "model.safetensors.index.json": b"{}",
            "chat_template.jinja": b"chat",
            "model.safetensors": b"weights",
        },
        "adapter": {
            "adapter_config.json": b"{}",
            "adapter_model.safetensors": b"weights",
        },
        "gliner": {
            "model.onnx": b"ok",
            "gliner_config.json": b"{}",
            "tokenizer.json": b"{}",
            "tokenizer_config.json": b"{}",
        },
        "mobert8": {
            "onnx/export.json": b"{}",
            "onnx/encoder/config.json": b"{}",
            "onnx/encoder/model.safetensors": b"weights",
            "onnx/encoder/tokenizer.json": b"{}",
            "onnx/encoder/tokenizer_config.json": b"{}",
            "best/model.pt": b"heads",
        },
    }
    for name, entries in files.items():
        base = paths.artifact_path(name, {}, root=root)
        for rel, data in entries.items():
            target = base / rel if not paths.ARTIFACT_BY_NAME[name].get("file") else base.parent / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)


def test_bootstrap_rules_only_and_planned_downloads(tmp_path, monkeypatch):
    mod = _module()
    monkeypatch.setattr(paths, "GLINER_FULL_MIN_BYTES", 2)
    assert mod.main(["--rules-only"]) == 0
    calls = []

    def fake_snapshot(**kwargs):
        calls.append(kwargs)
        return str(kwargs["local_dir"])

    repos = mod.download_models(tmp_path, snapshot_download=fake_snapshot)
    assert repos == [mod.HF_MODEL_REPO, mod.HF_BASE_REPO]
    assert calls[0]["repo_id"] == mod.HF_MODEL_REPO
    assert calls[0]["revision"] == mod.HF_MODEL_REVISION
    assert calls[0]["allow_patterns"] == ["gliner/*", "mobert8/*", "slm-lora/*"]
    assert calls[1]["repo_id"] == mod.HF_BASE_REPO
    assert calls[1]["revision"] == mod.HF_BASE_REVISION
    assert calls[1]["local_dir"] == str(tmp_path / "models/Qwen3.5-0.8B")

    # Second run is idempotent when the complete runtime file set exists.
    _write_complete_artifacts(tmp_path)
    calls.clear()
    assert mod.download_models(tmp_path, snapshot_download=fake_snapshot) == []
    assert calls == []


def test_bootstrap_redownloads_old_quantized_gliner(tmp_path, monkeypatch):
    mod = _module()
    monkeypatch.setattr(paths, "GLINER_FULL_MIN_BYTES", 100)
    _write_complete_artifacts(tmp_path)
    target = paths.artifact_path("gliner", {}, root=tmp_path)
    target.write_bytes(b"x" * 10)
    calls = []

    def fake_snapshot(**kwargs):
        calls.append(kwargs)
        return str(kwargs["local_dir"])

    mod.download_models(tmp_path, snapshot_download=fake_snapshot)
    assert len(calls) == 1
    assert calls[0]["allow_patterns"] == ["gliner/*"]
