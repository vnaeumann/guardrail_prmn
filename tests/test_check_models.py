from __future__ import annotations

import importlib.util
from pathlib import Path

from serve import paths

ROOT = Path(__file__).resolve().parents[1]


def _module():
    spec = importlib.util.spec_from_file_location(
        "_check_models", ROOT / "scripts/check_models.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def _write_artifact(base: Path, files: dict[str, bytes]) -> None:
    for rel, data in files.items():
        target = base / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def test_check_models_reports_missing_and_present_without_failing(tmp_path, monkeypatch):
    mod = _module()
    monkeypatch.setattr(paths, "GLINER_FULL_MIN_BYTES", 2)
    base = tmp_path / "qwen"
    _write_artifact(base, {
        "config.json": b"{}",
        "tokenizer.json": b"{}",
        "tokenizer_config.json": b"{}",
        "model.safetensors.index.json": b"{}",
        "chat_template.jinja": b"chat",
        "model.safetensors": b"weights",
    })
    adapter = tmp_path / "lora"
    _write_artifact(adapter, {
        "adapter_config.json": b"{}",
        "adapter_model.safetensors": b"ok",
    })
    gliner_dir = tmp_path / "gliner"
    _write_artifact(gliner_dir, {
        "model.onnx": b"ok",
        "gliner_config.json": b"{}",
        "tokenizer.json": b"{}",
        "tokenizer_config.json": b"{}",
    })
    m1 = tmp_path / "m1"
    _write_artifact(m1, {
        "onnx/export.json": b"{}",
        "onnx/encoder/config.json": b"{}",
        "onnx/encoder/model.safetensors": b"weights",
        "onnx/encoder/tokenizer.json": b"{}",
        "onnx/encoder/tokenizer_config.json": b"{}",
        "best/model.pt": b"ok",
    })
    env = {
        "DGATE_SLM_BASE": str(base),
        "DGATE_SLM_ADAPTER": str(adapter),
        "DGATE_GLINER_ONNX": str(gliner_dir / "model.onnx"),
        "DGATE_MOBERT8_RUN": str(m1),
    }
    assert all(ok for _, _, ok, _ in mod.check(env))
    assert mod.main(["--rules-only"]) == 0

    empty = {**env, "DGATE_SLM_BASE": str(tmp_path / "absent")}
    rows = mod.check(empty)
    assert any(not ok and label.startswith("SLM base") for label, _, ok, _ in rows)
    assert mod.main(["--rules-only"]) == 0

    monkeypatch.setattr(paths, "GLINER_FULL_MIN_BYTES", 1000)
    rows = mod.check(env)
    assert any(not ok and label == "GLiNER ONNX" for label, _, ok, _ in rows)

    # A directory passed as the GLiNER ONNX file is not accepted.
    monkeypatch.setattr(paths, "GLINER_FULL_MIN_BYTES", 1)
    rows = mod.check({**env, "DGATE_GLINER_ONNX": str(gliner_dir)})
    assert any(not ok and label == "GLiNER ONNX" for label, _, ok, _ in rows)

    # Empty required companion files are rejected.
    (adapter / "adapter_model.safetensors").write_bytes(b"")
    rows = mod.check(env)
    assert any(not ok and label == "SLM LoRA adapter" for label, _, ok, _ in rows)
