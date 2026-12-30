from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _module():
    spec = importlib.util.spec_from_file_location(
        "_bootstrap", ROOT / "scripts/bootstrap.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def test_bootstrap_rules_only_and_planned_downloads(tmp_path, monkeypatch):
    mod = _module()
    monkeypatch.setattr(mod, "GLINER_FULL_MIN_BYTES", 2)
    assert mod.main(["--rules-only"]) == 0
    calls = []

    def fake_snapshot(**kwargs):
        calls.append(kwargs)
        target = Path(kwargs["local_dir"])
        target.mkdir(parents=True, exist_ok=True)
        return str(target)

    repos = mod.download_models(tmp_path, snapshot_download=fake_snapshot)
    assert repos == [mod.HF_MODEL_REPO, mod.HF_BASE_REPO]
    assert calls[0]["repo_id"] == mod.HF_MODEL_REPO
    assert calls[0]["allow_patterns"] == ["gliner/*", "mobert8/*", "slm-lora/*"]
    assert calls[1]["repo_id"] == mod.HF_BASE_REPO
    assert calls[1]["local_dir"] == str(tmp_path / "models/Qwen3.5-0.8B")

    # Second run is idempotent when required files exist.
    for rel in (
        "gliner/model.onnx",
        "mobert8/onnx/export.json",
        "slm-lora/adapter_model.safetensors",
        "Qwen3.5-0.8B/config.json",
    ):
        target = tmp_path / "models" / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"ok")
    calls.clear()
    assert mod.download_models(tmp_path, snapshot_download=fake_snapshot) == []
    assert calls == []


def test_bootstrap_redownloads_old_quantized_gliner(tmp_path, monkeypatch):
    mod = _module()
    monkeypatch.setattr(mod, "GLINER_FULL_MIN_BYTES", 100)
    target = tmp_path / "models/gliner/model.onnx"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"x" * 10)
    for rel, data in (
        ("mobert8/onnx/export.json", b"{}"),
        ("slm-lora/adapter_model.safetensors", b"ok"),
        ("Qwen3.5-0.8B/config.json", b"{}"),
    ):
        path = tmp_path / "models" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    calls = []

    def fake_snapshot(**kwargs):
        calls.append(kwargs)
        return str(kwargs["local_dir"])

    mod.download_models(tmp_path, snapshot_download=fake_snapshot)
    assert len(calls) == 1
    assert calls[0]["allow_patterns"] == ["gliner/*"]
