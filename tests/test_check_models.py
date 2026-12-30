from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _module():
    spec = importlib.util.spec_from_file_location(
        "_check_models", ROOT / "scripts/check_models.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def test_check_models_reports_missing_and_present_without_failing(tmp_path, monkeypatch):
    mod = _module()
    monkeypatch.setattr(mod, "GLINER_FULL_MIN_BYTES", 2)
    base = tmp_path / "qwen"
    base.mkdir()
    (base / "config.json").write_text("{}", encoding="utf-8")
    adapter = tmp_path / "lora"
    adapter.mkdir()
    (adapter / "adapter_config.json").write_text("{}", encoding="utf-8")
    (adapter / "adapter_model.safetensors").write_bytes(b"ok")
    gliner = tmp_path / "model.onnx"
    gliner.write_bytes(b"ok")
    m1 = tmp_path / "m1"
    (m1 / "onnx").mkdir(parents=True)
    (m1 / "onnx" / "export.json").write_text("{}", encoding="utf-8")
    (m1 / "best").mkdir()
    (m1 / "best" / "model.pt").write_bytes(b"ok")
    env = {
        "DGATE_SLM_BASE": str(base),
        "DGATE_SLM_ADAPTER": str(adapter),
        "DGATE_GLINER_ONNX": str(gliner),
        "DGATE_MOBERT8_RUN": str(m1),
    }
    assert all(ok for _, _, ok, _ in mod.check(env))
    assert mod.main(["--rules-only"]) in (0, 1)

    empty = {**env, "DGATE_SLM_BASE": str(tmp_path / "absent")}
    rows = mod.check(empty)
    assert any(not ok and label.startswith("SLM base") for label, _, ok, _ in rows)
    assert mod.main(["--rules-only"]) in (0, 1)

    monkeypatch.setattr(mod, "GLINER_FULL_MIN_BYTES", 1000)
    rows = mod.check(env)
    assert any(not ok and label == "GLiNER ONNX" for label, _, ok, _ in rows)
