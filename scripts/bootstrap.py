#!/usr/bin/env python3
"""Download the runtime models for dgate from Hugging Face into models/."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HF_MODEL_REPO = "vnaemann/guardrail_prmn"
HF_BASE_REPO = "Qwen/Qwen3.5-0.8B"
# The old 349 MB int8 export collapsed GLiNER span recall; full export is ~1.1 GB.
GLINER_FULL_MIN_BYTES = 1_000_000_000


def _require_hf():
    try:
        from huggingface_hub import snapshot_download
    except Exception as exc:  # pragma: no cover - dependency guard
        raise SystemExit(
            "huggingface_hub is required; install with: .venv/bin/pip install -e '.[dev,models,slm]'"
        ) from exc
    return snapshot_download


def download_models(root: Path = ROOT, snapshot_download=None) -> list[str]:
    if snapshot_download is None:
        snapshot_download = _require_hf()
    root = Path(root)
    models_dir = root / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    downloaded: list[str] = []

    # GLiNER + Mobert8 + LoRA adapter live in the dgate HF model repo.
    # Skip folders whose required files already exist so setup is idempotent
    # and does not write through pre-existing local symlinks.
    patterns: list[str] = []
    gliner_model = models_dir / "gliner/model.onnx"
    if not gliner_model.exists() or gliner_model.stat().st_size < GLINER_FULL_MIN_BYTES:
        patterns.append("gliner/*")
    if not (models_dir / "mobert8/onnx/export.json").exists():
        patterns.append("mobert8/*")
    if not (models_dir / "slm-lora/adapter_model.safetensors").exists():
        patterns.append("slm-lora/*")
    if patterns:
        snapshot_download(
            repo_id=HF_MODEL_REPO,
            repo_type="model",
            local_dir=str(models_dir),
            allow_patterns=patterns,
        )
        downloaded.append(HF_MODEL_REPO)

    # Base Qwen model is public on Hugging Face and kept separate from the adapter.
    base_dir = models_dir / "Qwen3.5-0.8B"
    if not (base_dir / "config.json").exists():
        snapshot_download(
            repo_id=HF_BASE_REPO,
            repo_type="model",
            local_dir=str(base_dir),
        )
        downloaded.append(HF_BASE_REPO)
    return downloaded


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--rules-only",
        action="store_true",
        help="do not download models; only print the rules-only usage",
    )
    args = parser.parse_args(argv)
    if args.rules_only:
        print("Rules-only mode needs no model downloads.")
        print("Run: .venv/bin/python ./dgate --no-gliner --no-slm --no-mobert8 --text 'email a@b.co' --json")
        return 0
    print("Downloading dgate runtime models from Hugging Face...")
    repos = download_models()
    print("Downloaded:", ", ".join(repos))
    print("Model directory:", ROOT / "models")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
