#!/usr/bin/env python3
"""Report whether the optional local model artifacts are configured and present."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
from typing import Mapping

ROOT = Path(__file__).resolve().parents[1]
# The old 349 MB int8 export collapsed GLiNER span recall; full export is ~1.1 GB.
GLINER_FULL_MIN_BYTES = 1_000_000_000


def model_locations(env: Mapping[str, str] | None = None) -> list[tuple[str, Path, tuple[str, ...]]]:
    values = os.environ if env is None else env
    return [
        (
            "SLM base Qwen3.5-0.8B",
            Path(values.get("DGATE_SLM_BASE") or ROOT / "models/Qwen3.5-0.8B"),
            ("config.json",),
        ),
        (
            "SLM LoRA adapter",
            Path(values.get("DGATE_SLM_ADAPTER") or ROOT / "models/slm-lora"),
            ("adapter_config.json", "adapter_model.safetensors"),
        ),
        (
            "GLiNER ONNX",
            Path(
                values.get("DGATE_GLINER_ONNX")
                or ROOT / "models/gliner/model.onnx"
            ),
            (),
        ),
        (
            "Mobert8 run",
            Path(
                values.get("DGATE_MOBERT8_RUN")
                or ROOT / "models/mobert8"
            ),
            ("onnx/export.json", "best/model.pt"),
        ),
    ]


def check(env: Mapping[str, str] | None = None) -> list[tuple[str, Path, bool, str]]:
    results = []
    for label, path, files in model_locations(env):
        missing = [name for name in files if not (path / name).exists()]
        if not path.exists():
            status = "missing"
            ok = False
        elif missing:
            status = "incomplete: " + ", ".join(missing)
            ok = False
        elif path.is_file() and path.stat().st_size == 0:
            status = "empty"
            ok = False
        elif (
            label == "GLiNER ONNX"
            and path.is_file()
            and path.stat().st_size < GLINER_FULL_MIN_BYTES
        ):
            status = "incomplete: old or truncated GLiNER export; rerun ./setup.sh"
            ok = False
        else:
            status = "ok"
            ok = True
        results.append((label, path, ok, status))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--rules-only",
        action="store_true",
        help="always exit 0; print model status as informational",
    )
    args = parser.parse_args(argv)
    rows = check()
    for label, path, ok, status in rows:
        print(f"{'OK' if ok else 'MISSING':8} {label:24} {path} [{status}]")
    if args.rules_only:
        return 0
    if all(ok for _, _, ok, _ in rows):
        print("all model artifacts present")
        return 0
    print("some model artifacts are missing; rules-only mode works without them")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
