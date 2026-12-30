#!/usr/bin/env python3
"""Report whether the optional local model artifacts are configured and present."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Mapping

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from serve.paths import ARTIFACTS, artifact_path, missing_parts  # noqa: E402


def _env_file_values(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        if text.startswith("export "):
            text = text[7:].strip()
        if "=" not in text:
            continue
        key, value = text.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key:
            values[key] = value
    return values


def model_locations(
    env: Mapping[str, str] | None = None,
) -> list[tuple[str, Path, tuple[str, ...]]]:
    values = os.environ if env is None else env
    return [
        (spec["label"], artifact_path(spec["name"], values), tuple(spec["files"]))
        for spec in ARTIFACTS
    ]


def check(env: Mapping[str, str] | None = None) -> list[tuple[str, Path, bool, str]]:
    values = os.environ if env is None else env
    results = []
    for spec in ARTIFACTS:
        path = artifact_path(spec["name"], values)
        missing = missing_parts(spec["name"], path)
        ok = not missing
        if ok:
            status = "ok"
        elif missing in (["missing file"], ["missing directory"]):
            status = "missing"
        else:
            status = "incomplete: " + ", ".join(missing)
        results.append((spec["label"], path, ok, status))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--rules-only",
        action="store_true",
        help="always exit 0; print model status as informational",
    )
    args = parser.parse_args(argv)
    values = {**_env_file_values(ROOT / ".env"), **os.environ}
    rows = check(values)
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
