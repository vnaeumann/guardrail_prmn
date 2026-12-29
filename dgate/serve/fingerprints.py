"""Stable content/model/config fingerprints for cache invalidation."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Iterable


def text_digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _file_info(path: Path) -> dict:
    if not path.exists():
        return {"path": str(path), "missing": True}
    stat = path.stat()
    info = {
        "path": str(path),
        "size": stat.st_size,
        "mtime_ns": stat.st_mtime_ns,
    }
    # Small config/prompt files are hashed; large weights are identified by
    # path/size/mtime rather than re-read on every startup.
    if path.is_file() and stat.st_size <= 1_000_000:
        info["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    return info


def artifact_fingerprint(paths: Iterable[str | Path]) -> str:
    entries = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and "__pycache__" not in child.parts and child.suffix != ".pyc":
                    entries.append(_file_info(child))
        else:
            entries.append(_file_info(path))
    blob = json.dumps(entries, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def slm_fingerprint(
    *,
    base: str | Path,
    adapter: str | Path,
    window_tokens: int,
    overlap_tokens: int,
    max_new_tokens: int,
    system_prompt: str,
    revision: str = "v51-slm-adapter-1",
) -> str:
    base_path = Path(base)
    paths: list[str | Path] = [adapter]
    for name in ("config.json", "chat_template.jinja", "tokenizer_config.json"):
        candidate = base_path / name
        if candidate.exists():
            paths.append(candidate)
    payload = {
        "revision": revision,
        "base": str(base),
        "adapter": str(adapter),
        "window_tokens": int(window_tokens),
        "overlap_tokens": int(overlap_tokens),
        "max_new_tokens": int(max_new_tokens),
        "system_sha256": text_digest(system_prompt),
        "artifacts": artifact_fingerprint(paths),
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def engine_fingerprint(
    *,
    detectors: Iterable[str],
    rules_revision: str,
    costs_sha: str,
    profile: str,
    model_stamps: Iterable[str | Path] = (),
    thresholds: dict | None = None,
    revision: str = "v51-engine-1",
) -> str:
    stamps = list(model_stamps)
    payload = {
        "revision": revision,
        "detectors": sorted(str(item) for item in detectors),
        "rules_revision": rules_revision,
        "costs_sha": costs_sha,
        "profile": str(profile).lower(),
        "thresholds": thresholds or {},
        "models": artifact_fingerprint(stamps) if stamps else "",
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()
