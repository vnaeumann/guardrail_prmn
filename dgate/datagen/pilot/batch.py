"""Quota-batch writer for v5.1 corpora that need an ordinal-driven plan.

The core ``manifest.build_batch`` calls a registered generator without a row
ordinal, which cannot express an exact per-slice quota. This writer keeps the
core row schema, canonical JSON and manifest format, then calls
``core.manifest.verify_batch`` as the final check. It is used by ``edge.py``;
the 500-row pilot keeps its own writer so its bytes do not move.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

import yaml

from datagen.core import manifest as core_manifest
from datagen.core.schema import Row, sha256_hex


def _canonical(row: Row) -> bytes:
    return json.dumps(
        row.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def write_batch(
    rows: Iterable[Row],
    out_dir: str | Path,
    *,
    batch_id: str,
    corpus_version: str,
    requested: int,
    payload_name: str = "rows.jsonl",
    copies: tuple[str, ...] = (),
    drops: dict[str, int] | None = None,
    prev_manifest: str | Path | None = None,
) -> dict[str, Any]:
    """Write a payload plus the core manifest and verify the batch."""
    accepted = list(rows)
    if not accepted:
        raise ValueError("rows must not be empty")
    if not isinstance(requested, int) or requested < len(accepted):
        raise ValueError("requested must be an int >= the row count")
    if Path(payload_name).name != payload_name:
        raise ValueError("payload_name must be a plain filename")
    for name in copies:
        if Path(name).name != name or name == payload_name:
            raise ValueError("copy names must be plain filenames distinct from payload_name")

    out_dir = Path(out_dir)
    if (out_dir / core_manifest.MANIFEST).exists() or (out_dir / payload_name).exists():
        raise ValueError(f"{out_dir}: batch files already exist")
    out_dir.mkdir(parents=True, exist_ok=True)

    payload = b"".join(_canonical(row) + b"\n" for row in accepted)
    (out_dir / payload_name).write_bytes(payload)
    for name in copies:
        (out_dir / name).write_bytes(payload)

    counts = {"exact_duplicate": 0, "near_duplicate": 0, **(drops or {})}
    row_counts = {
        "requested": requested,
        "total": len(accepted),
        "by_split": dict(sorted(Counter(row.split for row in accepted).items())),
        "by_family": dict(sorted(Counter(row.family for row in accepted).items())),
    }
    previous_sha = (
        core_manifest.sha256_file(prev_manifest) if prev_manifest is not None else None
    )
    manifest_data: dict[str, Any] = {
        "batch_id": batch_id,
        "corpus_version": corpus_version,
        "seed": core_manifest.batch_seed(corpus_version, batch_id),
        "git_commit": core_manifest.git_commit(),
        "versions": core_manifest.environment(),
        "row_counts": row_counts,
        "drops": dict(sorted(counts.items())),
        "payload_file": payload_name,
        "payload_sha256": sha256_hex(payload),
        "prev_manifest_sha256": previous_sha,
    }
    manifest_path = out_dir / core_manifest.MANIFEST
    manifest_path.write_text(
        yaml.safe_dump(manifest_data, sort_keys=True, allow_unicode=True),
        encoding="utf-8",
    )
    verified = core_manifest.verify_batch(out_dir)
    return {
        "batch_id": verified["batch_id"],
        "rows": verified["row_counts"]["total"],
        "row_counts": verified["row_counts"],
        "payload_sha256": verified["payload_sha256"],
        "manifest_sha256": core_manifest.sha256_file(manifest_path),
    }
