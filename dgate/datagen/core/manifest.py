"""Per-batch manifest, row sidecar writer and verifier.

Layout::

    <batch>/manifest.yaml   seed, pins, counts, drops, payload hash, prev hash
    <batch>/rows.jsonl      one canonical JSON row per line

The manifest holds only hashes and counts. The row sidecar holds the corpus
text and span labels but no raw span value: each span carries value_sha256.
"""

from __future__ import annotations

import hashlib
import json
import platform
import subprocess
from collections import Counter
from importlib import metadata
from pathlib import Path
from typing import Any, Iterator

import yaml
from pydantic import ValidationError

from .dedup import Deduper
from .registry import get_generator
from .schema import Licence, Provenance, Row, sha256_hex
from .seeds import batch_seed, rng, seed_hex

MANIFEST = "manifest.yaml"
ROWS = "rows.jsonl"

_DEFAULT_LICENCE = {
    "provider": "internal",
    "spdx_id": "Apache-2.0",
    "commercial_ok": True,
    "source_url": "local",
}
_NULL_PROVENANCE = {name: None for name in Provenance.model_fields}
_MANIFEST_KEYS = (
    "batch_id",
    "corpus_version",
    "seed",
    "git_commit",
    "versions",
    "row_counts",
    "drops",
    "payload_file",
    "payload_sha256",
    "prev_manifest_sha256",
)


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _version(package: str) -> str | None:
    try:
        return metadata.version(package)
    except metadata.PackageNotFoundError:
        return None


def environment() -> dict[str, str | None]:
    """Exact runtime pins recorded on every batch; null means not installed."""
    return {
        "python": platform.python_version(),
        "numpy": _version("numpy"),
        "faker": _version("Faker"),
        "tokenizer": _version("tokenizers"),
    }


def git_commit() -> str:
    root = Path(__file__).resolve().parents[3]
    try:
        return (
            subprocess.check_output(
                ["git", "-C", str(root), "rev-parse", "HEAD"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=5,
            ).strip()
            or "unknown"
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _canonical(row: Row) -> bytes:
    return json.dumps(
        row.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def build_batch(
    *,
    generator_name: str,
    out_dir: str | Path,
    rows: int,
    corpus_version: str = "v5.1.0",
    batch_id: str = "v51",
    split: str = "train",
    policy_version: str = "2026-12",
    params: dict[str, Any] | None = None,
    licence: dict[str, Any] | Licence | None = None,
    provenance: dict[str, Any] | None = None,
    prev_manifest: str | Path | None = None,
) -> dict[str, Any]:
    """Generate ``rows`` attempts at a batch boundary and write manifest+sidecar."""
    if not isinstance(rows, int) or rows < 1:
        raise ValueError("rows must be an int >= 1")

    spec = get_generator(generator_name)
    params_obj = spec.params_model.model_validate(params or {})
    licence_obj = Licence.model_validate(_DEFAULT_LICENCE if licence is None else licence)
    previous_sha = sha256_file(prev_manifest) if prev_manifest is not None else None

    out_dir = Path(out_dir)
    if (out_dir / MANIFEST).exists() or (out_dir / ROWS).exists():
        raise ValueError(f"{out_dir}: batch files already exist")
    out_dir.mkdir(parents=True, exist_ok=True)

    dedupe = Deduper()
    drops = {"exact_duplicate": 0, "near_duplicate": 0}
    accepted: list[Row] = []

    for attempt in range(rows):
        row_id = f"{batch_id}-{attempt + 1:06d}"
        draw = rng(corpus_version, batch_id, row_id, "generate")
        output = spec.func(draw, params_obj)
        if not isinstance(output, dict):
            raise ValueError(f"row {row_id}: generator output is not a mapping")

        text = output.get("text")
        if not isinstance(text, str) or not text:
            raise ValueError(f"row {row_id}: generator output has no text")
        template_id = output.get("template_id")
        if not isinstance(template_id, str) or not template_id:
            raise ValueError(f"row {row_id}: generator output has no template_id")

        source_spans = output.get("spans") or []
        if not isinstance(source_spans, list):
            raise ValueError(f"row {row_id}: spans must be a list")
        spans: list[dict[str, Any]] = []
        for index, source in enumerate(source_spans):
            if not isinstance(source, dict):
                raise ValueError(f"row {row_id} span {index}: not a mapping")
            start, end = source.get("start"), source.get("end")
            if not (
                isinstance(start, int)
                and isinstance(end, int)
                and 0 <= start < end <= len(text)
            ):
                raise ValueError(f"row {row_id} span {index}: bounds are not inside text")
            value = source.get("value")
            if not isinstance(value, str) or not value:
                raise ValueError(f"row {row_id} span {index}: value is not a non-empty string")
            if text[start:end] != value:
                raise ValueError(f"row {row_id} span {index}: value does not match text bounds")
            spans.append(
                {
                    "start": start,
                    "end": end,
                    "type": source.get("type"),
                    "value_sha256": sha256_hex(value),
                    "validity": source.get("validity"),
                    "value_class": source.get("value_class"),
                    "action": source.get("action"),
                }
            )

        extra_label = output.get("label") or {}
        if not isinstance(extra_label, dict):
            raise ValueError(f"row {row_id}: label must be a mapping")
        label = {
            "action": "allow",
            "severity": "none",
            "label_rung": "L0",
            "labeler_ids": [],
            "policy_version": policy_version,
            **extra_label,
        }

        extra_provenance = output.get("provenance") or {}
        if not isinstance(extra_provenance, dict):
            raise ValueError(f"row {row_id}: provenance must be a mapping")
        row_provenance = {**_NULL_PROVENANCE, **(provenance or {}), **extra_provenance}

        try:
            row = Row(
                row_id=row_id,
                corpus_version=corpus_version,
                split=split,
                family=output.get("family") or spec.name.split(".")[0],
                generator={
                    "name": spec.name,
                    "version": spec.version,
                    "params": params_obj.model_dump(mode="json"),
                },
                template_id=template_id,
                seed=seed_hex(corpus_version, batch_id, row_id, "generate"),
                text=text,
                size_kb=round(len(text.encode("utf-8")) / 1024, 4),
                tokens=output.get("tokens") or {},
                spans=spans,
                label=label,
                provenance=row_provenance,
                licence=licence_obj,
                artefact_sha256=output.get("artefact_sha256") or [],
                text_sha256=sha256_hex(text),
            )
        except ValidationError as exc:
            raise ValueError(
                f"row {row_id}: invalid row ({exc.error_count()} schema errors)"
            ) from None

        duplicate = dedupe.add(text, row_id)
        if duplicate is not None:
            drops[f"{duplicate}_duplicate"] += 1
            continue
        accepted.append(row)

    payload = b"".join(_canonical(row) + b"\n" for row in accepted)
    (out_dir / ROWS).write_bytes(payload)

    manifest: dict[str, Any] = {
        "batch_id": batch_id,
        "corpus_version": corpus_version,
        "seed": batch_seed(corpus_version, batch_id),
        "git_commit": git_commit(),
        "versions": environment(),
        "row_counts": {
            "requested": rows,
            "total": len(accepted),
            "by_split": dict(sorted(Counter(row.split for row in accepted).items())),
            "by_family": dict(sorted(Counter(row.family for row in accepted).items())),
        },
        "drops": dict(sorted(drops.items())),
        "payload_file": ROWS,
        "payload_sha256": sha256_hex(payload),
        "prev_manifest_sha256": previous_sha,
    }
    (out_dir / MANIFEST).write_text(
        yaml.safe_dump(manifest, sort_keys=True, allow_unicode=True),
        encoding="utf-8",
    )
    return manifest


def load_manifest(batch_dir: str | Path) -> dict[str, Any]:
    batch_dir = Path(batch_dir)
    path = batch_dir / MANIFEST
    manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError(f"{batch_dir.name}: manifest is not a mapping")
    missing = [key for key in _MANIFEST_KEYS if key not in manifest]
    if missing:
        raise ValueError(f"{batch_dir.name}: manifest missing {missing}")

    versions = manifest["versions"]
    if not isinstance(versions, dict) or not all(
        key in versions for key in ("python", "numpy", "faker", "tokenizer")
    ):
        raise ValueError(f"{batch_dir.name}: manifest versions are incomplete")
    payload_file = manifest["payload_file"]
    if (
        not isinstance(payload_file, str)
        or not payload_file
        or Path(payload_file).name != payload_file
    ):
        raise ValueError(f"{batch_dir.name}: manifest payload_file must be a plain name")
    counts = manifest["row_counts"]
    if not isinstance(counts, dict) or not all(
        key in counts for key in ("requested", "total", "by_split", "by_family")
    ):
        raise ValueError(f"{batch_dir.name}: manifest row_counts are incomplete")
    if not isinstance(manifest["drops"], dict):
        raise ValueError(f"{batch_dir.name}: manifest drops must be a mapping")
    return manifest


def _iter_rows(batch_dir: Path, manifest: dict[str, Any]) -> Iterator[Row]:
    payload_path = batch_dir / manifest["payload_file"]
    with payload_path.open("r", encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                raise ValueError(f"{batch_dir.name}: blank row at line {number}")
            try:
                yield Row.model_validate_json(line)
            except ValidationError as exc:
                raise ValueError(
                    f"{batch_dir.name}: schema invalid at line {number} "
                    f"({exc.error_count()} error(s))"
                ) from None


def iter_rows(batch_dir: str | Path) -> Iterator[Row]:
    """Yield schema-validated rows; span value hashes are schema invariants."""
    batch_dir = Path(batch_dir)
    return _iter_rows(batch_dir, load_manifest(batch_dir))


def verify_batch(batch_dir: str | Path) -> dict[str, Any]:
    """Check payload hash, every row, value hashes and manifest counts."""
    batch_dir = Path(batch_dir)
    manifest = load_manifest(batch_dir)
    payload_path = batch_dir / manifest["payload_file"]
    if not payload_path.is_file():
        raise ValueError(f"{batch_dir.name}: payload is missing")
    if sha256_file(payload_path) != manifest["payload_sha256"]:
        raise ValueError(f"{batch_dir.name}: payload sha256 mismatch")

    total = 0
    by_split: Counter[str] = Counter()
    by_family: Counter[str] = Counter()
    for row in _iter_rows(batch_dir, manifest):
        total += 1
        by_split[row.split] += 1
        by_family[row.family] += 1
        if row.corpus_version != manifest["corpus_version"]:
            raise ValueError(
                f"{batch_dir.name}: {row.row_id} corpus_version does not match the manifest"
            )

    counts = manifest["row_counts"]
    if total != counts["total"]:
        raise ValueError(f"{batch_dir.name}: row total does not match the manifest")
    if dict(sorted(by_split.items())) != counts["by_split"]:
        raise ValueError(f"{batch_dir.name}: by_split counts do not match the manifest")
    if dict(sorted(by_family.items())) != counts["by_family"]:
        raise ValueError(f"{batch_dir.name}: by_family counts do not match the manifest")
    return manifest


def verify_chain(batch_dirs: list[str | Path]) -> list[dict[str, Any]]:
    """Verify batches in order and check each prev_manifest_sha256 link.

    The first batch may itself carry a prev hash when verifying a suffix of a
    longer chain; only links between the supplied batches are checked.
    """
    summaries: list[dict[str, Any]] = []
    previous: str | None = None
    for index, batch_dir in enumerate(batch_dirs):
        batch_dir = Path(batch_dir)
        manifest = verify_batch(batch_dir)
        if index and manifest["prev_manifest_sha256"] != previous:
            raise ValueError(f"{batch_dir.name}: manifest hash chain mismatch")
        previous = sha256_file(batch_dir / MANIFEST)
        summaries.append(
            {
                "batch_id": manifest["batch_id"],
                "rows": manifest["row_counts"]["total"],
                "payload_sha256": manifest["payload_sha256"],
                "manifest_sha256": previous,
            }
        )
    return summaries
