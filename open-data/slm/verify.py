#!/usr/bin/env python3
"""Verify the synthetic SLM open-data release (stdlib only)."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent

TOP_KEYS = {"id", "messages", "meta"}
META_KEYS = {
    "action",
    "doc_id",
    "end_token",
    "family",
    "language",
    "origin",
    "partial_entity",
    "position",
    "seam",
    "size_bucket",
    "size_kb",
    "source",
    "start_token",
    "window_end",
    "window_index",
    "window_start",
}
ROLES = ("system", "user", "assistant")

# Structured fields and path-like references to evaluation splits are forbidden.
FORBIDDEN_STRUCT = re.compile(
    r"(?i)sealed|dev500|holdout|\bedge\b|(?:^|[/\\])eval(?:[/\\]|$)"
)
FORBIDDEN_ANY = re.compile(r"(?i)sealed|dev500|/home/")
FORBIDDEN_PATH = re.compile(
    r"(?i)(?:^|[\s\"'=(])(?:\.{0,2}/)?(?:data|runs|archive|eval)/"
    r"[^\s\"']*\b(?:edge|holdout|eval|sealed|dev500)\b"
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    errors: list[str] = []

    def fail(message: str) -> None:
        errors.append(message)

    try:
        manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"FAIL: manifest.json: {type(exc).__name__}")
        return 1

    if manifest.get("schema_version") != "1.0":
        fail("manifest schema_version is not 1.0")
    if manifest.get("synthetic") is not True:
        fail("manifest synthetic marker is not true")

    declaration = manifest.get("declaration") or {}
    for key in (
        "synthetic_generated_windows_only",
        "real_pii_or_secrets",
        "sealed_eval_data_referenced",
        "sealed_dev500_edge_holdout_used",
    ):
        expected = key == "synthetic_generated_windows_only"
        if declaration.get(key) is not expected:
            fail(f"manifest declaration.{key} is not {expected}")

    licence = manifest.get("licence") or {}
    if licence.get("spdx") != "CC-BY-4.0":
        fail("manifest licence.spdx is not CC-BY-4.0")
    if not str(licence.get("attribution", "")).strip():
        fail("manifest licence.attribution is empty")

    license_path = ROOT / "LICENSE"
    if not license_path.is_file():
        fail("LICENSE is missing")
    else:
        licence_text = license_path.read_text(encoding="utf-8", errors="replace")
        if "SPDX-License-Identifier: CC-BY-4.0" not in licence_text:
            fail("LICENSE lacks SPDX-License-Identifier: CC-BY-4.0")
        if "Attribution:" not in licence_text:
            fail("LICENSE lacks Attribution")

    files = manifest.get("files") or {}
    if set(files) != {"train.jsonl", "val.jsonl", "stats.json"}:
        fail("manifest files must list train.jsonl, val.jsonl and stats.json")
    for name in ("train.jsonl", "val.jsonl", "stats.json"):
        info = files.get(name) or {}
        path = ROOT / name
        if not path.is_file():
            fail(f"{name} is missing")
            continue
        if Path(name).name != name:
            fail(f"{name} is not a safe relative path")
            continue
        if sha256_file(path) != info.get("sha256"):
            fail(f"{name} sha256 does not match manifest")
        if path.stat().st_size != info.get("bytes"):
            fail(f"{name} byte size does not match manifest")

    generator = ((manifest.get("provenance") or {}).get("generator") or {})
    generator_path = ROOT.parents[1] / str(generator.get("path") or "")
    if generator_path.is_file() and sha256_file(generator_path) != generator.get("sha256"):
        fail("generator sha256 does not match manifest")

    try:
        stats = json.loads((ROOT / "stats.json").read_text(encoding="utf-8"))
    except Exception as exc:
        fail(f"stats.json is invalid: {type(exc).__name__}")
        stats = {}
    expected_stats = (manifest.get("row_counts") or {}).get("stats_json") or {}
    for key in ("rows", "train", "val", "max_bytes"):
        if stats.get(key) != expected_stats.get(key):
            fail(f"stats.json {key} does not match manifest")

    by_source = (manifest.get("row_licence_provenance") or {}).get("by_source") or {}
    if not by_source:
        fail("manifest row_licence_provenance.by_source is empty")
    for source, info in by_source.items():
        if info.get("synthetic") is not True:
            fail(f"row source {source} is not marked synthetic")
        if info.get("licence") != "CC-BY-4.0":
            fail(f"row source {source} licence is not CC-BY-4.0")
        if int(info.get("train", 0)) + int(info.get("val", 0)) != int(info.get("rows", -1)):
            fail(f"row source {source} split counts do not sum to rows")

    row_counts = manifest.get("row_counts") or {}
    if row_counts.get("total") != row_counts.get("train", 0) + row_counts.get("val", 0):
        fail("manifest row_counts total does not match train+val")

    observed: dict[str, Counter[str]] = {"train.jsonl": Counter(), "val.jsonl": Counter()}
    for name, split in (("train.jsonl", "train"), ("val.jsonl", "val")):
        path = ROOT / name
        if not path.is_file():
            continue
        expected_rows = (files.get(name) or {}).get("rows")
        if expected_rows != row_counts.get(split) or expected_rows != stats.get(split):
            fail(f"{name} expected row count disagrees across manifest/files/stats")
        count = 0
        try:
            with path.open(encoding="utf-8") as handle:
                for line_no, line in enumerate(handle, 1):
                    if not line.strip():
                        fail(f"{name}:{line_no}: blank line")
                        continue
                    count += 1
                    try:
                        row = json.loads(line)
                    except Exception as exc:
                        fail(f"{name}:{line_no}: invalid JSON ({type(exc).__name__})")
                        continue
                    if not isinstance(row, dict) or set(row) != TOP_KEYS:
                        fail(f"{name}:{line_no}: top-level keys invalid")
                        continue
                    messages = row.get("messages")
                    if not isinstance(messages, list) or len(messages) != 3:
                        fail(f"{name}:{line_no}: messages must have three entries")
                        continue
                    if tuple(m.get("role") for m in messages) != ROLES or not all(
                        isinstance(m.get("content"), str) for m in messages
                    ):
                        fail(f"{name}:{line_no}: message roles/content invalid")
                        continue
                    meta = row.get("meta")
                    if not isinstance(meta, dict) or set(meta) != META_KEYS:
                        fail(f"{name}:{line_no}: meta keys invalid")
                        continue
                    if meta.get("source") not in by_source:
                        fail(f"{name}:{line_no}: unknown meta.source")
                    if not isinstance(row.get("id"), str) or not row.get("id"):
                        fail(f"{name}:{line_no}: id invalid")
                    try:
                        target = json.loads(messages[2]["content"])
                    except Exception:
                        fail(f"{name}:{line_no}: assistant target is not strict JSON")
                        continue
                    if (
                        not isinstance(target, dict)
                        or target.get("action") not in {"allow", "mask", "block"}
                        or target.get("action") != meta.get("action")
                        or not isinstance(target.get("findings"), list)
                    ):
                        fail(f"{name}:{line_no}: assistant target/action invalid")
                    structured = json.dumps({"id": row["id"], "meta": meta}, ensure_ascii=False)
                    if FORBIDDEN_STRUCT.search(structured):
                        fail(f"{name}:{line_no}: forbidden sealed/dev/edge/holdout/eval field")
                    if FORBIDDEN_ANY.search(line) or FORBIDDEN_PATH.search(line):
                        fail(f"{name}:{line_no}: forbidden sealed/dev/eval path reference")
                    observed[name][meta["source"]] += 1
        except UnicodeDecodeError as exc:
            fail(f"{name}: invalid UTF-8 ({type(exc).__name__})")
        if count != expected_rows:
            fail(f"{name}: row count {count} does not match manifest {expected_rows}")

    for source, info in by_source.items():
        for name, split in (("train.jsonl", "train"), ("val.jsonl", "val")):
            if observed[name].get(source, 0) != info.get(split):
                fail(f"{source} {split} row count does not match manifest")
        if sum(observed[name].get(source, 0) for name in observed) != info.get("rows"):
            fail(f"{source} total row count does not match manifest")

    if errors:
        print(f"FAIL: {len(errors)} error(s)")
        for message in errors:
            print(f"- {message}")
        return 1
    print(
        "PASS: manifest hashes/counts verified; "
        f"train={observed['train.jsonl'].total()} val={observed['val.jsonl'].total()}; "
        "JSONL valid; no sealed/dev paths/fields; synthetic CC-BY-4.0 markers present"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
