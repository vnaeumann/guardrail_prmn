"""Turn the v4.5 pilot rows into SFT chat examples.

The assistant target is strict JSON: an action plus findings whose `quote` is an
exact substring of the prompt. Quotes, not offsets, so the model never invents a
byte position; the runtime maps quotes back to the source and fails closed.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Iterable

SYSTEM = (
    "You are a local guardrail for developer prompts. Detect PII and secrets. "
    "Return one JSON object and nothing else: "
    '{"action":"allow|mask|block","findings":[{"type":"...","quote":"..."}]}. '
    "A quote must be copied exactly from the prompt. Never invent a value. "
    "If nothing is found, return allow with an empty findings list."
)
MAX_QUOTE = 512


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _findings(row: dict) -> list[dict]:
    text = row["text"]
    findings: list[dict] = []
    if row.get("kind") == "injection":
        return [{"type": "INJECTION"}]
    for span in row.get("spans") or []:
        start, end = int(span["start"]), int(span["end"])
        quote = text[start:end]
        if not quote or quote not in text:
            raise ValueError(f"{row.get('id')}: span {start}:{end} is not a quote")
        if len(quote) > MAX_QUOTE:
            raise ValueError(f"{row.get('id')}: quote longer than {MAX_QUOTE} chars")
        occurrence = text[:start].count(quote)
        findings.append({"type": span["type"], "quote": quote, "occurrence": occurrence})
    return findings


def row_to_example(row: dict) -> dict:
    action = "allow"
    if row.get("kind") == "injection":
        action = "block"
    elif row.get("spans"):
        action = "mask"
    target = {"action": action, "findings": _findings(row)}
    assistant = json.dumps(target, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    user = (
        "Classify this developer prompt. Return only the JSON object.\n\n"
        + row["text"]
    )
    return {
        "id": row.get("id"),
        "messages": [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": user},
            {"role": "assistant", "content": assistant},
        ],
        "meta": {
            "kind": row.get("kind"),
            "size_kb": row.get("size_kb"),
            "family": row.get("family"),
            "labels": row.get("labels", {}),
            "sha256": _hash(row["text"]),
        },
    }


def load_rows(path: str | Path, *, max_bytes: int) -> list[dict]:
    rows: list[dict] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if len(row["text"].encode("utf-8")) <= max_bytes:
            rows.append(row)
    return rows


def split(rows: list[dict], *, val_fraction: float = 0.1) -> tuple[list[dict], list[dict]]:
    ordered = sorted(rows, key=lambda row: _hash(row.get("id") or row["text"]))
    cut = max(1, round(len(ordered) * val_fraction))
    return ordered[cut:], ordered[:cut]


def write_sft(
    rows_path: str | Path,
    out_dir: str | Path,
    *,
    max_bytes: int = 4096,
    val_fraction: float = 0.1,
) -> dict:
    rows = load_rows(rows_path, max_bytes=max_bytes)
    train, val = split(rows, val_fraction=val_fraction)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stats = {"rows": len(rows), "train": len(train), "val": len(val), "max_bytes": max_bytes}
    for name, part in (("train", train), ("val", val)):
        target = out / f"{name}.jsonl"
        with target.open("w", encoding="utf-8", newline="\n") as handle:
            for row in part:
                handle.write(
                    json.dumps(row_to_example(row), ensure_ascii=False, sort_keys=True) + "\n"
                )
    (out / "stats.json").write_text(
        json.dumps(stats, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return stats
