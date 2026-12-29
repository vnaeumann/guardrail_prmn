#!/usr/bin/env python3
"""Run the v5.1 SLM adapter over a stratified edge sample.

    cd dgate && ../.venv/bin/python scripts/run_slm_edge.py \
        --base /home/vna/models/Qwen3.5-0.8B \
        --adapter runs/slm/lora-v51-gc-2026-12-14 \
        --out results/slm-edge.jsonl --per-slice 40

`--fake` exercises the plumbing without loading the model. `--base` defaults
to DGATE_SLM_BASE when set.
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from serve.slm_adapter import V51SlmGuard  # noqa: E402


def sample(rows: list[dict], per_slice: int) -> list[dict]:
    groups: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        groups[str(row.get("family") or row.get("slice") or "unknown")].append(row)
    out: list[dict] = []
    for name in sorted(groups):
        part = sorted(groups[name], key=lambda r: hashlib.sha256(str(r.get("id") or r.get("row_id")).encode()).hexdigest())
        out.extend(part[:per_slice])
    return out


def fake_generate(_prompt: str, _window: str) -> str:
    return json.dumps({"action": "allow", "findings": []})


class FakeTokenizer:
    """Whitespace tokenizer for --fake; never used for real inference."""

    def __call__(self, text: str, **kwargs):
        return {"offset_mapping": [(m.start(), m.end()) for m in re.finditer(r"\S+", text)]}

    def apply_chat_template(self, messages, **kwargs):
        return messages[1]["content"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--base",
        default=os.environ.get("DGATE_SLM_BASE") or "/home/vna/models/Qwen3.5-0.8B",
    )
    parser.add_argument("--adapter", required=False)
    parser.add_argument("--edge", default=str(ROOT / "data/dev500/dev500.jsonl"))
    parser.add_argument("--out", required=True)
    parser.add_argument("--per-slice", type=int, default=40)
    parser.add_argument("--window-tokens", type=int, default=4096)
    parser.add_argument("--overlap-tokens", type=int, default=2048)
    parser.add_argument("--fake", action="store_true")
    args = parser.parse_args(argv)

    if not args.fake and not args.adapter:
        parser.error("--adapter is required unless --fake is set")

    rows = [json.loads(line) for line in Path(args.edge).read_text(encoding="utf-8").splitlines() if line.strip()]
    selected = sample(rows, args.per_slice)
    guard = V51SlmGuard(
        base=args.base,
        adapter=args.adapter or "unused",
        window_tokens=args.window_tokens,
        overlap_tokens=args.overlap_tokens,
        generate=fake_generate if args.fake else None,
        tokenizer=FakeTokenizer() if args.fake else None,
    )

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    errors = 0
    with out.open("w", encoding="utf-8") as handle:
        for row in selected:
            record = {"id": row.get("id") or row.get("row_id"), "slice": row.get("family") or row.get("slice"), "text": row["text"]}
            try:
                findings = [dataclasses.asdict(f) for f in guard.scan(row["text"])]
                record["findings"] = findings
            except Exception as exc:  # fail closed at the caller; record the error
                errors += 1
                record["findings"] = []
                record["error"] = type(exc).__name__
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    print(f"rows={len(selected)} errors={errors} out={out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
