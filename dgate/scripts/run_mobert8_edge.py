#!/usr/bin/env python3
"""Score edge rows with Mobert8's eight prompt heads.

Mobert8 is a prompt-level gate, not a span detector. The output carries only row IDs,
the per-head probabilities and the window count; no text or values.

    cd dgate && ../.venv/bin/python scripts/run_mobert8_edge.py \
        --edge data/dev500/dev500.jsonl --out results/mobert8-edge.jsonl --mode headtail

`--run` defaults to DGATE_MOBERT8_RUN when set, then the local run path.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from serve.mobert8_adapter import DEFAULT_RUN, Mobert8Scorer  # noqa: E402


def read_jsonl(path: Path) -> list[dict]:
    rows = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edge", default=str(ROOT / "data/dev500/dev500.jsonl"))
    parser.add_argument("--out", default=str(ROOT / "results/mobert8-edge.jsonl"))
    parser.add_argument("--run", default=None, help="M1 run directory")
    parser.add_argument("--mode", choices=["headtail", "window"], default="headtail")
    parser.add_argument("--device", default="auto")
    parser.add_argument("--batch", type=int, default=16, help="windows per forward")
    parser.add_argument("--rows", type=int, default=128, help="rows per write block")
    parser.add_argument("--limit", type=int, default=0)
    args = parser.parse_args(argv)

    rows = read_jsonl(Path(args.edge))
    if args.limit:
        rows = rows[: args.limit]
    scorer = Mobert8Scorer(
        run_dir=args.run or os.environ.get("DGATE_MOBERT8_RUN") or DEFAULT_RUN,
        mode=args.mode,
        device=args.device,
        batch=args.batch,
    )
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    started = time.time()
    written = 0
    with out.open("w", encoding="utf-8") as handle:
        for start in range(0, len(rows), args.rows):
            block = rows[start:start + args.rows]
            scores = scorer.score_many([str(row.get("text") or "") for row in block])
            for row, score in zip(block, scores):
                payload = {
                    "row_id": row.get("row_id") or row.get("id"),
                    "text_sha256": row.get("text_sha256"),
                    "mode": args.mode,
                    "scores": score,
                }
                handle.write(json.dumps(payload, sort_keys=True) + "\n")
                written += 1
            print(f"{written}/{len(rows)} rows  {time.time() - started:.0f}s", flush=True)
    print(f"wrote {written} rows to {out} in {time.time() - started:.0f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
