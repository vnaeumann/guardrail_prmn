#!/usr/bin/env python3
"""Run OPF base over dev500 and write findings + per-row latency.

Run with the venv that has opf installed:
    .venv/bin/python scripts/run_opf_dev500.py

Set DGATE_OPF_CHECKPOINT or pass --checkpoint for another checkpoint.
"""
from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GOLD = ROOT / "data/dev500/dev500.jsonl"
CHECKPOINT = os.environ.get("DGATE_OPF_CHECKPOINT") or None
OUT = ROOT / "results/dev500-opf.jsonl"
TIMINGS = ROOT / "results/dev500-opf-timings.jsonl"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--gold", default=str(GOLD))
    parser.add_argument("--checkpoint", default=CHECKPOINT)
    parser.add_argument("--device", default="cuda")
    parser.add_argument("--out", default=str(OUT))
    parser.add_argument("--timings", default=str(TIMINGS))
    parser.add_argument("--limit", type=int, default=0)
    args = parser.parse_args(argv)
    if not args.checkpoint:
        raise SystemExit(
            "OPF checkpoint required: pass --checkpoint or set DGATE_OPF_CHECKPOINT"
        )

    from opf import OPF

    rows = [
        json.loads(line)
        for line in Path(args.gold).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if args.limit:
        rows = rows[: args.limit]

    t0 = time.perf_counter()
    redactor = OPF(model=args.checkpoint, device=args.device)
    # Warm up once so model load and first CUDA kernel setup are excluded.
    redactor.redact("warmup text with no sensitive fields")
    load_ms = round((time.perf_counter() - t0) * 1000, 1)
    print(f"load_ms={load_ms}", flush=True)

    out_path = Path(args.out)
    timing_path = Path(args.timings)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fout, timing_path.open(
        "w", encoding="utf-8"
    ) as ftime:
        for index, row in enumerate(rows, 1):
            text = str(row["text"])
            started = time.perf_counter()
            result = redactor.redact(text)
            elapsed = round((time.perf_counter() - started) * 1000, 2)
            findings = [
                {
                    "type": span.label,
                    "start": int(span.start),
                    "end": int(span.end),
                    "detector": f"opf:{span.label}",
                    "score": 1.0,
                }
                for span in result.detected_spans
                if 0 <= int(span.start) < int(span.end) <= len(text)
            ]
            fout.write(json.dumps({"id": row["id"], "findings": findings}) + "\n")
            ftime.write(json.dumps({
                "id": row["id"],
                "bytes": len(text.encode("utf-8")),
                "opf_ms": elapsed,
            }) + "\n")
            if index % 25 == 0 or index == len(rows):
                print(f"{index}/{len(rows)} last_ms={elapsed}", flush=True)
    summary = {
        "model": "opf-base-original",
        "checkpoint": args.checkpoint,
        "rows": len(rows),
        "load_ms": load_ms,
    }
    (out_path.parent / "dev500-opf-summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
