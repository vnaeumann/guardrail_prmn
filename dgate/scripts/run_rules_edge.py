#!/usr/bin/env python3
"""Run the v3 rule layer over prediction rows and write findings JSONL."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rules.detect import detect  # noqa: E402
from serve.rule_filter import filter_rule_findings  # noqa: E402
from serve.rule_extra import scan_variants  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rows", required=True, help="JSONL with id and text")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with Path(args.rows).open(encoding="utf-8") as source, out.open("w", encoding="utf-8") as target:
        for line in source:
            if not line.strip():
                continue
            row = json.loads(line)
            findings = [
                {
                    "type": found.type,
                    "start": int(found.start),
                    "end": int(found.end),
                    "detector": found.detector,
                    "score": float(found.score),
                }
                for found in filter_rule_findings(row["text"], detect(row["text"])) + scan_variants(row["text"])
            ]
            target.write(json.dumps({
                "id": row.get("id") or row.get("row_id"),
                "text": row["text"],
                "findings": findings,
            }, ensure_ascii=False) + "\n")
            count += 1
    print(f"rows={count} out={out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
