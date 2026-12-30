"""Build an edge-augmented M2 corpus.

Mixes the 24k v5.1 M2 rows with free-text spans from the edge and pilot corpora.
Only NAME, ADDRESS, DOB, CUSTOMER_ID and SECRET are kept; structured IDs stay
with the rules. Archive-only builder: requires local archive inputs that are
not shipped in a fresh clone.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
FIVE = {"NAME", "ADDRESS", "DOB", "CUSTOMER_ID", "SECRET"}
SOURCES = [
    ("m2", ROOT / "archive/v5.1/data/m2/data/train/m2.jsonl"),
    ("edge", ROOT / "archive/v5.1/data/edge/edge.jsonl"),
    ("pilot", ROOT / "archive/v5.1/data/pilot/pilot.jsonl"),
]


def free_text(row: dict) -> list[dict]:
    return [
        {"type": s["type"], "start": int(s["start"]), "end": int(s["end"])}
        for s in row.get("spans") or []
        if s.get("type") in FIVE and str(s.get("action", "")).lower() != "allow"
    ]


def main() -> int:
    out = ROOT / "data/generated/m2-edge/data"
    (out / "train").mkdir(parents=True, exist_ok=True)
    (out / "dev").mkdir(parents=True, exist_ok=True)

    seen: set[str] = set()
    buckets: dict[str, list[dict]] = {}
    counts = Counter()
    for name, path in SOURCES:
        rows = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            spans = free_text(row)
            if not spans and name != "m2":
                continue
            digest = hashlib.sha256(row["text"].encode("utf-8")).hexdigest()
            if digest in seen:
                continue
            seen.add(digest)
            rows.append({
                "id": f"{name}-{digest[:16]}",
                "text": row["text"],
                "spans": spans,
                "slice": "m2_edge",
                "source": name,
            })
            counts[name] += 1
        buckets[name] = rows

    for name, rows in buckets.items():
        rows.sort(key=lambda r: hashlib.sha256(r["id"].encode()).hexdigest())
        cut = max(1, round(len(rows) * 0.1))
        print(f"{name}: {len(rows)} rows, train={len(rows) - cut} dev={cut}")

    # One combined train file is what the M2 trainer reads.
    train_rows = [r for rows in buckets.values() for r in rows[round(len(rows) * 0.1):]]
    dev_rows = [r for rows in buckets.values() for r in rows[: max(1, round(len(rows) * 0.1))]]
    for split, rows, name in (("train", train_rows, "m2.jsonl"), ("dev", dev_rows, "dev.jsonl")):
        target = out / split / name
        with target.open("w", encoding="utf-8", newline="\n") as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    print(f"total train={len(train_rows)} dev={len(dev_rows)} sources={dict(counts)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
