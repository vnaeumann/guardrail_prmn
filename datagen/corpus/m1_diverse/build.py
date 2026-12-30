"""M1 diverse mix: v3 seed 1 + a mode-balanced slice of the v4.5 2-128 KB corpus.

Archive-only builder: requires the local archive corpora, which are not shipped
in a fresh clone.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
V3 = ROOT / "archive/v3/data/train/m1.jsonl"
V45 = ROOT / "archive/v4.5/data/generated/train/v45-train.jsonl"
OUT = ROOT / "data/generated/m1-diverse/train/m1.jsonl"
PER_MODE = 200


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def main() -> int:
    seen: set[str] = set()
    rows: list[dict] = []
    for path in (V3, V45):
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                row = json.loads(line)
                key = digest(row["text"])
                if key in seen:
                    continue
                seen.add(key)
                rows.append(row)

    # The v4.5 rows are build-heavy; keep at most 200 per mode so the mix does
    # not make the already-weak mode head worse.
    by_mode: dict[str, list[dict]] = defaultdict(list)
    base: list[dict] = []
    for row in rows:
        source = row.get("labels", {}).get("domain")
        if row.get("provider") == "template" and row.get("size_kb"):
            by_mode[row.get("labels", {}).get("mode", "unknown")].append(row)
        else:
            base.append(row)

    selected = list(base)
    for mode in sorted(by_mode):
        part = sorted(by_mode[mode], key=lambda r: hashlib.sha256(r["text"].encode()).hexdigest())
        selected.extend(part[:PER_MODE])

    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8", newline="\n") as handle:
        for row in selected:
            handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")

    modes = Counter(r.get("labels", {}).get("mode") for r in selected)
    print(f"rows={len(selected)} base={len(base)} v45={len(selected) - len(base)}")
    print("modes:", dict(sorted(modes.items())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
