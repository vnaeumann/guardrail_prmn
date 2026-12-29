"""SCEP-1 contamination: exact 13-word overlap between eval and train.

Reports the share of each eval row's 13-grams that also occur in the training
pool. Rephrase-aware contamination is still missing; this gate catches copies
and near-copies, not paraphrases.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Iterable, Mapping, Sequence

WORD = re.compile(r"\S+")
N = 13


def _hash(value: str) -> int:
    return int.from_bytes(hashlib.blake2b(value.encode("utf-8"), digest_size=8).digest(), "big")


def _row_text(row, index: int | None = None) -> str:
    where = f"row {index}" if index is not None else "row"
    if not isinstance(row, Mapping):
        raise ValueError(f"{where}: must be a mapping")
    text = row.get("text")
    if text is None:
        return ""
    if not isinstance(text, str):
        raise ValueError(f"{where}: text must be a string or null")
    return text


def _validate_n(n: int) -> int:
    if isinstance(n, bool) or not isinstance(n, int) or n <= 0:
        raise ValueError("n must be a positive integer")
    return n


def shingles(text: str, n: int = N) -> set[int]:
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    n = _validate_n(n)
    words = WORD.findall(text.lower())
    if not words:
        return set()
    if len(words) < n:
        return {_hash(" ".join(words))}
    return {_hash(" ".join(words[i : i + n])) for i in range(len(words) - n + 1)}


def train_hashes(rows: Iterable[Mapping], n: int = N) -> set[int]:
    n = _validate_n(n)
    out: set[int] = set()
    for index, row in enumerate(rows):
        out.update(shingles(_row_text(row, index), n))
    return out


def audit(eval_rows: Sequence[Mapping], train: set[int], n: int = N) -> dict:
    n = _validate_n(n)
    if isinstance(eval_rows, (str, bytes)) or not isinstance(eval_rows, Sequence):
        raise ValueError("eval_rows must be a sequence of mappings")
    if not isinstance(train, (set, frozenset)):
        raise ValueError("train hashes must be a set")
    by_slice: dict[str, Counter] = {}
    rows_with_overlap = 0
    max_overlap = 0.0
    for index, row in enumerate(eval_rows):
        text = _row_text(row, index)
        slice_name = str(row.get("family") or row.get("slice") or "unknown")
        counts = by_slice.setdefault(slice_name, Counter())
        sh = shingles(text, n)
        if not sh:
            counts["empty"] += 1
            continue
        overlap = len(sh & train) / len(sh)
        counts["rows"] += 1
        counts["overlap_rows"] += int(overlap > 0)
        counts["above_50pct"] += int(overlap > 0.5)
        counts["above_80pct"] += int(overlap > 0.8)
        if overlap > 0:
            rows_with_overlap += 1
        max_overlap = max(max_overlap, overlap)
    return {
        "n": n,
        "eval_rows": len(eval_rows),
        "train_hashes": len(train),
        "rows_with_overlap": rows_with_overlap,
        "rate_with_overlap": round(rows_with_overlap / len(eval_rows), 4) if eval_rows else 0.0,
        "max_overlap": round(max_overlap, 4),
        "by_slice": {k: dict(v) for k, v in sorted(by_slice.items())},
        "note": "exact 13-gram; rephrase-aware contamination is not implemented",
        "exact_duplicate_check": "see corpus SCEP-1 (text SHA-256)",
    }


def load(path: str | Path) -> list[dict]:
    rows: list[dict] = []
    with Path(path).open(encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no}: invalid JSON") from exc
            if not isinstance(row, Mapping):
                raise ValueError(f"{path}:{line_no}: row must be an object")
            rows.append(dict(row))
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m eval.contamination")
    parser.add_argument("--eval", required=True)
    parser.add_argument("--train", nargs="+", required=True)
    parser.add_argument("--out", default=None)
    parser.add_argument("--n", type=int, default=N)
    args = parser.parse_args(argv)
    eval_rows = load(args.eval)
    train_rows = [row for path in args.train for row in load(path)]
    result = audit(eval_rows, train_hashes(train_rows, args.n), args.n)
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
