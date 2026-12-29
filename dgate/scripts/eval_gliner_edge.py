#!/usr/bin/env python3
"""Score the GLiNER ONNX model on a stratified edge sample.

    cd dgate && ../.venv/bin/python scripts/eval_gliner_edge.py \
        --model runs/m2/edge-epoch2/onnx/model.onnx \
        --edge data/dev500/dev500.jsonl \
        --out results/gliner-edge.jsonl --per-slice 100
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
V3 = ROOT


def load_infer():
    spec = importlib.util.spec_from_file_location("_gliner_infer", ROOT / "serve/gliner_infer.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True)
    parser.add_argument("--edge", default=str(ROOT / "data/dev500/dev500.jsonl"))
    parser.add_argument("--out", required=True)
    parser.add_argument("--per-slice", type=int, default=100)
    args = parser.parse_args()

    gliner = load_infer()
    inverse = {label: name for name, label in gliner.LABELS.items()}
    model = gliner.load(Path(args.model))

    by_slice: dict[str, list[dict]] = defaultdict(list)
    for line in Path(args.edge).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        by_slice[row.get("family") or row.get("slice") or "unknown"].append(row)

    selected = []
    for name in sorted(by_slice):
        rows = sorted(by_slice[name], key=lambda r: hashlib.sha256(str(r.get("id") or r.get("row_id")).encode()).hexdigest())
        selected.extend(rows[: args.per_slice])

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as handle:
        for row in selected:
            entities = model.predict_entities(row["text"], list(gliner.LABELS.values()), threshold=0.5)
            predicted = [
                {"type": inverse[e["label"]], "start": int(e["start"]), "end": int(e["end"]),
                 "detector": "gliner:pii_spans", "score": float(e.get("score", 0.0))}
                for e in entities if e["label"] in inverse
            ]
            gold = [
                {"type": s["type"], "start": int(s["start"]), "end": int(s["end"])}
                for s in row.get("spans") or []
                if str(s.get("action", "")).lower() != "allow"
            ]
            action = (row.get("label") or {}).get("action", "allow")
            handle.write(json.dumps({
                "id": row.get("id"),
                "text": row["text"],
                "spans": gold,
                "predicted_spans": predicted,
                "action": action,
                "predicted_action": "mask" if predicted else "allow",
                "slice": row.get("family") or row.get("slice"),
            }, ensure_ascii=False) + "\n")
    print(f"rows={len(selected)} out={out}")
    for name in sorted(by_slice):
        print(f"  {name}: {min(len(by_slice[name]), args.per_slice)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
