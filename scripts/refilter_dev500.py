#!/usr/bin/env python3
"""Refilter dev500 layer predictions after rule/GLiNER/SLM fixes.

Rules and SLM are recomputed for every row (validation changes can both add
and remove findings), GLiNER findings are re-filtered with the shared model
filter, and Mobert8 scores are left unchanged.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rules.detect import detect  # noqa: E402
from serve.rule_filter import filter_rule_findings  # noqa: E402
from serve.rule_extra import scan_variants  # noqa: E402
from serve.model_filter import clean_gliner_findings  # noqa: E402
from serve.slm_adapter import V51SlmGuard  # noqa: E402

SLM_BASE = os.environ.get("DGATE_SLM_BASE") or str(ROOT / "models/Qwen3.5-0.8B")
SLM_ADAPTER = Path(
    os.environ.get("DGATE_SLM_ADAPTER") or ROOT / "models/slm-lora"
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--gold", default=str(ROOT / "data/dev500/dev500.jsonl"))
    parser.add_argument("--partial", default=str(ROOT / "results/dev500-layers.partial.jsonl"))
    parser.add_argument("--out-dir", default=str(ROOT / "results"))
    args = parser.parse_args(argv)

    gold = [json.loads(line) for line in Path(args.gold).read_text(encoding="utf-8").splitlines() if line.strip()]
    by_id = {r["id"]: r for r in gold}
    records = {}
    for line in Path(args.partial).read_text(encoding="utf-8").splitlines():
        if line.strip():
            rec = json.loads(line)
            records[rec["id"]] = rec
    unknown = sorted(set(records) - set(by_id))
    if unknown:
        raise SystemExit(
            "partial contains IDs not in gold: " + ", ".join(unknown[:5])
        )

    print(f"rows={len(records)} slm_rerun={len(records)}", flush=True)
    guard = V51SlmGuard(base=SLM_BASE, adapter=str(SLM_ADAPTER))

    for index, rid in enumerate(sorted(records), 1):
        rec = records[rid]
        row = by_id[rid]
        text = str(row["text"])
        # rules
        t0 = time.perf_counter()
        try:
            raw = filter_rule_findings(text, detect(text)) + scan_variants(text)
            rec["findings"]["rules"] = [
                {"type": f.type, "start": int(f.start), "end": int(f.end),
                 "detector": f.detector, "score": float(f.score)}
                for f in raw
            ]
            rec["errors"].pop("rules", None)
        except Exception as exc:
            rec["findings"]["rules"] = []
            rec["errors"]["rules"] = type(exc).__name__
        rec["timings"]["rules_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        # gliner
        rec["findings"]["gliner"] = clean_gliner_findings(text, rec["findings"].get("gliner", []))
        # slm
        if guard is not None:
            t0 = time.perf_counter()
            try:
                rec["findings"]["slm"] = [
                    {"type": f.type, "start": int(f.start), "end": int(f.end),
                     "detector": "slm:slm", "score": float(f.score)}
                    for f in guard.scan(text)
                ]
                rec["errors"].pop("slm", None)
            except Exception as exc:
                rec["findings"]["slm"] = []
                rec["errors"]["slm"] = type(exc).__name__
            rec["timings"]["slm_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        if index % 25 == 0 or index == len(records):
            print(f"refilter {index}/{len(records)}", flush=True)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    with (
        (out_dir / "dev500-rules.jsonl").open("w", encoding="utf-8") as fr,
        (out_dir / "dev500-gliner.jsonl").open("w", encoding="utf-8") as fg,
        (out_dir / "dev500-slm.jsonl").open("w", encoding="utf-8") as fs,
        (out_dir / "dev500-mobert8.jsonl").open("w", encoding="utf-8") as fm,
        (out_dir / "dev500-timings.jsonl").open("w", encoding="utf-8") as ft,
        (out_dir / "dev500-layers.partial.jsonl").open("w", encoding="utf-8") as fp,
    ):
        for row in gold:
            rec = records.get(row["id"])
            if rec is None:
                continue
            fp.write(json.dumps(rec, ensure_ascii=True) + "\n")
            for name, handle in (("rules", fr), ("gliner", fg), ("slm", fs)):
                payload = {"id": rec["id"], "findings": rec["findings"].get(name, [])}
                if name in rec.get("errors", {}):
                    payload["error"] = rec["errors"][name]
                handle.write(json.dumps(payload, ensure_ascii=True) + "\n")
            fm.write(json.dumps({"row_id": rec["id"], "scores": rec.get("mobert8", {})}) + "\n")
            ft.write(json.dumps({
                "id": rec["id"], "bytes": rec.get("bytes"),
                "timings": rec.get("timings", {}), "errors": rec.get("errors", {}),
            }) + "\n")
    print("refilter done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
