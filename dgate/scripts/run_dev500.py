#!/usr/bin/env python3
"""Run v5.1 rules, GLiNER, Mobert8 and SLM over dev500 in one warm process.

    cd dgate && ../.venv/bin/python scripts/run_dev500.py

Writes per-layer prediction JSONL files compatible with ``eval.composed`` plus
a per-row timing file. The partial row store lets an interrupted run resume.
No raw text or raw values are written to results. Model paths use
DGATE_GLINER_ONNX, DGATE_SLM_BASE, DGATE_SLM_ADAPTER and DGATE_MOBERT8_RUN.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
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
from serve.slm_adapter import V51SlmGuard  # noqa: E402
from serve.mobert8_adapter import Mobert8Scorer  # noqa: E402
from serve.model_filter import clean_gliner_findings  # noqa: E402
from serve.fingerprints import artifact_fingerprint  # noqa: E402

GLINER_ONNX = Path(
    os.environ.get("DGATE_GLINER_ONNX") or ROOT / "runs/m2/edge-epoch2/onnx/model.onnx"
)
SLM_BASE = os.environ.get("DGATE_SLM_BASE") or "/home/vna/models/Qwen3.5-0.8B"
SLM_ADAPTER = Path(
    os.environ.get("DGATE_SLM_ADAPTER") or ROOT / "runs/slm/lora-v51-gc-2026-12-14"
)
MOBERT8_RUN = Path(
    os.environ.get("DGATE_MOBERT8_RUN") or ROOT / "runs/m1/control-2026-12-13"
)
GOLD = ROOT / "data/dev500/dev500.jsonl"
OUT_DIR = ROOT / "results"


def load_gliner():
    spec = importlib.util.spec_from_file_location("_gliner_infer", ROOT / "serve/gliner_infer.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.load(GLINER_ONNX), module.LABELS


def load_gold(path: Path) -> list[dict]:
    rows = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--gold", default=str(GOLD))
    parser.add_argument("--out-dir", default=str(OUT_DIR))
    parser.add_argument("--partial", default=str(OUT_DIR / "dev500-layers.partial.jsonl"))
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--fresh", action="store_true")
    parser.add_argument("--skip-slm", action="store_true")
    parser.add_argument("--skip-gliner", action="store_true")
    parser.add_argument("--skip-mobert8", action="store_true")
    args = parser.parse_args(argv)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    partial = Path(args.partial)
    meta_path = partial.with_suffix(partial.suffix + ".meta.json")
    if args.fresh and partial.exists():
        partial.unlink()
    if args.fresh and meta_path.exists():
        meta_path.unlink()

    gold_path = Path(args.gold)
    rows = load_gold(gold_path)
    if args.limit:
        rows = rows[: args.limit]
    meta = {
        "gold_sha256": hashlib.sha256(gold_path.read_bytes()).hexdigest(),
        "limit": int(args.limit),
        "skip_slm": bool(args.skip_slm),
        "skip_gliner": bool(args.skip_gliner),
        "skip_mobert8": bool(args.skip_mobert8),
        "gliner": str(GLINER_ONNX),
        "slm_base": SLM_BASE,
        "slm_adapter": str(SLM_ADAPTER),
        "gliner_fp": artifact_fingerprint([GLINER_ONNX]),
        "slm_adapter_fp": artifact_fingerprint([SLM_ADAPTER]),
        "slm_base_fp": artifact_fingerprint([
            Path(SLM_BASE) / name
            for name in ("config.json", "chat_template.jinja", "tokenizer_config.json")
        ]),
    }
    records = {}
    if partial.exists():
        if not meta_path.exists():
            raise SystemExit("partial exists without metadata; rerun with --fresh")
        previous = json.loads(meta_path.read_text(encoding="utf-8"))
        if previous != meta:
            raise SystemExit("partial metadata does not match this run; rerun with --fresh")
        for line_no, line in enumerate(partial.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SystemExit(f"corrupt partial line {line_no}; rerun with --fresh") from exc
            if not isinstance(rec, dict) or "id" not in rec:
                raise SystemExit(f"corrupt partial row {line_no}; rerun with --fresh")
            records[rec["id"]] = rec
    else:
        partial.write_text("", encoding="utf-8")
        meta_path.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    gold_ids = {str(row["id"]) for row in rows}
    if any(rid not in gold_ids for rid in records):
        raise SystemExit("partial contains IDs not in gold; rerun with --fresh")
    print(f"rows={len(rows)} already_done={len(records)}", flush=True)

    if any(row["id"] not in records for row in rows):
        t0 = time.perf_counter()
        gliner_model = gliner_labels = None
        if not args.skip_gliner:
            gliner_model, gliner_labels = load_gliner()
            print(f"gliner_load_ms={round((time.perf_counter() - t0) * 1000, 1)}", flush=True)
        gliner_inverse = {label: name for name, label in (gliner_labels or {}).items()}

        t0 = time.perf_counter()
        slm_guard = None
        if not args.skip_slm:
            slm_guard = V51SlmGuard(base=SLM_BASE, adapter=str(SLM_ADAPTER))
            print(f"slm_load_ms={round((time.perf_counter() - t0) * 1000, 1)}", flush=True)

        t0 = time.perf_counter()
        mobert8 = None
        if not args.skip_mobert8:
            mobert8 = Mobert8Scorer(run_dir=MOBERT8_RUN, mode="headtail", device="auto")
            print(f"mobert8_load_ms={round((time.perf_counter() - t0) * 1000, 1)}", flush=True)

        with partial.open("a", encoding="utf-8") as sink:
            for index, row in enumerate(rows, 1):
                row_id = str(row["id"])
                if row_id in records:
                    continue
                text = str(row["text"])
                timings = {}
                findings = {"rules": [], "gliner": [], "slm": []}
                errors = {}
                scores = {}

                t = time.perf_counter()
                try:
                    raw = filter_rule_findings(text, detect(text)) + scan_variants(text)
                    findings["rules"] = [
                        {
                            "type": f.type, "start": int(f.start), "end": int(f.end),
                            "detector": f.detector, "score": float(f.score),
                        }
                        for f in raw
                    ]
                except Exception as exc:  # fail closed at scan, keep going for eval
                    errors["rules"] = type(exc).__name__
                timings["rules_ms"] = round((time.perf_counter() - t) * 1000, 2)

                if gliner_model is not None:
                    t = time.perf_counter()
                    try:
                        found = []
                        for entity in gliner_model.predict_entities(
                            text, list(gliner_labels.values()), threshold=0.5
                        ):
                            if entity["label"] not in gliner_inverse:
                                continue
                            found.append({
                                "type": gliner_inverse[entity["label"]],
                                "start": int(entity["start"]),
                                "end": int(entity["end"]),
                                "detector": "gliner:pii_spans",
                                "score": float(entity.get("score", 0.0)),
                            })
                        findings["gliner"] = clean_gliner_findings(text, found)
                    except Exception as exc:
                        errors["gliner"] = type(exc).__name__
                    timings["gliner_ms"] = round((time.perf_counter() - t) * 1000, 2)

                if mobert8 is not None:
                    t = time.perf_counter()
                    try:
                        scores = mobert8.score(text)
                    except Exception as exc:
                        errors["mobert8"] = type(exc).__name__
                    timings["mobert8_ms"] = round((time.perf_counter() - t) * 1000, 2)

                if slm_guard is not None:
                    t = time.perf_counter()
                    try:
                        findings["slm"] = [
                            {
                                "type": f.type, "start": int(f.start), "end": int(f.end),
                                "detector": "slm:slm", "score": float(f.score),
                            }
                            for f in slm_guard.scan(text)
                        ]
                    except Exception as exc:
                        errors["slm"] = type(exc).__name__
                    timings["slm_ms"] = round((time.perf_counter() - t) * 1000, 2)

                rec = {
                    "id": row_id,
                    "bytes": len(text.encode("utf-8")),
                    "findings": findings,
                    "mobert8": scores,
                    "timings": timings,
                    "errors": errors,
                }
                records[row_id] = rec
                sink.write(json.dumps(rec, ensure_ascii=True) + "\n")
                sink.flush()
                if index % 10 == 0 or index == len(rows):
                    print(
                        f"{index}/{len(rows)} id={row_id} "
                        f"rules={timings.get('rules_ms')}ms "
                        f"gliner={timings.get('gliner_ms')}ms "
                        f"slm={timings.get('slm_ms')}ms "
                        f"mobert8={timings.get('mobert8_ms')}ms",
                        flush=True,
                    )

    ordered = [records[str(row["id"])] for row in rows if str(row["id"]) in records]
    if len(ordered) != len(rows):
        raise SystemExit(f"incomplete run: {len(ordered)}/{len(rows)} rows")
    rules_path = out_dir / "dev500-rules.jsonl"
    gliner_path = out_dir / "dev500-gliner.jsonl"
    slm_path = out_dir / "dev500-slm.jsonl"
    mobert8_path = out_dir / "dev500-mobert8.jsonl"
    timings_path = out_dir / "dev500-timings.jsonl"
    tmp = {p: p.with_suffix(p.suffix + ".tmp") for p in (rules_path, gliner_path, slm_path, mobert8_path, timings_path)}
    with (
        tmp[rules_path].open("w", encoding="utf-8") as fr,
        tmp[gliner_path].open("w", encoding="utf-8") as fg,
        tmp[slm_path].open("w", encoding="utf-8") as fs,
        tmp[mobert8_path].open("w", encoding="utf-8") as fm,
        tmp[timings_path].open("w", encoding="utf-8") as ft,
    ):
        for rec in ordered:
            for name, handle in (("rules", fr), ("gliner", fg), ("slm", fs)):
                handle.write(json.dumps({
                    "id": rec["id"],
                    "findings": rec.get("findings", {}).get(name, []),
                    **({"error": rec["errors"][name]} if name in rec.get("errors", {}) else {}),
                }, ensure_ascii=True) + "\n")
            fm.write(json.dumps({
                "row_id": rec["id"],
                "scores": rec.get("mobert8", {}),
            }, ensure_ascii=True) + "\n")
            ft.write(json.dumps({
                "id": rec["id"],
                "bytes": rec.get("bytes"),
                "timings": rec.get("timings", {}),
                "errors": rec.get("errors", {}),
            }, ensure_ascii=True) + "\n")
    for final, source in tmp.items():
        source.replace(final)
    print(f"wrote {len(ordered)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
