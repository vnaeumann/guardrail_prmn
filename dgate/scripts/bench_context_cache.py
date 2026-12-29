#!/usr/bin/env python3
"""Measure approved-context prefix cache on a growing benign context.

Builds a ~16 KB benign developer context, appends a support-ticket suffix
(email + phone) so the full path runs SLM over the whole context, and compares:

  * full scan of prefix+suffix without a cache
  * cached scan: prefix approved first, combined prompt scans only overlap+suffix

Writes results/context-cache-bench.json. No raw values are written.
Model paths use DGATE_GLINER_ONNX, DGATE_SLM_BASE, DGATE_SLM_ADAPTER and
DGATE_MOBERT8_RUN when set.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rules.detect import detect  # noqa: E402
from serve.app import DetectorSet, scan  # noqa: E402
from serve.cascade import decide_gate  # noqa: E402
from serve.context_cache import ContextCache  # noqa: E402
from serve.fingerprints import artifact_fingerprint  # noqa: E402
from serve.mobert8_adapter import Mobert8Scorer, mobert8_severity  # noqa: E402
from serve.model_filter import clean_gliner_findings  # noqa: E402
from serve.rule_extra import scan_variants  # noqa: E402
from serve.rule_filter import filter_rule_findings  # noqa: E402
from serve.slm_adapter import V51SlmGuard  # noqa: E402
from serve.window_cache import M1ScoreCache  # noqa: E402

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
SUFFIX = "\nSupport ticket: contact person@example.org or +91 98765 43210."


def load_gliner():
    spec = importlib.util.spec_from_file_location("_gliner_infer", ROOT / "serve/gliner_infer.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.load(GLINER_ONNX), module.LABELS


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-bytes", type=int, default=16384)
    parser.add_argument("--out", default=str(ROOT / "results/context-cache-bench.json"))
    args = parser.parse_args()

    gold = [json.loads(l) for l in GOLD.read_text(encoding="utf-8").splitlines() if l.strip()]
    allowed = [r["text"] for r in gold if r["slice"] == "benign_clean"]
    prefix = ""
    for text in allowed:
        if len(prefix.encode()) >= args.target_bytes:
            break
        prefix += ("\n\n" if prefix else "") + text
    if len(prefix.encode()) < args.target_bytes:
        prefix = (prefix + "\n") * (args.target_bytes // max(1, len(prefix.encode())) + 1)
    prefix = prefix[: args.target_bytes]
    if prefix and prefix[-1] != "\n":
        prefix = prefix.rsplit("\n", 1)[0] + "\n"

    gliner_model, gliner_labels = load_gliner()
    inverse = {label: name for name, label in gliner_labels.items()}
    slm = V51SlmGuard(base=SLM_BASE, adapter=str(SLM_ADAPTER))
    mobert8 = Mobert8Scorer(run_dir=MOBERT8_RUN, mode="headtail", device="auto")

    def rules_detector(text: str) -> list[dict]:
        return [
            {"type": f.type, "start": int(f.start), "end": int(f.end),
             "detector": f.detector, "score": float(f.score)}
            for f in filter_rule_findings(text, detect(text)) + scan_variants(text)
        ]

    def gliner_detector(text: str) -> list[dict]:
        entities = gliner_model.predict_entities(text, list(gliner_labels.values()), threshold=0.5)
        found = [
            {"type": inverse[e["label"]], "start": int(e["start"]), "end": int(e["end"]),
             "detector": "gliner:pii_spans", "score": float(e.get("score", 0.0))}
            for e in entities if e["label"] in inverse
        ]
        return clean_gliner_findings(text, found)

    def slm_detector(text: str) -> list[dict]:
        return [
            {"type": f.type, "start": int(f.start), "end": int(f.end),
             "detector": "slm:slm", "score": float(f.score)}
            for f in slm.scan(text)
        ]

    thresholds = mobert8.thresholds
    m1_cache = M1ScoreCache(max_entries=128)
    m1_fp = artifact_fingerprint([mobert8.run_dir / "onnx", mobert8.run_dir / "best/model.pt"])

    def prompt_severity(text: str) -> dict:
        cached = m1_cache.get(text, m1_fp)
        if cached is None:
            cached = mobert8.score(text)
            m1_cache.put(text, m1_fp, cached)
        return mobert8_severity(cached, thresholds)

    def gate(text: str, fast: list) -> bool:
        return decide_gate(
            text, fast, profile="code", costs=ROOT / "policy/costs.yaml",
            m1_severity=prompt_severity,
        ).run_slm

    detectors = DetectorSet(rules=rules_detector, gliner=gliner_detector, slm=slm_detector)
    costs = ROOT / "policy/costs.yaml"

    def reset_score_caches() -> None:
        if getattr(slm, "window_cache", None) is not None:
            slm.window_cache.clear()
        m1_cache.clear()

    combined = prefix + SUFFIX
    # Warm up every model path (including SLM) before timing.
    warm = "Support ticket: contact person@example.org or +91 98765 43210."
    scan(warm, "code", detectors, costs, slm_gate=gate)
    scan(prefix, "code", detectors, costs, slm_gate=gate)

    trials = []
    last_stats = None
    last_result = None
    for _ in range(5):
        reset_score_caches()
        t0 = time.perf_counter()
        full = scan(combined, "code", detectors, costs, slm_gate=gate)
        full_ms = round((time.perf_counter() - t0) * 1000, 2)
        cache = ContextCache(overlap_chars=512, engine_fingerprint="test-fp")
        reset_score_caches()
        t0 = time.perf_counter()
        prefix_result = scan(prefix, "code", detectors, costs, slm_gate=gate, context_cache=cache)
        prefix_ms = round((time.perf_counter() - t0) * 1000, 2)
        reset_score_caches()
        t0 = time.perf_counter()
        cached = scan(combined, "code", detectors, costs, slm_gate=gate, context_cache=cache)
        cached_ms = round((time.perf_counter() - t0) * 1000, 2)
        if prefix_result["action"] != "allow":
            raise RuntimeError(f"prefix was not approved: {prefix_result['action']}")
        if not cached.get("cache", {}).get("hit"):
            raise RuntimeError("cached delta scan did not hit the context cache")
        if cached["action"] != full["action"]:
            raise RuntimeError("cached action differs from full scan")
        trials.append({
            "full_ms": full_ms, "prefix_approve_ms": prefix_ms,
            "cached_delta_ms": cached_ms,
        })
        last_stats = cache.snapshot()
        last_result = cached
    full_ms = round(statistics.median([t["full_ms"] for t in trials]), 2)
    prefix_ms = round(statistics.median([t["prefix_approve_ms"] for t in trials]), 2)
    cached_ms = round(statistics.median([t["cached_delta_ms"] for t in trials]), 2)
    stats = last_stats
    # Isolated SLM window cache: cold scan versus immediate repeat.
    reset_score_caches()
    t0 = time.perf_counter()
    slm_cold = slm.scan(combined)
    slm_cold_ms = round((time.perf_counter() - t0) * 1000, 2)
    t0 = time.perf_counter()
    slm_cached = slm.scan(combined)
    slm_cached_ms = round((time.perf_counter() - t0) * 1000, 2)
    out = {
        "prefix_bytes": len(prefix.encode()),
        "suffix_bytes": len(SUFFIX.encode()),
        "combined_bytes": len(combined.encode()),
        "prefix_action": prefix_result["action"],
        "full_action": full["action"],
        "cached_action": cached["action"],
        "full_ms": full_ms,
        "prefix_approve_ms": prefix_ms,
        "cached_delta_ms": cached_ms,
        "latency_speedup_vs_full": round(full_ms / cached_ms, 3) if cached_ms else None,
        "same_action": full["action"] == cached["action"],
        "cache": cached.get("cache"),
        "stats": stats,
        "trials": trials,
        "slm_window_cache": slm.cache_stats(),
        "slm_cold_scan_ms": slm_cold_ms,
        "slm_cached_scan_ms": slm_cached_ms,
        "slm_cold_findings": len(slm_cold),
        "slm_cached_findings": len(slm_cached),
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
