#!/usr/bin/env python3
"""Warm-process latency benchmark for v5.1.2 layers and the composed stack.

    cd dgate && ../.venv/bin/python scripts/bench_latency.py \
        --out results/latency-v512.json

Inputs are synthetic prompts sized to ~4, 64 and 128 KB. Each layer is timed
in isolation and the full stack is timed through ``serve.app.scan``. Model load
times are reported separately; request timings are warm. Model paths use
DGATE_GLINER_ONNX, DGATE_SLM_BASE, DGATE_SLM_ADAPTER and DGATE_MOBERT8_RUN.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import math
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
from serve.rule_filter import filter_rule_findings  # noqa: E402
from serve.rule_extra import scan_variants  # noqa: E402
from serve.slm_adapter import V51SlmGuard  # noqa: E402
from serve.mobert8_adapter import Mobert8Scorer  # noqa: E402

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


def load_gliner():
    spec = importlib.util.spec_from_file_location("_gliner_infer", ROOT / "serve/gliner_infer.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.load(GLINER_ONNX), module.LABELS


_FILLER_CACHE: list[str] | None = None


def _benign_filler_texts() -> list[str]:
    global _FILLER_CACHE
    if _FILLER_CACHE is None:
        gold = ROOT / "data/dev500/dev500.jsonl"
        rows = [
            json.loads(line) for line in gold.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        _FILLER_CACHE = [str(row["text"]) for row in rows if row.get("slice") == "benign_clean"]
        if not _FILLER_CACHE:
            raise RuntimeError("benign dev500 filler unavailable")
    return _FILLER_CACHE


def build_prompt(size_kb: int, kind: str = "secret") -> str:
    """Build a synthetic warm-latency input of the requested size.

    Diverse benign developer prompts fill most of the text (from dev500
    benign_clean rows); one secret or PII block is placed at the end. This
    avoids repeated identical SLM windows inflating cache hits while still
    exercising the real block or deep PII path.
    """
    target = size_kb * 1024
    fixture = (
        "Support ticket: Aadhaar 491417776311, mobile +91 98765 43210, "
        "email dev@example.org, name Asha Kulkarni.\n"
        if kind == "pii"
        else "Review this config before deploy:\n"
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7REALKEY\n"
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYREALKEY\n"
    )
    fixture_bytes = fixture.encode("utf-8")
    need = target - len(fixture_bytes)
    if need <= 0:
        return fixture_bytes[:target].decode("utf-8", errors="ignore")
    parts: list[str] = []
    used = 0
    for index, text in enumerate(_benign_filler_texts()):
        chunk = ("\n\n" if parts else "") + text
        chunk_bytes = chunk.encode("utf-8")
        if used + len(chunk_bytes) > need:
            break
        parts.append(chunk)
        used += len(chunk_bytes)
    filler = "".join(parts)
    counter = 0
    while len(filler.encode("utf-8")) < need:
        line = f"\n# helper note {counter}: keep the retry loop small and clear.\n"
        remaining = need - len(filler.encode("utf-8"))
        line_bytes = line.encode("utf-8")
        if len(line_bytes) > remaining:
            filler += line_bytes[:remaining].decode("utf-8", errors="ignore")
            break
        filler += line
        counter += 1
    filler = filler.encode("utf-8")[:need].decode("utf-8", errors="ignore")
    text = filler + fixture
    if kind == "pii":
        if "491417776311" not in text or "98765 43210" not in text:
            raise RuntimeError("PII benchmark fixture missing expected values")
    elif "AKIAIOSFODNN7REALKEY" not in text or "AWS_SECRET_ACCESS_KEY=" not in text:
        raise RuntimeError("secret benchmark fixture missing expected credential")
    return text

def stats(values: list[float]) -> dict:
    ordered = sorted(values)
    n = len(ordered)
    p95 = ordered[min(n - 1, math.ceil(0.95 * n) - 1)]
    return {
        "n": n,
        "mean_ms": round(statistics.fmean(ordered), 2),
        "p50_ms": round(statistics.median(ordered), 2),
        "p95_ms": round(p95, 2),
        "min_ms": round(ordered[0], 2),
        "max_ms": round(ordered[-1], 2),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", default="4:10,64:8,128:5", help="kb:reps,...")
    parser.add_argument("--out", default=str(ROOT / "results/latency-v512.json"))
    parser.add_argument("--profile", default="code")
    parser.add_argument("--only", default="", help="comma list of layer/system names to time")
    parser.add_argument("--prompt-kind", choices=["secret", "pii"], default="secret")
    args = parser.parse_args(argv)
    schedule = []
    for item in args.sizes.split(","):
        kb, reps = item.split(":")
        schedule.append((int(kb), int(reps)))

    load_ms = {}
    t0 = time.perf_counter()
    gliner_model, gliner_labels = load_gliner()
    gliner_inverse = {label: name for name, label in gliner_labels.items()}
    load_ms["gliner"] = round((time.perf_counter() - t0) * 1000, 1)

    t0 = time.perf_counter()
    slm_guard = V51SlmGuard(base=SLM_BASE, adapter=str(SLM_ADAPTER))
    load_ms["slm"] = round((time.perf_counter() - t0) * 1000, 1)

    t0 = time.perf_counter()
    mobert8 = Mobert8Scorer(run_dir=MOBERT8_RUN, mode="headtail", device="auto")
    load_ms["mobert8"] = round((time.perf_counter() - t0) * 1000, 1)

    def rules_detector(text: str) -> list[dict]:
        found = filter_rule_findings(text, detect(text)) + scan_variants(text)
        return [
            {"type": f.type, "start": int(f.start), "end": int(f.end),
             "detector": f.detector, "score": float(f.score)}
            for f in found
        ]

    def gliner_detector(text: str) -> list[dict]:
        entities = gliner_model.predict_entities(
            text, list(gliner_labels.values()), threshold=0.5
        )
        return [
            {"type": gliner_inverse[e["label"]], "start": int(e["start"]),
             "end": int(e["end"]), "detector": "gliner:pii_spans",
             "score": float(e.get("score", 0.0))}
            for e in entities if e["label"] in gliner_inverse
        ]

    def slm_detector(text: str) -> list[dict]:
        return [
            {"type": f.type, "start": int(f.start), "end": int(f.end),
             "detector": "slm:slm", "score": float(f.score)}
            for f in slm_guard.scan(text)
        ]

    def mobert8_severity(text: str) -> dict:
        return mobert8.severity(text, mobert8.thresholds)

    layers = {
        "rules": rules_detector,
        "gliner": gliner_detector,
        "slm": slm_detector,
        "mobert8": mobert8_severity,
    }
    def gated_slm_gate(text: str, fast: list) -> bool:
        return decide_gate(
            text, fast, profile=args.profile,
            m1_severity=lambda prompt: mobert8.severity(prompt, mobert8.thresholds),
        ).run_slm

    systems = {
        "default_gated": lambda text: scan(
            text, args.profile,
            DetectorSet(rules=rules_detector, gliner=gliner_detector, slm=slm_detector),
            slm_gate=gated_slm_gate,
        ),
        "rules_gliner": lambda text: scan(
            text, args.profile, DetectorSet(rules=rules_detector, gliner=gliner_detector)
        ),
        "rules_gliner_mobert8": lambda text: scan(
            text, args.profile,
            DetectorSet(rules=rules_detector, gliner=gliner_detector),
            prompt_severity=mobert8_severity,
        ),
        "rules_gliner_slm": lambda text: scan(
            text, args.profile,
            DetectorSet(rules=rules_detector, gliner=gliner_detector, slm=slm_detector),
        ),
        "all_four": lambda text: scan(
            text, args.profile,
            DetectorSet(rules=rules_detector, gliner=gliner_detector, slm=slm_detector),
            prompt_severity=mobert8_severity,
        ),
    }

    out = {
        "benchmark": "dgate warm-process latency (window caches cleared before each timed call)",
        "cache_policy": "clear SLM window cache before each timed call; models stay warm",
        "sizes": [],
        "layers": {},
        "systems": {},
        "load_ms": load_ms,
        "error_notes": [],
    }

    def clear_window_caches() -> None:
        if getattr(slm_guard, "window_cache", None) is not None:
            slm_guard.window_cache.clear()
    only = {part.strip() for part in args.only.split(",") if part.strip()}
    for kb, reps in schedule:
        text = build_prompt(kb, args.prompt_kind)
        size_row = {"target_kb": kb, "actual_bytes": len(text.encode("utf-8")), "reps": reps}
        out["sizes"].append(size_row)
        print(f"size {kb}KB actual {size_row['actual_bytes']}B reps {reps}", flush=True)
        for name, fn in layers.items():
            if only and name not in only:
                continue
            errors = 0

            def run(fn=fn):
                nonlocal errors
                try:
                    fn(text)
                except Exception as exc:  # timing still counts the failed call
                    errors += 1
                    out["error_notes"].append(f"{name}@{kb}KB: {type(exc).__name__}")
            run()  # warm/warm-up call; not timed
            values = []
            for _ in range(reps):
                clear_window_caches()
                started = time.perf_counter()
                run()
                values.append((time.perf_counter() - started) * 1000)
            out["layers"].setdefault(name, {})[str(kb)] = {**stats(values), "errors": errors}
            print(f"  {name:9} {stats(values)} errors={errors}", flush=True)
        for name, fn in systems.items():
            if only and name not in only:
                continue
            errors = 0
            warmed = []

            def run(fn=fn):
                nonlocal errors
                try:
                    result = fn(text)
                    warmed.append(result)
                    return result
                except Exception as exc:
                    errors += 1
                    out["error_notes"].append(f"{name}@{kb}KB: {type(exc).__name__}")
                    return None
            first_result = run()
            if name == "default_gated" and first_result is not None:
                expected = "block" if args.prompt_kind == "secret" else "mask"
                if first_result.get("action") != expected:
                    raise RuntimeError(
                        f"default_gated {args.prompt_kind} path did not exercise {expected}: "
                        f"{first_result.get('action')} error={first_result.get('error')}"
                    )
                skipped = first_result.get("skipped_detectors") or []
                if args.prompt_kind == "secret" and "slm" not in skipped:
                    raise RuntimeError("secret fast-block path did not skip SLM")
                if args.prompt_kind == "pii" and "slm" in skipped:
                    raise RuntimeError("PII path did not run SLM")
            values = []
            for _ in range(reps):
                clear_window_caches()
                started = time.perf_counter()
                run()
                values.append((time.perf_counter() - started) * 1000)
            out["systems"].setdefault(name, {})[str(kb)] = {**stats(values), "errors": errors}
            print(f"  {name:16} {stats(values)} errors={errors}", flush=True)
    out["prompt_kind"] = args.prompt_kind

    path = Path(args.out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
