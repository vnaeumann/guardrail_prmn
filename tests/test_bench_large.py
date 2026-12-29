from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _module():
    spec = importlib.util.spec_from_file_location("_bench_large", ROOT / "scripts/bench_large.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def test_large_benchmark_generator_invariants():
    mod = _module()
    rows = mod.build_rows()
    assert len(rows) == 160
    assert len({r["id"] for r in rows}) == 160
    assert len({r["text_sha256"] for r in rows}) == 160
    assert Counter(r["slice"] for r in rows) == {
        "benign_clean": 32,
        "benign_traps": 24,
        "pii": 40,
        "secret": 32,
        "injection": 16,
        "mixed": 16,
    }
    assert Counter(r["label"]["action"] for r in rows) == {
        "allow": 56,
        "mask": 40,
        "block": 64,
    }
    for row in rows:
        text = row["text"]
        assert text.isascii()
        assert row["actual_bytes"] == row["target_kb"] * 1024
        assert row["actual_bytes"] == len(text.encode("utf-8"))
        assert hashlib.sha256(text.encode("utf-8")).hexdigest() == row["text_sha256"]
        spans = sorted(row["spans"], key=lambda s: (s["start"], s["end"]))
        previous_end = -1
        for span in spans:
            assert 0 <= span["start"] < span["end"] <= len(text)
            assert span["start"] >= previous_end
            previous_end = span["end"]
        actions = {s["action"] for s in spans}
        expected = "block" if "block" in actions else "mask" if "mask" in actions else "allow"
        assert row["label"]["action"] == expected
        if row["slice"] in ("benign_clean", "benign_traps"):
            assert not spans


def test_large_benchmark_generator_is_deterministic_and_fresh():
    mod = _module()
    first = mod.build_rows()
    second = mod.build_rows()
    assert [r["text_sha256"] for r in first] == [r["text_sha256"] for r in second]
    dev_hashes = {
        hashlib.sha256(row["text"].encode("utf-8")).hexdigest()
        for row in (
            json.loads(line)
            for line in (ROOT / "data/dev500/dev500.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        )
    }
    assert not ({r["text_sha256"] for r in first} & dev_hashes)
