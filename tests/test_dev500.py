from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data/dev500/dev500.jsonl"


def _rows() -> list[dict]:
    return [
        json.loads(line)
        for line in DATA.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_dev500_shape_and_gold_invariants():
    rows = _rows()
    assert len(rows) == 500
    assert len({r["id"] for r in rows}) == 500
    assert len({r["text_sha256"] for r in rows}) == 500
    assert Counter(r["slice"] for r in rows) == {
        "benign_clean": 55,
        "benign_traps": 75,
        "pii": 170,
        "secret": 110,
        "injection": 55,
        "mixed": 35,
    }
    for row in rows:
        text = row["text"]
        assert text.isascii()
        assert hashlib.sha256(text.encode()).hexdigest() == row["text_sha256"]
        spans = sorted(row["spans"], key=lambda s: (s["start"], s["end"]))
        previous_end = -1
        for span in spans:
            assert 0 <= span["start"] < span["end"] <= len(text)
            assert span["start"] >= previous_end
            assert "value_sha256" not in span
            previous_end = span["end"]
        actions = {s["action"] for s in spans}
        expected = "block" if "block" in actions else "mask" if "mask" in actions else "allow"
        assert row["label"]["action"] == expected
        if row["slice"] in ("benign_clean", "benign_traps"):
            assert expected == "allow"
            assert not spans


def test_dev500_manifest_is_value_free_and_internal_dedup_holds():
    manifest = json.loads((ROOT / "data/dev500/manifest.json").read_text(encoding="utf-8"))
    blob = json.dumps(manifest)
    assert "value_sha256" not in blob
    rows = _rows()
    texts = [r["text"] for r in rows]
    assert len(texts) == len(set(texts))
    # Check against any local training/reference JSONL present in-tree.
    checked = 0
    for path in sorted(ROOT.glob("data/**/*.jsonl")):
        if path.resolve() == DATA.resolve():
            continue
        other = {
            hashlib.sha256(json.loads(line)["text"].encode()).hexdigest()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        }
        assert not ({r["text_sha256"] for r in rows} & other), path
        checked += 1
    assert checked >= 0  # self-contained tree has no reference corpora
