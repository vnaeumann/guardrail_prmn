from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_fake_slm_runner(tmp_path):
    out = tmp_path / "slm.jsonl"
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/run_slm_edge.py"),
            "--fake",
            "--per-slice",
            "1",
            "--out",
            str(out),
        ],
        check=True,
        cwd=ROOT,
    )
    rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(rows) == 6
    assert all("error" not in row for row in rows)
    assert all(row["findings"] == [] for row in rows)
