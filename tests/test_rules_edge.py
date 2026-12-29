from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_rules_runner_emits_a_finding(tmp_path):
    rows = tmp_path / "rows.jsonl"
    out = tmp_path / "out.jsonl"
    rows.write_text(json.dumps({"id": "r1", "text": "mail a@b.co"}) + "\n", encoding="utf-8")
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/run_rules_edge.py"),
            "--rows",
            str(rows),
            "--out",
            str(out),
        ],
        check=True,
        cwd=ROOT,
    )
    record = json.loads(out.read_text(encoding="utf-8").splitlines()[0])
    assert record["id"] == "r1"
    assert any(finding["type"] == "EMAIL" for finding in record["findings"])
