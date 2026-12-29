from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_cli_rules_only_runs_without_model_artifacts():
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "dgate"),
            "--no-gliner",
            "--no-slm",
            "--no-mobert8",
            "--text",
            "email a@b.co",
            "--json",
        ],
        check=True,
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    result = json.loads(proc.stdout)
    assert result["action"] == "mask"
    assert not result.get("error")
    assert any(finding["type"] == "EMAIL" for finding in result["findings"])
