#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

PYTHON="${PYTHON:-python3}"
if [ ! -x .venv/bin/python ]; then
  "$PYTHON" -m venv .venv
fi
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[dev,models,slm]"
.venv/bin/python scripts/bootstrap.py
.venv/bin/python scripts/check_models.py
printf '\nSetup complete. Try:\n  .venv/bin/python ./dgate --text "email a@b.co" --json\n'
