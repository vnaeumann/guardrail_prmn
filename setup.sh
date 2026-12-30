#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

RULES_ONLY=0
case "${1:-}" in
  "") ;;
  --rules-only) RULES_ONLY=1 ;;
  *)
    echo "usage: ./setup.sh [--rules-only]" >&2
    exit 2
    ;;
esac

PYTHON="${PYTHON:-python3}"
if [ ! -x .venv/bin/python ]; then
  "$PYTHON" -m venv .venv
fi
.venv/bin/python -m pip install --upgrade pip
if [ "$RULES_ONLY" -eq 1 ]; then
  .venv/bin/python -m pip install -e ".[dev]"
  printf '\nRules-only setup complete. Try:\n  .venv/bin/python ./dgate --no-gliner --no-slm --no-mobert8 --text "email a@b.co" --json\n'
  exit 0
fi

.venv/bin/python -m pip install -e ".[dev,models,slm]"
.venv/bin/python scripts/bootstrap.py
.venv/bin/python scripts/check_models.py
printf '\nSetup complete. Try:\n  .venv/bin/python ./dgate --text "email a@b.co" --json\n'
