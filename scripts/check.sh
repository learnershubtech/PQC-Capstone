#!/usr/bin/env bash
# Run the same quality and security gates as CI, locally:  scripts/check.sh
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON:-.venv/bin/python}"
echo "== ruff (lint) ==";            "$PY" -m ruff check app tests scripts
echo "== bandit (SAST, medium+) =="; "$PY" -m bandit -q -ll -r app scripts 2>/dev/null
echo "== pip-audit (dependencies) =="; "$PY" -m pip_audit -r requirements.txt --strict
echo "== pytest + coverage ==";      "$PY" -m pytest -q --cov --cov-config=.coveragerc
echo "All checks passed."
