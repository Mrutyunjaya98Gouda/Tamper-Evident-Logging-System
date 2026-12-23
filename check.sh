#!/usr/bin/env bash
# Builds and tests everything that needs no root, on a clean machine with Python 3.11 or later:
#   ./check.sh
set -euo pipefail
cd "$(dirname "$0")"
python3 -m venv .venv
source .venv/bin/activate
pip install --quiet --require-hashes -r requirements/dev.txt
pip install --quiet --no-deps -e .
ruff check .
ruff format --check .
pytest -q -n auto --cov --cov-report=json
python tests/scripts/branches.py coverage.json
tests/scripts/readme.sh
echo "all checks passed"
