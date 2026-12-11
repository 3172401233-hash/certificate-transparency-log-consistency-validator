#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN="${PYTHON:-python3}"

echo "== compileall =="
"$PYTHON_BIN" -m compileall -q ct_log_consistency_validator tests run_validator.py

echo "== unittest =="
"$PYTHON_BIN" -m unittest discover -s tests -p 'test_*.py' -v

echo "== memory pressure =="
"$PYTHON_BIN" -m ct_log_consistency_validator pressure \
  --output artifacts/ct-log-memory-pressure.json

echo "== deterministic acceptance =="
"$PYTHON_BIN" run_validator.py acceptance \
  --seed 82301 \
  --load 1200 \
  --output artifacts/ct-log-consistency-report.json \
  --result artifacts/result.json

echo "== demo smoke =="
"$PYTHON_BIN" run_validator.py demo --seed 82301 --load 200

echo "All certificate transparency consistency checks passed."
