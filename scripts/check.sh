#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

mapfile -t py_files < <(find . -path './.git' -prune -o -path './.venv' -prune -o -name '*.py' -print)

if (( ${#py_files[@]} > 0 )); then
  echo "==> [snapvault] ruff format check"
  ruff format --check src tests
  echo "==> [snapvault] ruff check"
  ruff check .
  echo "==> [snapvault] ty typecheck"
  ty check --python-platform linux .
  ty check --python-platform win32 .
else
  echo "==> [snapvault] greenfield repo: no Python files yet (lint/typecheck armed)"
fi

if [[ -d tests ]] && compgen -G "tests/test_*.py" >/dev/null; then
  echo "==> [snapvault] unittest suite"
  PYTHONPATH="${PYTHONPATH:+${PYTHONPATH}:}src" python3 -m unittest discover -s tests -p "test_*.py"
else
  echo "==> [snapvault] greenfield repo: no tests/test_*.py yet (test runner armed)"
fi

echo "==> [snapvault] gitleaks secret scan"
gitleaks git --no-banner --redact --log-opts="--no-textconv --all" .
gitleaks dir --no-banner --redact .

echo "==> [snapvault] PASS"
