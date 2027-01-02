#!/usr/bin/env bash
# dev-verify.sh - one entry point for the lock/install/test loop.
#
# Captures the FULL session (stdout+stderr, untruncated) to
# run-logs/verify-latest.log so the whole run can be read back
# afterwards without scrolling a terminal.
#
# Usage (from the repo root):
#   bash scripts/dev-verify.sh all      # lock + install + test (normal loop)
#   bash scripts/dev-verify.sh test     # pytest only - SQLite fast path (default, ~3 min)
#   bash scripts/dev-verify.sh test-pg  # pytest only - Postgres testcontainer (~15-40 min)
#   bash scripts/dev-verify.sh lock     # regenerate requirements*.txt
#   bash scripts/dev-verify.sh install  # hash-verified install into venv
#   bash scripts/dev-verify.sh cov      # full pytest WITH the coverage gate (SQLite)
#   bash scripts/dev-verify.sh docker   # docker build the backend prod image
#   bash scripts/dev-verify.sh frontend # npm lock-regen + lint + tsc build
#
# Env overrides:
#   VENV   - venv dir (default: .venv313 at repo root)
#   PYBIN  - python used to CREATE the venv if missing (default: python3.13)
#   PYTEST_ARGS - extra args appended to pytest

set -uo pipefail

MODE="${1:-all}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND="$REPO_ROOT/backend"
LOG_DIR="$REPO_ROOT/run-logs"
LOG="$LOG_DIR/verify-latest.log"
VENV="${VENV:-$REPO_ROOT/.venv313}"
PYBIN="${PYBIN:-python3.13}"
PYTEST_ARGS="${PYTEST_ARGS:-}"
VPY=""

# Windows-Python venvs (MSYS/Git-Bash) use Scripts/python.exe; Linux uses
# bin/python. Resolve whichever exists.
resolve_vpy() {
  if [ -x "$VENV/bin/python" ]; then VPY="$VENV/bin/python"
  elif [ -x "$VENV/Scripts/python.exe" ]; then VPY="$VENV/Scripts/python.exe"
  else VPY=""; fi
}

mkdir -p "$LOG_DIR"
# Tee everything (incl. stderr) to the fixed log AND the console.
exec > >(tee "$LOG") 2>&1

overall=0
step() {
  local name="$1"; shift
  echo ""
  echo "==================== STEP: $name ===================="
  if "$@"; then
    echo "---- STEP OK: $name ----"
  else
    local code=$?
    echo "---- STEP FAILED: $name (exit $code) ----"
    overall=1
  fi
}

echo "Mode=$MODE  Venv=$VENV  RepoRoot=$REPO_ROOT"
echo "Timestamp: $(date -Is)"

ensure_venv() {
  resolve_vpy
  if [ -z "$VPY" ]; then
    if ! command -v "$PYBIN" >/dev/null 2>&1; then
      echo "ERROR: $PYBIN not found. Install Python 3.13, set PYBIN, or use"
      echo "       'docker' mode (prod target needs no local 3.13)."
      return 1
    fi
    echo "Creating venv at $VENV with $PYBIN ($($PYBIN --version 2>&1))"
    "$PYBIN" -m venv "$VENV" || return 1
    resolve_vpy
  fi
  [ -n "$VPY" ] && echo "Using venv python: $VPY ($("$VPY" --version 2>&1))"
  [ -n "$VPY" ]
}

# For test/cov the venv must already exist WITH deps installed; do not
# silently create an empty one (pytest would just be "not found").
require_installed_venv() {
  resolve_vpy
  if [ -z "$VPY" ]; then
    echo "ERROR: no venv at $VENV. Run 'install' or 'all' first."
    return 1
  fi
  echo "Using venv python: $VPY ($("$VPY" --version 2>&1))"
}

case "$MODE" in
  lock|all)
    step "lock-deps" bash "$REPO_ROOT/scripts/lock-deps.sh"
    ;;
esac

case "$MODE" in
  install|all|cov)
    if ensure_venv; then
      cd "$BACKEND"
      # `python -m pip` (not bare pip) avoids pip's self-modification guard
      # when the lock pins pip/setuptools.
      step "pip install (require-hashes)" \
        "$VPY" -m pip install --require-hashes -r requirements.txt -r requirements-dev.txt
      cd "$REPO_ROOT"
    else
      overall=1
    fi
    ;;
esac

case "$MODE" in
  test|all)
    if require_installed_venv; then
      cd "$BACKEND"
      # Default: SQLite fast path (NETMAPPER_TEST_DB unset -> sqlite)
      step "pytest (SQLite fast path, no coverage)" \
        env NETMAPPER_TEST_DB=sqlite \
        "$VPY" -m pytest -q --no-cov --tb=short -p no:cacheprovider -ra $PYTEST_ARGS
      cd "$REPO_ROOT"
    else
      overall=1
    fi
    ;;
  test-pg)
    if require_installed_venv; then
      cd "$BACKEND"
      # Postgres testcontainer path - real dialect fidelity, requires Docker.
      step "pytest (Postgres testcontainer, no coverage)" \
        env NETMAPPER_TEST_DB=postgres \
        "$VPY" -m pytest -q --no-cov --tb=short -p no:cacheprovider -ra $PYTEST_ARGS
      cd "$REPO_ROOT"
    else
      overall=1
    fi
    ;;
  cov)
    if require_installed_venv; then
      cd "$BACKEND"
      # SQLite fast path with the coverage gate (backend/pytest.ini).
      step "pytest (full + coverage gate, SQLite)" \
        env NETMAPPER_TEST_DB=sqlite \
        "$VPY" -m pytest --tb=short -p no:cacheprovider -ra $PYTEST_ARGS
      cd "$REPO_ROOT"
    else
      overall=1
    fi
    ;;
  docker)
    step "docker build backend (python:3.13-alpine, --require-hashes)" \
      docker build -t netmapper-backend:py313 "$BACKEND"
    ;;
  frontend)
    FRONTEND="$REPO_ROOT/frontend"
    if [ ! -d "$FRONTEND" ]; then
      echo "ERROR: $FRONTEND not found"; overall=1
    elif ! command -v npm >/dev/null 2>&1; then
      echo "ERROR: npm not found in PATH"; overall=1
    else
      cd "$FRONTEND"
      # --ignore-scripts: no install-time code execution (OPSEC). This
      # regenerates package-lock.json for the bumped MUI v7 set.
      step "npm install (--ignore-scripts, regens lockfile)" \
        npm install --ignore-scripts --no-audit --no-fund
      step "npm run lint" npm run lint
      step "npm run build (tsc -b && vite build)" npm run build
      cd "$REPO_ROOT"
    fi
    ;;
esac

echo ""
if [ "$overall" -eq 0 ]; then
  echo "==================== RESULT: ALL STEPS OK ===================="
else
  echo "==================== RESULT: FAILURES ABOVE ===================="
fi
echo "Full log: $LOG"
exit "$overall"
