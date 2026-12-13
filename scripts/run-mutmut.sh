#!/usr/bin/env bash
# scripts/run-mutmut.sh - thin wrapper to invoke mutmut with the right env.
#
# mutmut is a dev dependency, and its config lives in
# backend/pyproject.toml's [tool.mutmut] block. mutmut 3.x has
# one quirk we cannot configure away:
#
#   The "stats collection" pass (the one-off pytest invocation mutmut
#   does before mutating, to learn which tests cover which source lines)
#   hardcodes its pytest args to ['-x', '-q', *tests] and does NOT pass
#   the [tool.mutmut].runner string. That means it picks up backend/
#   pytest.ini's `addopts = --cov=netmapper ... --cov-fail-under=70`, runs the
#   narrow 8-test list against the whole codebase, computes 7% coverage,
#   and aborts on the 70% gate.
#
#   The cleanest fix in mutmut's contract is the env var below, which
#   tells pytest to clear the ini `addopts` entirely for the stats-
#   collection process. The per-mutant `runner` we configured already
#   passes --no-cov explicitly so it doesn't need this.
#
# Usage:
#
#   bash scripts/run-mutmut.sh run       # full mutation run (20-40 min)
#   bash scripts/run-mutmut.sh results   # show summary after a run
#   bash scripts/run-mutmut.sh stats     # only run the stats-collection phase
#
# Run from the repo root.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND="$REPO_ROOT/backend"
VPY="$BACKEND/.venv/bin/python"

if [ ! -x "$VPY" ]; then
    echo "ERROR: backend venv missing at $VPY. Activate or create it first." >&2
    exit 1
fi

if [ ! -f "$BACKEND/pyproject.toml" ]; then
    echo "ERROR: backend/pyproject.toml missing. It holds the mutmut config" >&2
    echo "       ([tool.mutmut])." >&2
    exit 1
fi

cd "$BACKEND"

# Clear pytest.ini addopts for the stats-collection phase so the 70%
# coverage gate (and the slow --cov=netmapper instrumentation) doesn't fire.
# The per-mutant `runner` already passes --no-cov explicitly so this
# applies only to stats collection.
#
# The HIBP breach test hits pwnedpasswords.com and
# fails offline / behind egress restrictions.  --deselect keeps it out
# of the stats-collection pass, which mutmut requires to be all-green.
# The per-mutant runner deselects the same test via pyproject.toml.
export PYTEST_ADDOPTS="--override-ini=addopts= --deselect=tests/test_security.py::TestCheckPwned --deselect=tests/test_security.py::TestValidatePasswordStrengthBreach"

exec "$VPY" -m mutmut "${@:-run}"
