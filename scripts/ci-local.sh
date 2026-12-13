#!/usr/bin/env bash
# Dry-run the GitHub Actions workflows locally with `act`.
#
#   ./scripts/ci-local.sh                 # list jobs
#   ./scripts/ci-local.sh supply-chain    # run one workflow
#   ./scripts/ci-local.sh codeql
#
# Requires Docker running and `act` installed
# (https://github.com/nektos/act). Reads defaults from .actrc.
set -euo pipefail

command -v act >/dev/null 2>&1 || {
  echo "act not found. Install: https://github.com/nektos/act (and start Docker)." >&2
  exit 1
}

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [[ $# -eq 0 ]]; then
  echo "==> Available jobs (act -l):"
  act -l
  echo
  echo "Run one with:  ./scripts/ci-local.sh supply-chain"
else
  WF=".github/workflows/$1.yml"
  [[ -f "$WF" ]] || { echo "No workflow at $WF" >&2; exit 1; }
  echo "==> Running $WF with act (pull_request event)"
  # Synthetic event payload so actions that read repository.owner
  # (e.g. gitleaks-action) don't crash under act.
  act pull_request -W "$WF" --eventpath .github/act-event.json
fi
