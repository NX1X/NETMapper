#!/usr/bin/env bash
# check-version.sh - check that the code carries the release version.
#
# Usage:
#   scripts/check-version.sh <version>      for example: scripts/check-version.sh 0.1.0
#
# Fails (exit 1) and names each file whose version is not <version>:
#   backend/pyproject.toml       [project] version
#   frontend/package.json        top-level "version"
#   helm/netmapper/Chart.yaml    appVersion (not "version": that is the
#                                chart's own version and may differ)
#   backend/netmapper/main.py    FastAPI(version=...), which GET /capabilities
#                                reports
#   backend/netmapper/metrics.py APP_VERSION, which GET /metrics reports
#
# Run by the release workflow (first job, before any image is built), with
# the version from the tag (v0.1.0 -> 0.1.0).
set -euo pipefail

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
  echo "usage: $0 <version>   (for example: $0 0.1.0)" >&2
  exit 2
fi
WANT="$1"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

FAILED=0

# check <file> <found>: compare one found version with WANT.
check() {
  local file="$1" found="$2"
  if [ -z "$found" ]; then
    echo "FAIL $file: no version found" >&2
    FAILED=1
  elif [ "$found" != "$WANT" ]; then
    echo "FAIL $file: version is $found, expected $WANT" >&2
    FAILED=1
  else
    echo "ok   $file: $found"
  fi
}

# backend/pyproject.toml: the first version = "..." inside [project].
f=backend/pyproject.toml
v="$(awk '
  /^\[/ { in_project = ($0 == "[project]") }
  in_project && /^version[[:space:]]*=/ {
    sub(/^version[[:space:]]*=[[:space:]]*"/, ""); sub(/".*$/, ""); print; exit
  }' "$ROOT/$f")"
check "$f" "$v"

# frontend/package.json: the top-level "version" (two-space indent).
f=frontend/package.json
v="$(sed -n -E 's/^  "version":[[:space:]]*"([^"]*)".*/\1/p' "$ROOT/$f" | head -n 1)"
check "$f" "$v"

# helm/netmapper/Chart.yaml: appVersion, quoted or not.
f=helm/netmapper/Chart.yaml
v="$(sed -n -E 's/^appVersion:[[:space:]]*"?([^"[:space:]]*)"?.*/\1/p' "$ROOT/$f" | head -n 1)"
check "$f" "$v"

# backend/netmapper/main.py: version= in the app = FastAPI(...) call.
f=backend/netmapper/main.py
v="$(awk '
  /^app = FastAPI\(/ { in_app = 1; next }
  in_app && /^\)/ { exit }
  in_app && /^[[:space:]]*version=/ {
    sub(/^[[:space:]]*version="/, ""); sub(/".*$/, ""); print; exit
  }' "$ROOT/$f")"
check "$f" "$v"

# backend/netmapper/metrics.py: APP_VERSION, which /metrics reports.
f=backend/netmapper/metrics.py
v="$(sed -n -E 's/^APP_VERSION[[:space:]]*=[[:space:]]*"([^"]*)".*/\1/p' "$ROOT/$f" | head -n 1)"
check "$f" "$v"

if [ "$FAILED" -ne 0 ]; then
  echo "Version check failed: set every file above to $WANT before tagging v$WANT." >&2
  exit 1
fi
echo "All versions are $WANT."
