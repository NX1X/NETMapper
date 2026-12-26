#!/usr/bin/env bash
# check-version.sh - check that the code carries the release version.
#
# Usage:
#   scripts/check-version.sh <version>      for example: scripts/check-version.sh 0.1.0
#
# The backend reads its version from one place, backend/netmapper/__version__.py
# (FastAPI app, GET /capabilities, GET /metrics, update check, telemetry).
# The frontend gets its version at build time (VITE_APP_VERSION, from the
# release tag). The packaging files below still carry their own copy.
#
# Fails (exit 1) and names each file whose version is not <version>:
#   backend/netmapper/__version__.py  __version__
#   backend/pyproject.toml            [project] version
#   frontend/package.json             top-level "version"
#   frontend/package-lock.json        top-level "version" and the root
#                                     package's "version" (packages."")
#   helm/netmapper/Chart.yaml         appVersion (not "version": that is the
#                                     chart's own version and may differ)
#
# It also fails on any other hard-coded copy of a release version in the
# app code: an assignment such as APP_VERSION = "1.2.3", version="1.2.3" or
# version: '1.2.3' in backend/netmapper/**/*.py (except __version__.py) or in
# frontend/src/**/*.ts(x) (except tests). Import the version instead.
#
# Run by the release workflow (first job, before any image is built), with
# the version from the tag (v0.1.0 -> 0.1.0). A backend test runs it with
# the current __version__ on every pull request.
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

# backend/netmapper/__version__.py: __version__ = "...".
f=backend/netmapper/__version__.py
v="$(sed -n -E 's/^__version__[[:space:]]*=[[:space:]]*"([^"]*)".*/\1/p' "$ROOT/$f" | head -n 1)"
check "$f" "$v"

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

# frontend/package-lock.json: the top-level "version" (two-space indent) ...
f=frontend/package-lock.json
v="$(sed -n -E 's/^  "version":[[:space:]]*"([^"]*)".*/\1/p' "$ROOT/$f" | head -n 1)"
check "$f (top level)" "$v"

# ... and the root package's "version" inside packages."" (six-space indent).
v="$(awk '
  /^    "": \{/ { in_root = 1; next }
  in_root && /^    [}]/ { exit }
  in_root && /^      "version":/ {
    sub(/^      "version":[[:space:]]*"/, ""); sub(/".*$/, ""); print; exit
  }' "$ROOT/$f")"
check "$f (packages.\"\")" "$v"

# helm/netmapper/Chart.yaml: appVersion, quoted or not.
f=helm/netmapper/Chart.yaml
v="$(sed -n -E 's/^appVersion:[[:space:]]*"?([^"[:space:]]*)"?.*/\1/p' "$ROOT/$f" | head -n 1)"
check "$f" "$v"

# Any other hard-coded release version in the app code. The pattern is a
# name that contains "version" (any case), then = or :, then a quoted
# X.Y.Z with nothing after it (so "1.0.0-mock" test data does not match).
COPY_RE='[Vv][Ee][Rr][Ss][Ii][Oo][Nn][A-Za-z_]*["'"'"']?[[:space:]]*[=:][[:space:]]*["'"'"'][0-9]+\.[0-9]+\.[0-9]+["'"'"']'
copies="$(
  cd "$ROOT" && {
    grep -rnE --include='*.py' "$COPY_RE" backend/netmapper \
      | grep -v '^backend/netmapper/__version__\.py:' || true
    grep -rnE --include='*.ts' --include='*.tsx' "$COPY_RE" frontend/src \
      | grep -vE '^[^:]*\.test\.tsx?:' || true
  }
)"
if [ -n "$copies" ]; then
  echo "FAIL hard-coded version outside the files above (import it instead):" >&2
  printf '%s\n' "$copies" | sed 's/^/     /' >&2
  FAILED=1
else
  echo "ok   no other hard-coded version in backend/netmapper or frontend/src"
fi

if [ "$FAILED" -ne 0 ]; then
  echo "Version check failed: fix every file above (version $WANT) before tagging v$WANT." >&2
  exit 1
fi
echo "All versions are $WANT."
