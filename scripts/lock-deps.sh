#!/usr/bin/env bash
# Regenerate the hash-locked requirements from the .in source files.
#
#   ./scripts/lock-deps.sh              keep existing pins that still resolve
#   ./scripts/lock-deps.sh --upgrade    move every package, transitive ones
#                                       included, to the newest release
#                                       before the cutoff
#
# Any arguments are passed to every pip-compile call (for example
# --upgrade-package NAME). Produces backend/requirements.txt, backend/requirements-dev.txt and
# backend/requirements-test.txt with --generate-hashes. If an optional
# plugin tree with a requirements.in is present, it also locks that tree,
# constrained to Core's requirements.txt. pip then refuses to install any artifact whose
# sha256 does not match a recorded hash - the core defense against a
# malicious or substituted package, on top of PyPI's TLS. Requires network
# access to PyPI.
#
# Cooldown cutoff
# ---------------
# Every compile passes --uploaded-prior-to=<cutoff>, so pip ignores any file
# uploaded to PyPI after the cutoff, for direct AND transitive packages. The
# pip-tools bootstrap install below uses the same cutoff.
#
#   Default : the value in backend/lock-cutoff.txt (the one place to change
#             it; the CI drift checks read the same file).
#   Override: NETMAPPER_LOCK_CUTOFF=2026-11-28T00:00:00Z ./scripts/lock-deps.sh
#             (one-off only: CI recompiles with the file value, so a lock made
#             with another cutoff fails the drift check).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND="$REPO_ROOT/backend"
PLUGIN_DIR="$REPO_ROOT/ee"   # optional plugin tree, absent in a plain Core checkout

CUTOFF="${NETMAPPER_LOCK_CUTOFF:-$(grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$BACKEND/lock-cutoff.txt" | head -n 1 | tr -d '[:space:]')}"
if [ -z "$CUTOFF" ]; then
  echo "ERROR: no cutoff found in backend/lock-cutoff.txt" >&2
  exit 1
fi
echo "==> Cooldown cutoff: only files uploaded before $CUTOFF"

# The lock MUST be generated on the same Python as production (Dockerfile +
# CI use 3.13); a lock built on another minor bakes different markers/wheels
# and the strict supply-chain workflow (which recompiles on 3.13) fails on the
# diff. Prefer python3.13; fall back to python3 only if it reports 3.13.x.
echo "==> Creating isolated build venv"
if command -v python3.13 >/dev/null 2>&1; then
  PYBIN="python3.13"
elif python3 -c 'import sys;exit(0 if sys.version_info[:2]==(3,13) else 1)' 2>/dev/null; then
  PYBIN="python3"
else
  echo "ERROR: Python 3.13 is required to match the Docker/CI runtime; install it and re-run." >&2
  exit 1
fi
VENV="$(mktemp -d)/venv"
"$PYBIN" -m venv "$VENV"
# Windows-Python venv (MSYS/Git-Bash) -> Scripts/python.exe; Linux -> bin/python
if [ -x "$VENV/bin/python" ]; then PY="$VENV/bin/python"; else PY="$VENV/Scripts/python.exe"; fi

echo "==> Installing pip-tools (pinned)"
# pip AND pip-tools must match .github/workflows/supply-chain.yml and
# .github/workflows/lockfile-hygiene.yml exactly. Not just for the header:
# the pip version changes the resolution. Compiling the same requirements.in
# on pip 24.0 and on pip 26.1.2 picked different versions of annotated-types,
# annotated-doc, cffi and others. A mismatch here makes the CI drift check
# fail on a lock that is otherwise correct.
#
# pip-tools 7.7.0 needs pip>=26.2.2, supports pip up to 26.3 (its "stable"
# extra caps pip<=26.3) and has the --uploaded-prior-to option. The venv's
# bundled pip may be too old for --uploaded-prior-to, so pip is upgraded
# first and then installs pip-tools under the cutoff.
#
# These two pins and the ones in the workflows move together, in one commit,
# with a full test run. See scripts/lock-deps.ps1 for the PowerShell twin.
"$PY" -m pip install --upgrade "pip==26.3"
"$PY" -m pip install --uploaded-prior-to="$CUTOFF" "pip-tools==7.7.0"

cd "$BACKEND"
# Keep the pip-compile header: Renovate's pip-compile manager keys off it to
# discover the lock files and refresh hashes automatically.
COMMON=(--generate-hashes --allow-unsafe --strip-extras "--uploaded-prior-to=$CUTOFF" "$@")

echo "==> Compiling requirements.txt"
"$PY" -m piptools compile "${COMMON[@]}" --output-file=requirements.txt requirements.in

echo "==> Compiling requirements-dev.txt"
"$PY" -m piptools compile "${COMMON[@]}" --output-file=requirements-dev.txt requirements-dev.in

echo "==> Compiling requirements-test.txt"
"$PY" -m piptools compile "${COMMON[@]}" --output-file=requirements-test.txt requirements-test.in

if [ -f "$PLUGIN_DIR/requirements.in" ]; then
  echo "==> Compiling the plugin tree's requirements.txt (constrained to Core's requirements.txt)"
  cd "$PLUGIN_DIR"
  "$PY" -m piptools compile "${COMMON[@]}" --constraint=../backend/requirements.txt \
    --output-file=requirements.txt requirements.in
fi

echo "==> Done. Review the diff and commit the requirements*.txt files."
