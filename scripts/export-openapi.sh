#!/usr/bin/env bash
# export-openapi.sh - write Core's OpenAPI schema to docs/api/openapi.json.
#
# Usage:
#   scripts/export-openapi.sh            rewrite docs/api/openapi.json
#   scripts/export-openapi.sh --check    exit 1 if the snapshot is stale
#
# Runs backend/scripts/export_openapi.py with the Python from $PYTHON, or
# `python3` when $PYTHON is unset. Use the backend venv: the script imports
# the app. Plugins are disabled, so the snapshot holds Core routes only.
# backend/tests/test_openapi_snapshot.py fails when the checked-in file
# differs from a fresh export.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/backend"
exec "${PYTHON:-python3}" -m scripts.export_openapi "$@"
