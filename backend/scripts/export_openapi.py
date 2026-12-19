"""
export_openapi.py - Write NETMapper Core's OpenAPI schema to docs/api/openapi.json.

Usage (from the backend/ directory, venv active):

    python -m scripts.export_openapi              # rewrite docs/api/openapi.json
    python -m scripts.export_openapi --check      # exit 1 if the file is stale
    python -m scripts.export_openapi --output F   # write to F instead

Or from the repository root: ``scripts/export-openapi.sh`` (same flags).

The snapshot is the API contract that clients without access to this code
(a future CLI in its own repository, scripts) test against. It is built the
same way every time:

* Core only. Edition plugins are disabled before ``netmapper.main`` is
  imported, so routes from an installed plugin never enter the file.
* API docs on (``NETMAPPER_ENV=development``), the same schema that
  ``/openapi.json`` serves in development.
* Deterministic: keys sorted, two-space indent, ASCII only, one trailing
  newline.
* ``info.version`` holds ``API_VERSION`` (the integer contract version that
  ``GET /capabilities`` reports as ``api_version``), not the release
  version, so a release bump alone does not change the file.

This module must run in a fresh interpreter: it sets environment variables
before the first import of ``netmapper``. The snapshot test runs it in a
subprocess for that reason.

Exit codes:
  0  - written, or ``--check`` found the file up to date.
  1  - ``--check`` found the file missing or different.
  2  - a plugin was loaded anyway (the snapshot would not be Core only).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict

REPO_ROOT = Path(__file__).resolve().parents[2]
SNAPSHOT_PATH = REPO_ROOT / "docs" / "api" / "openapi.json"
UPDATE_COMMAND = "scripts/export-openapi.sh"

# Set before netmapper is imported. NETMAPPER_DISABLE_PLUGINS is honoured
# only together with NETMAPPER_TESTING=1 (see netmapper.extensions). The
# in-memory SQLite URL lets netmapper.database import without a server; no
# query runs.
_EXPORT_ENV = {
    "NETMAPPER_TESTING": "1",
    "NETMAPPER_DISABLE_PLUGINS": "1",
    "NETMAPPER_ENV": "development",
    "NETMAPPER_ALLOW_SQLITE": "true",
    "DATABASE_URL": "sqlite:///:memory:",
}


class PluginLoadedError(RuntimeError):
    """An edition plugin loaded although plugins were disabled."""


def build_schema() -> Dict[str, Any]:
    """Return Core's OpenAPI schema as a plain dict."""
    os.environ.update(_EXPORT_ENV)

    from netmapper import extensions  # noqa: PLC0415 - env must be set first

    if extensions.get_plugins():
        names = ", ".join(p.name for p in extensions.get_plugins())
        raise PluginLoadedError(
            f"plugins loaded ({names}); the snapshot must be Core only"
        )

    from netmapper.main import API_VERSION, app  # noqa: PLC0415

    # Round-trip through JSON: a plain-data copy, never the app's cached dict.
    schema: Dict[str, Any] = json.loads(json.dumps(app.openapi()))
    schema.setdefault("info", {})["version"] = str(API_VERSION)
    return schema


def render(schema: Dict[str, Any]) -> str:
    """Serialise ``schema`` deterministically."""
    return json.dumps(schema, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def _parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.export_openapi",
        description="Write Core's OpenAPI schema to docs/api/openapi.json.",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--check",
        action="store_true",
        help="do not write; exit 1 if the checked-in snapshot is stale",
    )
    group.add_argument(
        "--output",
        type=Path,
        default=None,
        help=f"write here instead of {SNAPSHOT_PATH.relative_to(REPO_ROOT)}",
    )
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = _parse_args(argv)
    try:
        text = render(build_schema())
    except PluginLoadedError as exc:
        print(f"export_openapi: {exc}", file=sys.stderr)
        return 2

    if args.check:
        current = (
            SNAPSHOT_PATH.read_text(encoding="utf-8") if SNAPSHOT_PATH.exists() else ""
        )
        if current != text:
            print(
                f"export_openapi: {SNAPSHOT_PATH.relative_to(REPO_ROOT)} is out of "
                f"date. Run {UPDATE_COMMAND} to update it.",
                file=sys.stderr,
            )
            return 1
        print("export_openapi: snapshot is up to date")
        return 0

    target = args.output or SNAPSHOT_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    print(f"export_openapi: wrote {target} ({len(text.encode('utf-8'))} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
