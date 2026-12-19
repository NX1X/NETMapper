"""The checked-in OpenAPI snapshot (docs/api/openapi.json) matches the code.

Clients outside this repository (a future CLI, scripts) run contract tests
against the snapshot, so it must never drift from the app. The test exports
the schema again in a fresh interpreter (the exporter sets environment
variables before ``netmapper`` is imported and disables edition plugins) and
compares it with the file, byte for byte.

When this test fails after an intended API change, run
``scripts/export-openapi.sh`` and commit the updated docs/api/openapi.json.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.export_openapi import SNAPSHOT_PATH, UPDATE_COMMAND

pytestmark = [pytest.mark.unit]

BACKEND_DIR = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def fresh_export(tmp_path_factory) -> str:
    """Export the schema in a subprocess and return the text."""
    out = tmp_path_factory.mktemp("openapi") / "openapi.json"
    proc = subprocess.run(
        [sys.executable, "-m", "scripts.export_openapi", "--output", str(out)],
        cwd=BACKEND_DIR,
        env=dict(os.environ),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert (
        proc.returncode == 0
    ), f"export_openapi failed (exit {proc.returncode}):\n{proc.stderr[-4000:]}"
    return out.read_text(encoding="utf-8")


def test_snapshot_is_up_to_date(fresh_export):
    assert (
        SNAPSHOT_PATH.exists()
    ), f"{SNAPSHOT_PATH.name} is missing. Run {UPDATE_COMMAND} to create it."
    checked_in = SNAPSHOT_PATH.read_text(encoding="utf-8")
    if checked_in == fresh_export:
        return
    diff = "".join(
        difflib.unified_diff(
            checked_in.splitlines(keepends=True),
            fresh_export.splitlines(keepends=True),
            fromfile="docs/api/openapi.json (checked in)",
            tofile="fresh export",
            n=2,
        )
    )
    pytest.fail(
        "docs/api/openapi.json is out of date with the API. "
        f"Run {UPDATE_COMMAND} to update it, then commit the file.\n"
        f"First differences:\n{diff[:4000]}",
        pytrace=False,
    )


def test_snapshot_is_deterministic_json(fresh_export):
    schema = json.loads(fresh_export)
    assert fresh_export == (
        json.dumps(schema, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    )
    assert schema["openapi"].startswith("3.")
    # info.version is the integer API contract version, not the release.
    from netmapper.main import API_VERSION

    assert schema["info"]["version"] == str(API_VERSION)
    assert "/capabilities" in schema["paths"]
    assert "/auth/me" in schema["paths"]


def test_snapshot_has_no_plugin_routes(fresh_export):
    """No route added by an edition plugin may enter the Core snapshot.

    In a test run with a plugin installed, the in-process app carries the
    plugin's routes. Each of them must be absent from the snapshot.
    """
    from fastapi.routing import APIRoute

    from netmapper.main import app

    paths = json.loads(fresh_export)["paths"]
    leaked = []
    for route in app.routes:
        if not isinstance(route, APIRoute) or not route.include_in_schema:
            continue
        module = getattr(route.endpoint, "__module__", "") or ""
        if module == "netmapper" or module.startswith("netmapper."):
            continue
        for method in route.methods:
            if method.lower() in paths.get(route.path, {}):
                leaked.append(f"{method} {route.path} ({module})")
    assert not leaked, f"plugin routes in the Core snapshot: {leaked}"


def test_snapshot_has_no_secrets_or_local_paths(fresh_export):
    assert not re.search(r"/home/[a-z0-9_-]+/", fresh_export)
    assert "PRIVATE KEY" not in fresh_export
    # No email addresses (an operator or maintainer address in a default).
    assert not re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}", fresh_export)
