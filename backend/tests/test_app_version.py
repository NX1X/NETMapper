"""The release version has one source: ``netmapper/__version__.py``.

Every place that reports the version (FastAPI app, ``GET /capabilities``,
``GET /admin/system``, ``/metrics`` build info, the update check, telemetry
and the extension loader) must report that value, and
``scripts/check-version.sh`` must agree with it.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

from netmapper.__version__ import __version__

BACKEND = Path(__file__).resolve().parents[1]
REPO = BACKEND.parent
CHECK_SCRIPT = REPO / "scripts" / "check-version.sh"

pytestmark = pytest.mark.unit


def test_version_is_semver():
    assert re.fullmatch(r"\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?", __version__)


def test_every_backend_reader_uses_the_one_source():
    from netmapper import extensions, metrics, telemetry, update_check
    from netmapper.main import app

    assert app.version == __version__
    assert metrics.APP_VERSION == __version__
    assert telemetry._NETMAPPER_VERSION == __version__
    assert extensions._core_version() == __version__

    saved = update_check._CURRENT_VERSION
    update_check._CURRENT_VERSION = None
    try:
        assert update_check._get_current_version() == __version__
    finally:
        update_check._CURRENT_VERSION = saved


def test_capabilities_reports_the_version(client):
    body = client.get("/capabilities").json()
    assert body["version"] == __version__


def test_admin_system_reports_the_version(client, auth_headers):
    resp = client.get("/admin/system", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.json()["version"] == __version__


def test_metrics_build_info_reports_the_version(client):
    text = client.get("/metrics").text
    assert f'version="{__version__}"' in text


def test_pyproject_matches():
    pyproject = BACKEND / "pyproject.toml"
    if not pyproject.is_file():
        pytest.skip("pyproject.toml is not in this tree")
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    assert data["project"]["version"] == __version__


def _run_check(version: str) -> subprocess.CompletedProcess[str]:
    if not CHECK_SCRIPT.is_file() or shutil.which("bash") is None:
        pytest.skip("scripts/check-version.sh or bash is not available")
    return subprocess.run(
        ["bash", str(CHECK_SCRIPT), version],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_check_version_script_passes_for_the_current_version():
    result = _run_check(__version__)
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"All versions are {__version__}." in result.stdout


def test_check_version_script_fails_for_another_version():
    result = _run_check("999.0.0")
    assert result.returncode == 1
    assert "FAIL backend/netmapper/__version__.py" in result.stderr
    assert "FAIL frontend/package-lock.json" in result.stderr
