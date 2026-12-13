"""docker-compose.yml carries inline copies of the database init scripts.

The files in deploy/postgres-init/ are the source. The compose file holds a
copy of each one as an inline config (``content:``), so a user who downloads
only docker-compose.yml still gets the database roles. These tests fail when
a copy drifts from its file, and when the compose file would interpolate a
``$`` in a script instead of passing it through.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
COMPOSE = REPO / "docker-compose.yml"
INIT_DIR = REPO / "deploy" / "postgres-init"
SCRIPT = REPO / "scripts" / "check-compose-init.sh"

# config name -> file in deploy/postgres-init/
INIT_CONFIGS = {
    "netmapper_init_roles_sh": "10-netmapper-roles.sh",
    "netmapper_init_roles_psql": "netmapper-roles.psql",
    "netmapper_init_roles_env_psql": "netmapper-roles-env.psql",
    "netmapper_init_grants_psql": "netmapper-grants.psql",
}

pytestmark = pytest.mark.skipif(
    not (COMPOSE.is_file() and INIT_DIR.is_dir() and SCRIPT.is_file()),
    reason="needs the repository checkout (docker-compose.yml, deploy/, scripts/)",
)


def _compose() -> dict:
    return yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))


def _run_check(*args: str) -> subprocess.CompletedProcess:
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is not installed")
    return subprocess.run(  # noqa: S603 - fixed script path, no shell
        [bash, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_inline_content_equals_source_files():
    configs = _compose()["configs"]
    for name, filename in INIT_CONFIGS.items():
        content = configs[name]["content"]
        # Compose turns "$$" into "$". The rest is passed through as is.
        assert content.replace("$$", "$") == (INIT_DIR / filename).read_text(
            encoding="utf-8"
        ), f"{name} differs from deploy/postgres-init/{filename}"


def test_inline_content_has_no_compose_variable():
    """Every "$" is doubled, so Compose interpolates nothing in a script."""
    configs = _compose()["configs"]
    for name in INIT_CONFIGS:
        assert "$" not in configs[name]["content"].replace("$$", ""), name


def test_db_service_mounts_every_init_file():
    db = _compose()["services"]["db"]
    targets = {c["source"]: c["target"] for c in db["configs"]}
    for name, filename in INIT_CONFIGS.items():
        assert targets[name] == f"/docker-entrypoint-initdb.d/{filename}"
    # No bind mount of the folder: the compose file must work on its own.
    assert not any("postgres-init" in str(v) for v in db.get("volumes", []))


def test_check_script_passes_on_the_repository():
    result = _run_check()
    assert result.returncode == 0, result.stdout + result.stderr


def test_check_script_detects_and_fixes_drift(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    init_dir = tmp_path / "postgres-init"
    shutil.copyfile(COMPOSE, compose)
    shutil.copytree(INIT_DIR, init_dir)
    grants = init_dir / "netmapper-grants.psql"
    grants.write_text(
        grants.read_text(encoding="utf-8") + "-- changed: $x\n", encoding="utf-8"
    )

    drift = _run_check(str(compose), str(init_dir))
    assert drift.returncode == 1
    assert "netmapper_init_grants_psql" in drift.stderr

    fixed = _run_check("--fix", str(compose), str(init_dir))
    assert fixed.returncode == 0, fixed.stderr
    assert _run_check(str(compose), str(init_dir)).returncode == 0
    content = yaml.safe_load(compose.read_text(encoding="utf-8"))["configs"][
        "netmapper_init_grants_psql"
    ]["content"]
    assert content.endswith("-- changed: $$x\n")
