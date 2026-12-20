"""The db service of docker-compose.yml runs the hardened database image.

From 0.1.3 the db service runs nx1x/netmapper-postgres
(deploy/postgres/Dockerfile), pinned by version and digest like the backend
and frontend. The image has pg_hba.conf, pg_ident.conf, the role scripts and
the server settings built in, so the service mounts no configs, sets no
command and runs with a read-only root file system. These tests fail when
one of those settings goes missing.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
COMPOSE = REPO / "docker-compose.yml"
DOCKERFILE = REPO / "deploy" / "postgres" / "Dockerfile"

pytestmark = pytest.mark.skipif(
    not (COMPOSE.is_file() and DOCKERFILE.is_file()),
    reason="needs the repository checkout (docker-compose.yml, deploy/)",
)


def _db() -> dict:
    return yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]["db"]


def test_db_runs_the_own_image_pinned_by_version_and_digest():
    image = _db()["image"]
    assert image.startswith("nx1x/netmapper-postgres:${NETMAPPER_VERSION:?"), image
    assert "@${NETMAPPER_POSTGRES_DIGEST:?" in image, image


def test_db_runtime_hardening():
    db = _db()
    assert db["user"] == "999:999"
    assert db["read_only"] is True
    assert db["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in db["security_opt"]
    tmpfs = " ".join(db["tmpfs"])
    assert "/var/run/postgresql:" in tmpfs
    assert "/tmp:" in tmpfs
    # The database is reachable from the stack network only.
    assert "ports" not in db


def test_db_takes_its_configuration_from_the_image():
    db = _db()
    # Built in: no configs to mount, no command to override the image CMD.
    assert "configs" not in db
    assert "command" not in db
    # PostgreSQL 18 (0.2.0): a new volume at the layout of the official
    # postgres:18 image. The PostgreSQL 16 volume of 0.1.x (pg_data) is not
    # mounted and not declared, so "docker compose down -v" keeps it as the
    # way back (scripts/upgrade.sh copies the data across).
    assert "pg18_data:/var/lib/postgresql" in db["volumes"]
    compose = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    assert "pg18_data" in compose["volumes"]
    assert "pg_data" not in compose["volumes"]
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")
    assert "PG_MAJOR=18" in dockerfile
    assert "PGDATA=/var/lib/postgresql/18/docker" in dockerfile
    assert "VOLUME /var/lib/postgresql\n" in dockerfile
    for setting in (
        "hba_file=/etc/netmapper/pg_hba.conf",
        "ident_file=/etc/netmapper/pg_ident.conf",
        "password_encryption=scram-sha-256",
        "log_connections=on",
        "log_disconnections=on",
    ):
        assert setting in dockerfile, setting
