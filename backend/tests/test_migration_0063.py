"""Migration 0063: switches.sys_descr and neighbors.neighbor_software_version."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations

_MIGRATION = (
    Path(__file__).resolve().parent.parent
    / "netmapper"
    / "alembic"
    / "versions"
    / "20261226_030000_0063_firmware_versions.py"
)


def _load_migration():
    spec = importlib.util.spec_from_file_location("mig_0063", _MIGRATION)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _cols(conn, table):
    return {c["name"] for c in sa.inspect(conn).get_columns(table)}


class TestMigration0063:
    def test_revision(self):
        mod = _load_migration()
        assert mod.revision == "0063_firmware_versions"
        assert mod.down_revision
        assert len(mod.revision) <= 32

    def test_upgrade_and_downgrade(self):
        mod = _load_migration()
        engine = sa.create_engine("sqlite://")
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    "CREATE TABLE switches (id INTEGER PRIMARY KEY, "
                    "name VARCHAR NOT NULL, model VARCHAR, version VARCHAR)"
                )
            )
            conn.execute(
                sa.text(
                    "CREATE TABLE neighbors (id INTEGER PRIMARY KEY, "
                    "switch_id INTEGER NOT NULL, local_port VARCHAR NOT NULL)"
                )
            )
            conn.execute(sa.text("INSERT INTO switches (name) VALUES ('s1')"))
            conn.execute(
                sa.text(
                    "INSERT INTO neighbors (switch_id, local_port) VALUES (1, 'p1')"
                )
            )
            with Operations.context(MigrationContext.configure(conn)):
                mod.upgrade()
            assert "sys_descr" in _cols(conn, "switches")
            assert "neighbor_software_version" in _cols(conn, "neighbors")
            assert (
                conn.execute(sa.text("SELECT sys_descr FROM switches")).scalar() is None
            )
            with Operations.context(MigrationContext.configure(conn)):
                mod.downgrade()
            assert "sys_descr" not in _cols(conn, "switches")
            assert "neighbor_software_version" not in _cols(conn, "neighbors")
            assert conn.execute(sa.text("SELECT count(*) FROM neighbors")).scalar() == 1
