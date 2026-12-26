"""Migration 0062: switches.ssh_profile upgrade, default and downgrade."""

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
    / "20261226_010000_0062_switch_ssh_profile.py"
)


def _load_migration():
    spec = importlib.util.spec_from_file_location("mig_0062", _MIGRATION)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestMigration0062:
    def test_revision_chain(self):
        mod = _load_migration()
        assert mod.revision == "0062_switch_ssh_profile"
        assert mod.down_revision == "0061_scan_history_arp_count"
        assert len(mod.revision) <= 32

    def test_existing_switches_get_strict_and_downgrade_drops(self):
        mod = _load_migration()
        engine = sa.create_engine("sqlite://")
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    "CREATE TABLE switches (id INTEGER PRIMARY KEY, "
                    "name VARCHAR NOT NULL, ip_address VARCHAR NOT NULL)"
                )
            )
            conn.execute(
                sa.text(
                    "INSERT INTO switches (name, ip_address) "
                    "VALUES ('old', '10.0.0.1')"
                )
            )
            with Operations.context(MigrationContext.configure(conn)):
                mod.upgrade()
            cols = {c["name"]: c for c in sa.inspect(conn).get_columns("switches")}
            assert "ssh_profile" in cols
            assert cols["ssh_profile"]["nullable"] is False
            # The existing row and a new row without a value both get strict.
            conn.execute(
                sa.text(
                    "INSERT INTO switches (name, ip_address) "
                    "VALUES ('new', '10.0.0.2')"
                )
            )
            values = conn.execute(
                sa.text("SELECT ssh_profile FROM switches ORDER BY id")
            ).scalars()
            assert list(values) == ["strict", "strict"]
            with Operations.context(MigrationContext.configure(conn)):
                mod.downgrade()
            cols = {c["name"] for c in sa.inspect(conn).get_columns("switches")}
            assert "ssh_profile" not in cols
            assert conn.execute(sa.text("SELECT count(*) FROM switches")).scalar() == 2
