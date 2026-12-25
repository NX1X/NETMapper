"""Migration 0061: scan_history.arp_entry_count upgrade and downgrade."""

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
    / "20261225_020000_0061_scan_history_arp_count.py"
)


def _load_migration():
    spec = importlib.util.spec_from_file_location("mig_0061", _MIGRATION)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestMigration0061:
    def test_revision_chain(self):
        mod = _load_migration()
        assert mod.revision == "0061_scan_history_arp_count"
        assert mod.down_revision == "0060_scan_history_switch_ids"
        assert len(mod.revision) <= 32

    def test_upgrade_and_downgrade(self):
        mod = _load_migration()
        engine = sa.create_engine("sqlite://")
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    "CREATE TABLE scan_history (id INTEGER PRIMARY KEY, "
                    "scan_id BIGINT NOT NULL, status VARCHAR NOT NULL)"
                )
            )
            conn.execute(
                sa.text(
                    "INSERT INTO scan_history (scan_id, status) "
                    "VALUES (1, 'success')"
                )
            )
            with Operations.context(MigrationContext.configure(conn)):
                mod.upgrade()
            cols = {c["name"] for c in sa.inspect(conn).get_columns("scan_history")}
            assert "arp_entry_count" in cols
            assert (
                conn.execute(
                    sa.text("SELECT arp_entry_count FROM scan_history")
                ).scalar()
                is None
            )
            with Operations.context(MigrationContext.configure(conn)):
                mod.downgrade()
            cols = {c["name"] for c in sa.inspect(conn).get_columns("scan_history")}
            assert "arp_entry_count" not in cols
            assert (
                conn.execute(sa.text("SELECT count(*) FROM scan_history")).scalar() == 1
            )
