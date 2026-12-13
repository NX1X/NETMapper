"""organization_settings.compliance_mode must default to ``none``, not ``'none'``.

Migration 0036 declared ``server_default="'none'"``. SQLAlchemy quotes a
plain string server default, so the stored default kept the quotes and
``GET /organization`` returned ``"'none'"``. Migration 0050 fixes the
server default and the stored rows.

Coverage:
1. The 0050 module loads and chains onto 0049.
2. Against a SQLite engine: the 0036-style default stores the quoted value,
   0050 upgrade fixes existing rows and the default, and downgrade restores
   the old server default.
3. ``GET /organization`` returns ``compliance_mode == "none"`` on a fresh DB.
"""

from __future__ import annotations

import importlib.util
import pathlib

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations

_MIGRATION_PATH = (
    pathlib.Path(__file__).resolve().parent.parent
    / "netmapper"
    / "alembic"
    / "versions"
    / "20261213_010000_0050_org_compliance_default.py"
)


def _load_migration():
    spec = importlib.util.spec_from_file_location("mig_0050", _MIGRATION_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_0036_table(conn) -> None:
    """Create organization_settings the way 0035 + 0036 left it."""
    conn.execute(sa.text("CREATE TABLE organization_settings (id INTEGER PRIMARY KEY)"))
    conn.execute(sa.text("INSERT INTO organization_settings (id) VALUES (1)"))
    ops = Operations(MigrationContext.configure(conn))
    with ops.batch_alter_table("organization_settings") as batch_op:
        batch_op.add_column(
            sa.Column(
                "compliance_mode",
                sa.String(16),
                nullable=True,
                server_default="'none'",
            )
        )


def _modes(conn) -> list:
    return [
        r[0]
        for r in conn.execute(
            sa.text("SELECT compliance_mode FROM organization_settings ORDER BY id")
        )
    ]


@pytest.mark.unit
class TestMigration0050Module:
    def test_revision_chain(self):
        mod = _load_migration()
        assert mod.revision == "0050_org_compliance_default"
        assert mod.down_revision == "0049_log_settings_retention_90"
        assert len(mod.revision) <= 32


@pytest.mark.unit
class TestMigration0050OnSqlite:
    def test_quoted_default_is_the_cause(self):
        engine = sa.create_engine("sqlite://")
        with engine.begin() as conn:
            _make_0036_table(conn)
            assert _modes(conn) == ["'none'"]

    def test_upgrade_fixes_rows_and_default(self):
        mod = _load_migration()
        engine = sa.create_engine("sqlite://")
        with engine.begin() as conn:
            _make_0036_table(conn)
            conn.execute(
                sa.text(
                    "INSERT INTO organization_settings (id, compliance_mode) "
                    "VALUES (2, 'hipaa')"
                )
            )
            with Operations.context(MigrationContext.configure(conn)):
                mod.upgrade()
            # Quoted row fixed, a real choice left alone.
            assert _modes(conn) == ["none", "hipaa"]
            # New rows get the unquoted default.
            conn.execute(sa.text("INSERT INTO organization_settings (id) VALUES (3)"))
            assert _modes(conn)[2] == "none"

    def test_downgrade_restores_old_default_only(self):
        mod = _load_migration()
        engine = sa.create_engine("sqlite://")
        with engine.begin() as conn:
            _make_0036_table(conn)
            with Operations.context(MigrationContext.configure(conn)):
                mod.upgrade()
                mod.downgrade()
            # Existing data is not re-quoted.
            assert _modes(conn) == ["none"]
            # The 0036 server default is back.
            conn.execute(sa.text("INSERT INTO organization_settings (id) VALUES (2)"))
            assert _modes(conn)[1] == "'none'"


@pytest.mark.integration
class TestGetOrganizationComplianceDefault:
    def test_fresh_db_returns_unquoted_none(self, client, auth_headers):
        resp = client.get("/organization", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        assert resp.json()["compliance_mode"] == "none"
