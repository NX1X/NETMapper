"""Migration 0065: drop the empty license tables and ``license:manage``."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

from netmapper.database import Base
from netmapper.db_self_check import diff_schema
from netmapper.permissions import ALL_PERMISSION_KEYS

_SCRIPT_LOCATION = Path(__file__).resolve().parent.parent / "netmapper" / "alembic"
_BEFORE = "0064_ssh_profile_default"
_AFTER = "0065_license_tables_cleanup"
_TABLES = {"license_records", "license_check_attempts"}


def _config() -> Config:
    config = Config()
    config.set_main_option("script_location", str(_SCRIPT_LOCATION))
    return config


@pytest.fixture
def db(tmp_path, monkeypatch):
    """A SQLite database at revision 0064."""
    url = f"sqlite:///{tmp_path / 'mig0065.db'}"
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setenv("DATABASE_MIGRATION_URL", url)
    command.upgrade(_config(), _BEFORE)
    engine = sa.create_engine(url)
    yield engine
    engine.dispose()


def _run(engine, sql: str, **params) -> list:
    with engine.begin() as conn:
        result = conn.execute(sa.text(sql), params)
        return list(result) if result.returns_rows else []


def _tables(engine) -> set[str]:
    return set(sa.inspect(engine).get_table_names())


def _license_keys(engine) -> int:
    return _run(
        engine,
        "SELECT count(*) FROM role_permissions "
        "WHERE permission_key = 'license:manage'",
    )[0][0]


def _schema(engine) -> dict:
    inspector = sa.inspect(engine)
    return {
        name: (
            [
                (c["name"], str(c["type"]), c["nullable"], c["default"])
                for c in inspector.get_columns(name)
            ],
            sorted(i["name"] for i in inspector.get_indexes(name)),
            [
                (f["referred_table"], f["constrained_columns"], f["options"])
                for f in inspector.get_foreign_keys(name)
            ],
        )
        for name in _TABLES
    }


def test_revision_chain():
    script = ScriptDirectory.from_config(_config())
    assert script.get_revision(_AFTER).down_revision == _BEFORE
    assert len(_AFTER) <= 32


def test_catalog_has_no_license_permission():
    assert "license:manage" not in ALL_PERMISSION_KEYS


def test_empty_tables_are_dropped_and_role_row_removed(db):
    assert _TABLES <= _tables(db)
    assert _license_keys(db) == 1
    others = _run(db, "SELECT count(*) FROM role_permissions")[0][0] - 1

    command.upgrade(_config(), _AFTER)

    assert not _TABLES & _tables(db)
    assert _license_keys(db) == 0
    assert _run(db, "SELECT count(*) FROM role_permissions")[0][0] == others


@pytest.mark.parametrize("table", sorted(_TABLES))
def test_tables_with_data_are_kept(db, table, caplog):
    _run(db, f"INSERT INTO {table} (id) VALUES (1)")

    with caplog.at_level(logging.WARNING, logger="alembic.runtime.migration"):
        command.upgrade(_config(), _AFTER)

    assert _TABLES <= _tables(db)
    assert _run(db, f"SELECT count(*) FROM {table}")[0][0] == 1
    assert "they hold data" in caplog.text
    assert _license_keys(db) == 0
    # The startup schema check stays quiet about the kept tables.
    assert not [d for d in diff_schema(db, Base.metadata) if d.table in _TABLES]


def test_downgrade_recreates_dropped_tables(db):
    before = _schema(db)
    command.upgrade(_config(), _AFTER)

    command.downgrade(_config(), _BEFORE)

    assert _schema(db) == before
    # The role row is not restored.
    assert _license_keys(db) == 0
    # The upgrade runs again on the recreated tables.
    command.upgrade(_config(), _AFTER)
    assert not _TABLES & _tables(db)


def test_downgrade_keeps_the_data_of_kept_tables(db):
    _run(db, "INSERT INTO license_records (id) VALUES (1)")
    command.upgrade(_config(), _AFTER)

    command.downgrade(_config(), _BEFORE)

    assert _run(db, "SELECT count(*) FROM license_records")[0][0] == 1
