"""Migration 0066: the ``extension_modules`` table and the seed mode."""

from __future__ import annotations

from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

from netmapper.database import Base
from netmapper.db_self_check import diff_schema
from netmapper.extension_state import SEED_MODE_KEY

_SCRIPT_LOCATION = Path(__file__).resolve().parent.parent / "netmapper" / "alembic"
_BEFORE = "0065_license_tables_cleanup"
_AFTER = "0066_extension_modules"


def _config() -> Config:
    config = Config()
    config.set_main_option("script_location", str(_SCRIPT_LOCATION))
    return config


@pytest.fixture
def db(tmp_path, monkeypatch):
    """A SQLite database at revision 0065."""
    url = f"sqlite:///{tmp_path / 'mig0066.db'}"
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


def _seed_mode(engine) -> list:
    return [
        row[0]
        for row in _run(
            engine, "SELECT value FROM system_settings WHERE key = :k", k=SEED_MODE_KEY
        )
    ]


def _add_user(engine) -> None:
    users = sa.Table("users", sa.MetaData(), autoload_with=engine)
    values = {
        column.name: (False if isinstance(column.type, sa.Boolean) else "x")
        for column in users.columns
        if not column.nullable and column.server_default is None and column.name != "id"
    }
    for name in values:
        kind = users.columns[name].type
        if isinstance(kind, sa.Integer):
            values[name] = 0
        elif isinstance(kind, sa.DateTime):
            values[name] = sa.func.now()
    with engine.begin() as conn:
        conn.execute(users.insert().values(**values))


def test_revision_chain():
    script = ScriptDirectory.from_config(_config())
    assert script.get_revision(_AFTER).down_revision == _BEFORE
    assert len(_AFTER) <= 32


def test_fresh_install(db):
    command.upgrade(_config(), _AFTER)
    assert _seed_mode(db) == ["fresh"]
    assert _run(db, "SELECT count(*) FROM extension_modules")[0][0] == 0


def test_install_with_users(db):
    _add_user(db)
    command.upgrade(_config(), _AFTER)
    assert _seed_mode(db) == ["upgrade"]


def test_downgrade_and_upgrade_again(db):
    command.upgrade(_config(), _AFTER)
    command.downgrade(_config(), _BEFORE)
    assert "extension_modules" not in sa.inspect(db).get_table_names()
    assert _seed_mode(db) == []
    _add_user(db)
    command.upgrade(_config(), _AFTER)
    assert _seed_mode(db) == ["upgrade"]


def test_schema_matches_the_model(db):
    command.upgrade(_config(), "head")
    assert [
        d
        for d in diff_schema(db, Base.metadata)
        if d.table == "extension_modules" or d.severity == "error"
    ] == []
    (key,) = sa.inspect(db).get_foreign_keys("extension_modules")
    assert key["referred_table"] == "users"
    assert key["options"] == {"ondelete": "SET NULL"}
