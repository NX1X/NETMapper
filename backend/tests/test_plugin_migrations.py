"""Plugin migration directories reach Alembic (netmapper.plugin_migrations)."""

from __future__ import annotations

import sqlite3
import textwrap
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

from netmapper import extensions, plugin_migrations

_BACKEND = Path(__file__).resolve().parent.parent
_ALEMBIC_INI = _BACKEND / "alembic.ini"
_SCRIPT_LOCATION = _BACKEND / "netmapper" / "alembic"

_DUMMY_REVISION = textwrap.dedent('''\
    """Dummy plugin table."""

    import sqlalchemy as sa
    from alembic import op

    revision = "dummyplugin0001"
    down_revision = None
    branch_labels = ("dummyplugin",)
    depends_on = None


    def upgrade():
        op.create_table(
            "dummyplugin_items", sa.Column("id", sa.Integer, primary_key=True)
        )


    def downgrade():
        op.drop_table("dummyplugin_items")
    ''')


class _FakeEntryPoint:
    def __init__(self, name, obj):
        self.name, self.value, self._obj = name, f"fake:{name}", obj

    def load(self):
        return self._obj


@pytest.fixture
def plugins(monkeypatch):
    """Install fake plugins for one test; restore the real loader state."""
    saved = extensions._plugins
    monkeypatch.setattr(extensions, "_plugins", None)
    monkeypatch.delenv(extensions.ENV_DISABLE, raising=False)

    def install(*eps):
        monkeypatch.setattr(
            extensions.metadata, "entry_points", lambda group: list(eps)
        )

    yield install
    extensions._plugins = saved


def _dummy_plugin(versions_dir: Path):
    class DummyPlugin(extensions.Plugin):
        name = "dummy"
        plugin_api = extensions.PLUGIN_API_VERSION

        def migration_paths(self):
            return (str(versions_dir),)

    return _FakeEntryPoint("dummy", DummyPlugin)


@pytest.fixture
def dummy_versions(tmp_path) -> Path:
    versions = tmp_path / "dummy_versions"
    versions.mkdir()
    (versions / "0001_dummy.py").write_text(_DUMMY_REVISION, encoding="utf-8")
    return versions


def _script() -> ScriptDirectory:
    return ScriptDirectory.from_config(Config(str(_ALEMBIC_INI)))


@pytest.mark.unit
def test_core_alone_keeps_one_head(plugins):
    plugins()
    script = _script()
    locations = plugin_migrations.apply_plugin_version_locations(script)
    assert locations == [str(plugin_migrations.CORE_VERSIONS_DIR)]
    assert len(script.get_heads()) == 1


@pytest.mark.unit
def test_plugin_directory_adds_its_own_branch(plugins, dummy_versions):
    plugins(_dummy_plugin(dummy_versions))
    core_heads = _script().get_heads()
    assert len(core_heads) == 1

    script = _script()
    locations = plugin_migrations.apply_plugin_version_locations(script)
    assert locations == [
        str(plugin_migrations.CORE_VERSIONS_DIR),
        str(dummy_versions.resolve()),
    ]
    heads = set(script.get_heads())
    assert heads == set(core_heads) | {"dummyplugin0001"}
    assert script.get_revision("dummyplugin@head").revision == "dummyplugin0001"


@pytest.mark.unit
def test_missing_plugin_directory_is_refused(plugins, tmp_path):
    plugins(_dummy_plugin(tmp_path / "does-not-exist"))
    with pytest.raises(RuntimeError, match="Refusing to migrate"):
        plugin_migrations.version_locations()


@pytest.mark.unit
def test_mismatched_plugin_stops_the_migration(plugins, dummy_versions):
    class Old(extensions.Plugin):
        plugin_api = "0"

    plugins(_FakeEntryPoint("old", Old))
    with pytest.raises(extensions.PluginLoadError):
        plugin_migrations.version_locations()


@pytest.mark.unit
def test_env_py_runs_the_plugin_branch(plugins, dummy_versions, tmp_path, monkeypatch):
    """End to end through alembic/env.py: only the plugin branch is applied,
    so the test needs no Core schema. The Config has no ini file, so env.py
    leaves the process logging config alone."""
    plugins(_dummy_plugin(dummy_versions))
    db_file = tmp_path / "plugin.db"
    monkeypatch.setenv("DATABASE_MIGRATION_URL", f"sqlite:///{db_file}")
    cfg = Config()
    cfg.set_main_option("script_location", str(_SCRIPT_LOCATION))

    command.upgrade(cfg, "dummyplugin@head")

    with sqlite3.connect(db_file) as conn:
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        versions = [
            r[0] for r in conn.execute("SELECT version_num FROM alembic_version")
        ]
    assert "dummyplugin_items" in tables
    assert versions == ["dummyplugin0001"]
