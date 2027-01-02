"""Each extension migrates in its own history (netmapper.plugin_migrations).

The end-to-end tests run ``alembic upgrade heads`` through ``alembic/env.py``
against a fresh database, with fake entry points and the fixture history in
``tests/fixtures/extension_history``.
"""

from __future__ import annotations

import textwrap
import uuid
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

from netmapper import extensions, plugin_migrations
from netmapper.database import Base
from netmapper.db_self_check import diff_schema

_BACKEND = Path(__file__).resolve().parent.parent
_SCRIPT_LOCATION = _BACKEND / "netmapper" / "alembic"
_FIXTURE_VERSIONS = (
    Path(__file__).resolve().parent / "fixtures" / "extension_history" / "versions"
)
_VERSION_TABLE = "alembic_version_ext_sample_ext"


class _FakeDist:
    def __init__(self, name):
        self.name, self.version = name, "0.0.1"


class _FakeEntryPoint:
    def __init__(self, name, obj):
        self.name, self.value, self._obj = name, f"fake:{name}", obj
        self.dist = _FakeDist(name)

    def load(self):
        return self._obj


@pytest.fixture
def plugins(monkeypatch):
    """Install fake plugins for one test; restore the real loader state.

    Each call replaces the installed set, so a test can remove a plugin."""
    saved = extensions._plugins
    monkeypatch.delenv(extensions.ENV_DISABLE, raising=False)

    # extensions.metadata is the importlib.metadata module itself, so the
    # patch is process-wide. Answer only the NETMapper plugin group and pass
    # every other group to the real function: pydantic looks up its own
    # plugin group on first import (env.py imports fastapi), and run alone
    # this file used to hand it a fake plugin as a pydantic plugin.
    real_entry_points = extensions.metadata.entry_points

    def install(*eps):
        monkeypatch.setattr(extensions, "_plugins", None)
        # Only allowlisted distributions load; allow the fakes. An empty
        # value means no plugin at all.
        monkeypatch.setenv(
            extensions.ENV_ALLOWLIST, ",".join(ep.dist.name for ep in eps)
        )

        def fake_entry_points(**kwargs):
            if kwargs.get("group") == extensions.ENTRY_POINT_GROUP:
                return list(eps)
            return real_entry_points(**kwargs)

        monkeypatch.setattr(extensions.metadata, "entry_points", fake_entry_points)

    install()
    yield install
    extensions._plugins = saved


def _plugin(
    extension_id="sample-ext", folder=_FIXTURE_VERSIONS, min_core=None, dist=None
):
    class SamplePlugin(extensions.Plugin):
        name = extension_id
        plugin_api = extensions.PLUGIN_API_VERSION
        min_core_revision = min_core

        def migration_paths(self):
            return (str(folder),)

    return _FakeEntryPoint(dist or "sample", SamplePlugin)


def _script() -> ScriptDirectory:
    config = Config()
    config.set_main_option("script_location", str(_SCRIPT_LOCATION))
    return ScriptDirectory.from_config(config)


def _upgrade(url: str, monkeypatch, revision: str = "heads") -> None:
    """``alembic upgrade`` through env.py. The Config has no ini file, so
    env.py leaves the process logging config alone."""
    monkeypatch.setenv("DATABASE_MIGRATION_URL", url)
    config = Config()
    config.set_main_option("script_location", str(_SCRIPT_LOCATION))
    command.upgrade(config, revision)


def _tables(url: str) -> set:
    engine = sa.create_engine(url)
    try:
        return set(sa.inspect(engine).get_table_names())
    finally:
        engine.dispose()


def _versions(url: str, table: str = "alembic_version") -> set:
    engine = sa.create_engine(url)
    try:
        with engine.connect() as conn:
            return set(
                conn.execute(sa.text(f"SELECT version_num FROM {table}")).scalars()
            )
    finally:
        engine.dispose()


def _schema_errors_and_extension_drift(url: str) -> list:
    engine = sa.create_engine(url)
    try:
        return [
            d
            for d in diff_schema(engine, Base.metadata)
            if d.severity == "error" or "ext_" in d.table
        ]
    finally:
        engine.dispose()


def _folder_with(tmp_path: Path, upgrade_body: str) -> Path:
    versions = tmp_path / "versions"
    versions.mkdir()
    (versions / "0001_custom.py").write_text(
        textwrap.dedent("""\
            import sqlalchemy as sa
            from alembic import op

            revision = "custom_0001"
            down_revision = None
            branch_labels = None
            depends_on = None


            def upgrade():
            """) + textwrap.indent(textwrap.dedent(upgrade_body), "    "),
        encoding="utf-8",
    )
    return versions


@pytest.fixture
def sqlite_url(tmp_path) -> str:
    return f"sqlite:///{tmp_path / 'ext.db'}"


# ---------------------------------------------------------------------------
# Names
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_names_are_built_from_the_id():
    assert plugin_migrations.version_table("sample-ext") == _VERSION_TABLE
    assert plugin_migrations.table_prefix("sample-ext") == "ext_sample_ext_"


@pytest.mark.unit
@pytest.mark.parametrize(
    "bad",
    [
        "",
        None,
        "Sample",
        "sample_ext",
        "1sample",
        "-sample",
        "sample-",
        "sample--ext",
        "sample ext",
        'x"; DROP TABLE users; --',
        "sample\n",
        "a" * 40,
    ],
)
def test_bad_extension_id_is_rejected(bad):
    with pytest.raises(RuntimeError, match="Invalid extension id"):
        plugin_migrations.version_table(bad)


@pytest.mark.unit
def test_longest_id_fits_a_postgres_identifier():
    table = plugin_migrations.version_table("a" * 39)
    assert len(f"{table}_pkc") == 63


@pytest.mark.unit
def test_bad_id_stops_before_core_migrates(plugins, sqlite_url, monkeypatch):
    plugins(_plugin(extension_id="Bad_Id"))
    with pytest.raises(RuntimeError, match="Invalid extension id"):
        _upgrade(sqlite_url, monkeypatch)
    assert _tables(sqlite_url) == set()


@pytest.mark.unit
def test_extension_migrations_lists_id_and_folder(plugins):
    assert plugin_migrations.extension_migrations() == []
    plugins(_plugin())
    assert plugin_migrations.extension_migrations() == [
        ("sample-ext", _FIXTURE_VERSIONS.resolve())
    ]


@pytest.mark.unit
def test_missing_directory_is_refused(plugins, tmp_path):
    plugins(_plugin(folder=tmp_path / "does-not-exist"))
    with pytest.raises(RuntimeError, match="Refusing to migrate"):
        plugin_migrations.extension_migrations()


@pytest.mark.unit
def test_repeated_id_is_refused(plugins):
    plugins(_plugin(dist="one"), _FakeEntryPoint("two", _plugin().load()))
    with pytest.raises(RuntimeError, match="Two extensions"):
        plugin_migrations.extension_migrations()


@pytest.mark.unit
def test_mismatched_plugin_stops_the_migration(plugins):
    class Old(extensions.Plugin):
        plugin_api = "0"

    plugins(_FakeEntryPoint("old", Old))
    with pytest.raises(extensions.PluginLoadError):
        plugin_migrations.extension_migrations()


# ---------------------------------------------------------------------------
# End to end (SQLite)
# ---------------------------------------------------------------------------


def test_core_alone_is_unchanged(sqlite_url, plugins, monkeypatch):
    _upgrade(sqlite_url, monkeypatch)
    assert _versions(sqlite_url) == set(_script().get_heads())
    assert not [t for t in _tables(sqlite_url) if "ext_" in t]
    assert _schema_errors_and_extension_drift(sqlite_url) == []


def test_extension_history_has_its_own_version_table(sqlite_url, plugins, monkeypatch):
    plugins(_plugin())
    _upgrade(sqlite_url, monkeypatch)
    _upgrade(sqlite_url, monkeypatch)  # a second start changes nothing

    assert _versions(sqlite_url) == set(_script().get_heads())
    assert _versions(sqlite_url, _VERSION_TABLE) == {"sampleext_0002"}
    assert "ext_sample_ext_items" in _tables(sqlite_url)
    assert _schema_errors_and_extension_drift(sqlite_url) == []


def test_core_still_upgrades_after_the_extension_is_removed(
    sqlite_url, plugins, monkeypatch
):
    plugins(_plugin())
    _upgrade(sqlite_url, monkeypatch)

    plugins()  # the folder and the plugin are gone
    _upgrade(sqlite_url, monkeypatch)

    assert _versions(sqlite_url) == set(_script().get_heads())
    assert "ext_sample_ext_items" in _tables(sqlite_url)
    assert _schema_errors_and_extension_drift(sqlite_url) == []

    plugins(_plugin())  # and it can come back
    _upgrade(sqlite_url, monkeypatch)
    assert _versions(sqlite_url, _VERSION_TABLE) == {"sampleext_0002"}


def test_upgrade_to_one_core_revision_leaves_extensions_alone(
    sqlite_url, plugins, monkeypatch
):
    plugins(_plugin())
    _upgrade(sqlite_url, monkeypatch, "0063_firmware_versions")
    assert _VERSION_TABLE not in _tables(sqlite_url)


def test_stamp_does_not_run_extension_migrations(sqlite_url, plugins, monkeypatch):
    plugins(_plugin())
    monkeypatch.setenv("DATABASE_MIGRATION_URL", sqlite_url)
    config = Config()
    config.set_main_option("script_location", str(_SCRIPT_LOCATION))
    command.stamp(config, "head")
    assert _tables(sqlite_url) == {"alembic_version"}


def test_older_core_revision_is_refused(sqlite_url, plugins, monkeypatch):
    _upgrade(sqlite_url, monkeypatch, "0063_firmware_versions")
    plugins(_plugin(min_core="0064_ssh_profile_default"))
    engine = sa.create_engine(sqlite_url)
    try:
        with pytest.raises(RuntimeError, match="needs Core database revision"):
            plugin_migrations.upgrade_extensions(engine, _script())
    finally:
        engine.dispose()
    assert "ext_sample_ext_items" not in _tables(sqlite_url)


def test_unknown_core_revision_is_refused(sqlite_url, plugins, monkeypatch):
    plugins(_plugin(min_core="9999_not_released"))
    with pytest.raises(RuntimeError, match="needs Core database revision"):
        _upgrade(sqlite_url, monkeypatch)
    assert _VERSION_TABLE not in _tables(sqlite_url)


def test_met_core_revision_is_accepted(sqlite_url, plugins, monkeypatch):
    plugins(_plugin(min_core="0063_firmware_versions"))
    _upgrade(sqlite_url, monkeypatch)
    assert _versions(sqlite_url, _VERSION_TABLE) == {"sampleext_0002"}


def test_table_outside_the_prefix_is_refused(
    sqlite_url, plugins, monkeypatch, tmp_path
):
    folder = _folder_with(
        tmp_path,
        'op.create_table("stray", sa.Column("id", sa.Integer, primary_key=True))\n',
    )
    plugins(_plugin(folder=folder))
    with pytest.raises(RuntimeError, match="outside its prefix.*stray"):
        _upgrade(sqlite_url, monkeypatch)


# ---------------------------------------------------------------------------
# PostgreSQL: transaction rollback and the runtime role's rights
# ---------------------------------------------------------------------------


@pytest.fixture
def fresh_postgres(postgres_url):
    """An empty database, plus a runtime-like role that gets DML on new tables
    by default, as deploy/postgres-init/netmapper-grants.psql sets it up."""
    suffix = uuid.uuid4().hex[:8]
    database, role = f"ext_mig_{suffix}", f"ext_app_{suffix}"
    admin = sa.create_engine(postgres_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(sa.text(f"CREATE DATABASE {database}"))
        conn.execute(sa.text(f"CREATE ROLE {role}"))
    url = (
        sa.make_url(postgres_url)
        .set(database=database)
        .render_as_string(hide_password=False)
    )
    engine = sa.create_engine(url)
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "ALTER DEFAULT PRIVILEGES IN SCHEMA public "
                f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {role}"
            )
        )
    engine.dispose()
    yield url, role
    with admin.connect() as conn:
        conn.execute(sa.text(f"DROP DATABASE {database} WITH (FORCE)"))
        conn.execute(sa.text(f"DROP ROLE {role}"))
    admin.dispose()


@pytest.mark.postgres_only
def test_postgres_extension_lifecycle(fresh_postgres, plugins, monkeypatch):
    url, role = fresh_postgres
    plugins(_plugin())
    _upgrade(url, monkeypatch)
    assert _versions(url, _VERSION_TABLE) == {"sampleext_0002"}

    engine = sa.create_engine(url)
    with engine.connect() as conn:
        rights = {
            privilege: conn.execute(
                sa.text("SELECT has_table_privilege(:role, :table, :privilege)"),
                {"role": role, "table": _VERSION_TABLE, "privilege": privilege},
            ).scalar()
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE")
        }
    engine.dispose()
    assert rights == {
        "SELECT": True,
        "INSERT": False,
        "UPDATE": False,
        "DELETE": False,
    }

    plugins()
    _upgrade(url, monkeypatch)
    assert _versions(url) == set(_script().get_heads())
    assert _schema_errors_and_extension_drift(url) == []


@pytest.mark.postgres_only
def test_postgres_refused_extension_leaves_no_tables(
    fresh_postgres, plugins, monkeypatch, tmp_path
):
    url, _role = fresh_postgres
    folder = _folder_with(
        tmp_path,
        """\
        op.create_table(
            "ext_sample_ext_ok", sa.Column("id", sa.Integer, primary_key=True)
        )
        op.create_table("stray", sa.Column("id", sa.Integer, primary_key=True))
        """,
    )
    plugins(_plugin(folder=folder))
    with pytest.raises(RuntimeError, match="outside its prefix"):
        _upgrade(url, monkeypatch)
    tables = _tables(url)
    assert not {"stray", "ext_sample_ext_ok", _VERSION_TABLE} & tables
    # Core's own migrations are committed and stay.
    assert _versions(url) == set(_script().get_heads())
