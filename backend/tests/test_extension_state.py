"""The on/off state of extensions, and what the loader does with it."""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

import pytest
from sqlalchemy.exc import OperationalError

from netmapper import database, extension_state, extensions
from netmapper.database import AuditLog, ExtensionModule, SystemSettings, User
from tests._extension_fakes import (
    FakeEntryPoint,
    isolated_loader,
    manifest_text,
    state_database,
)

_DIST_ROOT = Path(__file__).resolve().parent / "fixtures" / "extension_dist"


@pytest.fixture
def install(monkeypatch):
    yield from isolated_loader(monkeypatch)


def _ep(extension_id, **fields):
    return FakeEntryPoint(
        extension_id,
        extensions.Extension,
        manifest=manifest_text(extension_id, **fields),
    )


def _ids() -> list:
    return [p.id for p in extensions.load_plugins()]


def _row(sessions, extension_id) -> ExtensionModule:
    with sessions() as db:
        return db.get(ExtensionModule, extension_id)


def _set(sessions, extension_id, enabled) -> None:
    with sessions() as db:
        extension_state.set_enabled(db, extension_id, enabled, None)
        db.commit()


# ---------------------------------------------------------------------------
# First sight and each start
# ---------------------------------------------------------------------------


def test_fresh_install_starts_off_unless_default_enabled(install, monkeypatch):
    sessions = state_database(monkeypatch, "fresh")
    off, on = _ep("off-one"), _ep("on-one", default_enabled=True)
    install(off, on)
    assert _ids() == ["on-one"]
    assert off.loaded is False
    assert _row(sessions, "off-one").enabled is False


def test_upgraded_install_starts_on(install, monkeypatch):
    sessions = state_database(monkeypatch, "upgrade")
    install(_ep("demo"))
    assert _ids() == ["demo"]
    assert _row(sessions, "demo").enabled is True


def _seed(sessions) -> str:
    with sessions() as db:
        return db.get(SystemSettings, extension_state.SEED_MODE_KEY).value


def test_upgrade_seed_counts_for_the_first_start_only(install, monkeypatch):
    sessions = state_database(monkeypatch, "upgrade")
    install(_ep("first"))
    assert _ids() == ["first"]
    assert _seed(sessions) == "fresh"

    monkeypatch.setenv(extensions.ENV_ENABLE, "named")
    later, named = _ep("later"), _ep("named")
    install(_ep("first"), later, named, _ep("by-default", default_enabled=True))
    assert _ids() == ["by-default", "first", "named"]
    assert later.loaded is False
    assert _row(sessions, "later").enabled is False
    with sessions() as db:
        modes = {
            row.target_id: row.context["seed_mode"]
            for row in db.query(AuditLog).filter_by(action="extension.first_seen")
        }
    assert (modes["first"], modes["later"]) == ("upgrade", "fresh")


def test_first_start_without_extensions_ends_the_upgrade_seed(install, monkeypatch):
    sessions = state_database(monkeypatch, "upgrade")
    install()
    assert _ids() == []
    assert _seed(sessions) == "upgrade"  # no database use at load
    extensions.run_startup(object(), None)
    assert _seed(sessions) == "fresh"

    install(_ep("later"))
    assert _ids() == []


def test_no_seed_row_counts_as_fresh(install, monkeypatch):
    state_database(monkeypatch, None)
    install(_ep("demo"))
    assert _ids() == []


def test_env_turns_on_at_first_sight_only(install, monkeypatch):
    sessions = state_database(monkeypatch, "fresh")
    monkeypatch.setenv(extensions.ENV_ENABLE, "demo, not-installed")
    install(_ep("demo"))
    monkeypatch.setenv(extensions.ENV_ENABLE, "demo")
    assert _ids() == ["demo"]
    _set(sessions, "demo", False)
    install(_ep("demo"))
    assert _ids() == []


def test_env_does_not_turn_on_a_known_extension(install, monkeypatch):
    sessions = state_database(monkeypatch, "fresh")
    install(_ep("demo"))
    assert _ids() == []
    monkeypatch.setenv(extensions.ENV_ENABLE, "demo")
    install(_ep("demo"))
    assert _ids() == []
    assert _row(sessions, "demo").enabled is False


def test_each_start_updates_the_row(install, monkeypatch):
    sessions = state_database(monkeypatch, "upgrade")
    install(_ep("demo", version="1.0.0"))
    _ids()
    first = _row(sessions, "demo")
    assert (first.last_version, first.interface) == ("1.0.0", "2")
    assert len(first.manifest_sha256) == 64
    assert first.changed_at is None and first.enabled_by is None

    install(_ep("demo", version="1.1.0"))
    _ids()
    second = _row(sessions, "demo")
    assert second.last_version == "1.1.0"
    assert second.manifest_sha256 != first.manifest_sha256
    assert second.first_seen_at == first.first_seen_at
    assert second.last_seen_at >= first.last_seen_at
    with sessions() as db:
        (audit,) = db.query(AuditLog).filter_by(action="extension.first_seen")
        assert (audit.actor_username, audit.target_id) == ("system", "demo")


def test_killed_extension_is_recorded_and_not_imported(install, monkeypatch):
    sessions = state_database(monkeypatch, "upgrade")
    ep = _ep("demo")
    install(ep)
    monkeypatch.setenv(extensions.ENV_KILL, "demo")
    assert _ids() == []
    assert ep.loaded is False
    assert _row(sessions, "demo").enabled is True


def test_dependent_of_an_off_extension_is_not_imported(install, monkeypatch):
    state_database(monkeypatch, "fresh")
    monkeypatch.setenv(extensions.ENV_ENABLE, "b,c")
    a, b, c = _ep("a"), _ep("b", requires=["a"]), _ep("c", requires=["b"])
    install(a, b, c)
    assert _ids() == []
    assert not (a.loaded or b.loaded or c.loaded)


def test_broken_extension_that_is_off_does_not_stop_startup(install, monkeypatch):
    state_database(monkeypatch, "fresh")
    install(FakeEntryPoint("demo", error=ImportError("boom")))
    assert _ids() == []


# ---------------------------------------------------------------------------
# The installed fixture distribution
# ---------------------------------------------------------------------------


@pytest.fixture
def demo_dist(monkeypatch, install):
    monkeypatch.syspath_prepend(str(_DIST_ROOT))
    monkeypatch.setenv(extensions.ENV_EXTENSION_ALLOWLIST, "demo-export")
    monkeypatch.delenv(extensions.ENV_ALLOWLIST, raising=False)
    importlib.invalidate_caches()
    extensions._reset_for_tests()
    for name in [n for n in sys.modules if n.split(".")[0] == "demo_export"]:
        del sys.modules[name]
    yield
    for name in [n for n in sys.modules if n.split(".")[0] == "demo_export"]:
        del sys.modules[name]


def test_off_distribution_is_not_imported(demo_dist, monkeypatch):
    state_database(monkeypatch, "fresh")
    assert extensions.load_plugins() == []
    assert "demo_export" not in sys.modules
    assert [p.id for p in extensions.migration_extensions()] == ["demo-export"]


def test_database_not_migrated(demo_dist, monkeypatch, caplog):
    state_database(monkeypatch, tables=False)
    with caplog.at_level("WARNING", logger="netmapper.extensions"):
        assert extensions.load_plugins() == []
    assert "demo_export" not in sys.modules
    assert "does not exist yet" in caplog.text
    assert [p.id for p in extensions.migration_extensions()] == ["demo-export"]
    # First boot: startup goes on.
    extensions.run_startup(object(), None)


def test_database_error_stops_startup(demo_dist, monkeypatch, caplog):
    def broken():
        raise OperationalError("SELECT 1", {}, Exception("secret-host"))

    monkeypatch.setattr(database, "SessionLocal", broken)
    with caplog.at_level("WARNING", logger="netmapper.extensions"):
        assert extensions.load_plugins() == []
    assert "demo_export" not in sys.modules
    assert "secret-host" not in caplog.text
    with pytest.raises(extensions.PluginLoadError, match="demo-export"):
        extensions.run_startup(object(), None)


def test_no_extension_means_no_database_use(install, monkeypatch):
    monkeypatch.setattr(database, "SessionLocal", None)
    install()
    assert _ids() == []


# ---------------------------------------------------------------------------
# Cache and changes
# ---------------------------------------------------------------------------


def _write_behind_the_cache(sessions, enabled) -> None:
    with sessions() as db:
        db.get(ExtensionModule, "demo").enabled = enabled
        db.commit()


def test_cache_expires_after_the_ttl(install, monkeypatch):
    sessions = state_database(monkeypatch, "upgrade")
    clock = [1000.0]
    monkeypatch.setattr(extension_state.time, "monotonic", lambda: clock[0])
    install(_ep("demo"))
    _ids()
    assert extension_state.enabled_states() == {"demo": True}
    _write_behind_the_cache(sessions, False)
    clock[0] += extension_state.CACHE_TTL_SECONDS - 1
    assert extension_state.enabled_states() == {"demo": True}
    with sessions() as db:
        assert extension_state.enabled_states(db) == {"demo": False}
    clock[0] += 2
    assert extension_state.enabled_states() == {"demo": False}


def test_failed_refresh_keeps_the_last_values(install, monkeypatch):
    state_database(monkeypatch, "upgrade")
    install(_ep("demo"))
    _ids()
    assert extension_state.enabled_states() == {"demo": True}

    def broken():
        raise OperationalError("SELECT 1", {}, Exception())

    monkeypatch.setattr(database, "SessionLocal", broken)
    extension_state.invalidate_cache()
    assert extension_state.enabled_states() == {"demo": True}


def test_set_enabled_records_who_and_clears_the_cache_on_commit(install, monkeypatch):
    sessions = state_database(monkeypatch, "upgrade")
    install(_ep("demo"))
    _ids()
    assert extension_state.enabled_states() == {"demo": True}
    with sessions() as db:
        user = User(username="boss", hashed_password="x", role="admin")
        db.add(user)
        db.commit()
        row = extension_state.set_enabled(db, "demo", False, user.id)
        assert row.enabled_by == user.id and row.changed_at is not None
        # Not committed yet: the cache is still right.
        assert extension_state.enabled_states() == {"demo": True}
        db.commit()
        assert extension_state.enabled_states() == {"demo": False}

        db.delete(user)
        db.commit()
    assert _row(sessions, "demo").enabled_by is None


def test_set_enabled_unknown_extension(install, monkeypatch):
    sessions = state_database(monkeypatch)
    with sessions() as db, pytest.raises(LookupError):
        extension_state.set_enabled(db, "nope", True, None)


# ---------------------------------------------------------------------------
# Dependency checks
# ---------------------------------------------------------------------------

_REQUIRES = {"a": (), "b": ("a",), "c": ("b",), "d": ("gone",)}


@pytest.mark.parametrize(
    "extension_id, states, refused",
    [
        ("a", {}, None),
        ("b", {"a": True}, None),
        ("b", {"a": False}, "requires a"),
        ("c", {"a": True}, "requires b"),
        ("d", {"gone": True}, "requires gone"),
    ],
)
def test_enable_refusal(extension_id, states, refused):
    reason = extension_state.enable_refusal(extension_id, _REQUIRES, states)
    assert reason is None if refused is None else refused in reason


@pytest.mark.parametrize(
    "extension_id, states, refused",
    [
        ("a", {"a": True}, None),
        ("a", {"b": False, "c": True}, None),
        ("a", {"b": True}, "required by b"),
        ("b", {"c": True}, "required by c"),
        ("c", {"a": True, "b": True}, None),
    ],
)
def test_disable_refusal(extension_id, states, refused):
    reason = extension_state.disable_refusal(extension_id, _REQUIRES, states)
    assert reason is None if refused is None else refused in reason
