"""Fake installed distributions for the extension tests."""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from netmapper import database, extension_state, extensions

_ROOTS: list = []
_ENGINES: list = []


def manifest_text(extension_id="demo", *, provides=None, **fields) -> str:
    """TOML for a manifest. ``fields`` replace or add top-level keys; a value of
    None removes one."""
    top = {
        "id": extension_id,
        "name": extension_id,
        "version": "0.0.1",
        "interface": "2",
        **fields,
    }
    # JSON strings, numbers, booleans and lists are valid TOML values.
    lines = [f"{k} = {json.dumps(v)}" for k, v in top.items() if v is not None]
    if provides:
        lines.append("[provides]")
        for key, value in provides.items():
            if key == "permissions":
                entries = ", ".join(
                    f"{{ key = {json.dumps(k)}, description = {json.dumps(d)} }}"
                    for k, d in value
                )
                lines.append(f"permissions = [{entries}]")
            else:
                lines.append(f"{key} = {json.dumps(value)}")
    return "\n".join(lines) + "\n"


class _File:
    def __init__(self, path: Path):
        self._path, self.name = path, path.name

    def locate(self) -> Path:
        return self._path


class FakeDist:
    """A distribution whose manifest is ``manifest`` (None: it ships none).
    ``root`` is the install location."""

    def __init__(self, name, version="0.0.1", manifest=None, root=None):
        self.name, self.version = name, version
        if root is None:
            root = Path(tempfile.mkdtemp(prefix="nm-fake-dist-"))
            _ROOTS.append(root)
        self.root = Path(root)
        self.files = []
        if manifest is not None:
            folder = Path(tempfile.mkdtemp(prefix="nm-fake-manifest-"))
            _ROOTS.append(folder)
            path = folder / "netmapper-extension.toml"
            path.write_text(manifest, encoding="utf-8")
            self.files.append(_File(path))

    def locate_file(self, path):
        return self.root / path


class FakeEntryPoint:
    """An entry point from distribution ``dist`` (default: same as ``name``),
    with a manifest for the extension id ``name``."""

    def __init__(
        self,
        name,
        obj=None,
        error=None,
        dist=None,
        dist_version="0.0.1",
        manifest="default",
        root=None,
        group=None,
    ):
        self.name, self.value, self._obj, self._error = name, f"fake:{name}", obj, error
        if manifest == "default":
            manifest = manifest_text(name)
        self.dist = FakeDist(dist or name, dist_version, manifest, root)
        self.group = group or extensions.ENTRY_POINT_GROUP
        self.loaded = False

    def load(self):
        self.loaded = True
        if self._error:
            raise self._error
        return self._obj


def remove_fake_files() -> None:
    while _ROOTS:
        shutil.rmtree(_ROOTS.pop(), ignore_errors=True)


_REGISTRIES = (
    "_channel_kinds",
    "_audit_export_formats",
    "_secrets_providers",
    "_token_scopes",
    "_permissions",
    "_contexts",
    "_owners",
    "_declared_kinds",
    "_declared_scopes",
    "_jobs_removed",
)
_LISTS = ("_legal_acceptance_hooks", "_state_unread", "_killed_by_env")
_VALUES = (
    "_plugins",
    "_none_installed",
    "_scheduler_coordinator",
    "_update_check_disabled_reason",
)


def state_database(monkeypatch, seed_mode="upgrade", tables=True):
    """Point ``database.SessionLocal`` at a new in-memory database that holds
    the extension state. ``seed_mode`` None writes no seed row. Returns the
    session factory."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    _ENGINES.append(engine)
    sessions = sessionmaker(bind=engine)
    if tables:
        database.Base.metadata.create_all(engine)
        if seed_mode:
            with sessions() as db:
                db.add(
                    database.SystemSettings(
                        key=extension_state.SEED_MODE_KEY, value=seed_mode
                    )
                )
                db.commit()
    # main.py binds ``SessionLocal`` by name at its first import. Import it
    # before the patch, or main keeps this test's factory for the whole run
    # and later tests (the scan background task) use a closed database.
    import netmapper.main  # noqa: F401, PLC0415

    monkeypatch.setattr(database, "SessionLocal", sessions)
    extension_state.invalidate_cache()
    return sessions


def isolated_loader(monkeypatch):
    """Generator for a fixture: isolated loader state, restored afterwards.
    Yields ``install(*entry_points, allow=None)``.

    The state database says "upgrade", so every extension of the first load is
    on. One that appears in a later load starts off."""
    state_database(monkeypatch)
    monkeypatch.delenv(extensions.ENV_ENABLE, raising=False)
    saved = {n: getattr(extensions, n).copy() for n in _REGISTRIES + _LISTS}
    saved_values = {n: getattr(extensions, n) for n in _VALUES}
    extensions._reset_for_tests()
    for variable in (
        extensions.ENV_DISABLE,
        extensions.ENV_KILL,
        extensions.ENV_EXTENSION_ALLOWLIST,
    ):
        monkeypatch.delenv(variable, raising=False)

    # extensions.metadata is the importlib.metadata module itself, so the
    # patch is process-wide. Answer only the NETMapper groups and pass every
    # other group (pydantic, pytest, ...) to the real function.
    real_entry_points = extensions.metadata.entry_points

    def install(*eps, allow=None):
        # Each call replaces the installed set, so a test can remove one.
        extensions._reset_for_tests()
        # Allowlist the fake distributions unless the test chooses the list.
        if allow is None:
            allow = [ep.dist.name for ep in eps]
        if allow:
            monkeypatch.setenv(extensions.ENV_ALLOWLIST, ",".join(allow))
        else:
            monkeypatch.delenv(extensions.ENV_ALLOWLIST, raising=False)

        def fake_entry_points(**kwargs):
            group = kwargs.get("group")
            if group in (
                extensions.ENTRY_POINT_GROUP,
                extensions.LEGACY_ENTRY_POINT_GROUP,
            ):
                return [ep for ep in eps if ep.group == group]
            return real_entry_points(**kwargs)

        monkeypatch.setattr(extensions.metadata, "entry_points", fake_entry_points)

    yield install
    extensions._reset_for_tests()
    for name, value in saved.items():
        target = getattr(extensions, name)
        if isinstance(target, list):
            target.extend(value)
        else:
            target.update(value)
    for name, value in saved_values.items():
        setattr(extensions, name, value)
    extension_state.invalidate_cache()
    while _ENGINES:
        _ENGINES.pop().dispose()
    remove_fake_files()
