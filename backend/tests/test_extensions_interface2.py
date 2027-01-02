"""Interface "2": loading order, the kill switch, the context and its checks.

``test_installed_distribution`` runs against the real fixture distribution in
``tests/fixtures/extension_dist``; the others use fake entry points.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

import pytest
from apscheduler.schedulers.background import BackgroundScheduler
from fastapi import APIRouter, Depends, FastAPI

from netmapper import extensions
from netmapper.auth import require_admin, require_csrf, require_permission
from netmapper.database import AuditLog
from tests._extension_fakes import FakeEntryPoint, isolated_loader, manifest_text

_DIST_ROOT = Path(__file__).resolve().parent / "fixtures" / "extension_dist"
_PREFIXES = ["/admin/ext/demo/", "/ext/demo/"]


@pytest.fixture
def fresh(monkeypatch):
    yield from isolated_loader(monkeypatch)


def _ep(extension_id, obj=extensions.Extension, provides=None, **fields):
    return FakeEntryPoint(
        extension_id,
        obj,
        manifest=manifest_text(extension_id, provides=provides, **fields),
    )


def _demo(provides=None, **attrs):
    """An entry point for extension "demo" whose class has ``attrs``."""
    provides = {"route_prefixes": _PREFIXES, **(provides or {})}
    return _ep("demo", type("Demo", (extensions.Extension,), attrs), provides)


def _router(path="/ext/demo/x", method="get", dependencies=("user",), prefix=""):
    calls = {
        "user": require_permission("devices:read"),
        "admin": require_admin,
        "csrf": require_csrf,
        "own": require_permission("demo:run"),
        "other": require_permission("nope:run"),
    }
    router = APIRouter(prefix=prefix)
    getattr(router, method)(
        path, dependencies=[Depends(calls[d]) for d in dependencies]
    )(lambda: {})
    return router


def _with_router(router, declared, **provides):
    return _demo(
        provides,
        route_permissions=declared,
        setup_app=lambda self, ctx: ctx.include_router(router),
    )


# ---------------------------------------------------------------------------
# The real fixture distribution
# ---------------------------------------------------------------------------


@pytest.fixture
def demo_dist(monkeypatch, fresh):
    # ``fresh`` only isolates the loader here: real entry points are read.
    monkeypatch.syspath_prepend(str(_DIST_ROOT))
    monkeypatch.setenv(extensions.ENV_EXTENSION_ALLOWLIST, "demo-export")
    monkeypatch.delenv(extensions.ENV_ALLOWLIST, raising=False)
    monkeypatch.delenv(extensions.ENV_DISABLE, raising=False)
    monkeypatch.delenv(extensions.ENV_KILL, raising=False)
    importlib.invalidate_caches()
    extensions._reset_for_tests()
    for name in [n for n in sys.modules if n.split(".")[0] == "demo_export"]:
        del sys.modules[name]
    yield
    for name in [n for n in sys.modules if n.split(".")[0] == "demo_export"]:
        del sys.modules[name]


def test_installed_distribution(demo_dist):
    (loaded,) = extensions.load_plugins()
    assert (loaded.id, loaded.name, loaded.version) == (
        "demo-export",
        "Demo export",
        "1.2.0",
    )
    assert extensions.features() == ["demo_export"]
    assert extensions.audit_export_format_names() == ["demo"]
    assert [p.key for p in extensions.extension_permissions()] == ["demo-export:run"]

    app = FastAPI()
    extensions.setup_app(app)
    paths = set(app.openapi()["paths"])
    assert paths == {"/ext/demo-export/items", "/admin/ext/demo-export/run"}

    scheduler = BackgroundScheduler()
    extensions.run_startup(app, scheduler)
    (job,) = scheduler.get_jobs()
    assert job.id == "ext.demo-export.nightly"
    assert job.func() == "ran"
    extensions.run_shutdown(app)


def test_kill_switch_does_not_import(demo_dist, monkeypatch, caplog):
    monkeypatch.setenv(extensions.ENV_KILL, "demo-export")
    with caplog.at_level("WARNING", logger="netmapper.extensions"):
        assert extensions.load_plugins() == []
    assert "demo_export" not in sys.modules
    assert "disabled by NETMAPPER_EXTENSIONS_DISABLED" in caplog.text
    assert [p.id for p in extensions.migration_extensions()] == ["demo-export"]
    app = FastAPI()
    extensions.setup_app(app)
    assert app.openapi()["paths"] == {}
    assert extensions.plugin_versions() == {}


def test_not_allowlisted_is_not_imported(demo_dist, monkeypatch):
    monkeypatch.delenv(extensions.ENV_EXTENSION_ALLOWLIST)
    assert extensions.load_plugins() == []
    assert "demo_export" not in sys.modules
    assert extensions.migration_extensions() == []


# ---------------------------------------------------------------------------
# Allowlist variables and the old entry point group
# ---------------------------------------------------------------------------


def test_both_allowlist_variables_count(monkeypatch):
    monkeypatch.setenv(extensions.ENV_ALLOWLIST, "one")
    monkeypatch.setenv(extensions.ENV_EXTENSION_ALLOWLIST, "two, Three_x")
    assert extensions.plugin_allowlist() == frozenset({"one", "two", "three-x"})


def test_old_group_loads_with_a_warning(fresh, caplog):
    ep = _ep("demo")
    ep.group = extensions.LEGACY_ENTRY_POINT_GROUP
    fresh(ep)
    with caplog.at_level("WARNING", logger="netmapper.extensions"):
        assert [p.id for p in extensions.load_plugins()] == ["demo"]
    assert "netmapper.plugins, which is deprecated" in caplog.text


def test_object_in_both_groups_loads_once(fresh, caplog):
    new, old = _ep("demo"), _ep("demo")
    old.group = extensions.LEGACY_ENTRY_POINT_GROUP
    fresh(new, old)
    with caplog.at_level("WARNING", logger="netmapper.extensions"):
        assert len(extensions.load_plugins()) == 1
    assert "deprecated" not in caplog.text
    assert old.loaded is False


# ---------------------------------------------------------------------------
# requires, and the kill switch
# ---------------------------------------------------------------------------


def test_requires_sets_the_order(fresh):
    calls = []

    class Recorder(extensions.Extension):
        def register(self, ctx):
            calls.append(ctx.id)

        def on_shutdown(self, ctx):
            calls.append(f"stop {ctx.id}")

    fresh(
        _ep("a", Recorder, requires=["c"]),
        _ep("b", Recorder),
        _ep("c", Recorder, requires=["b"]),
    )
    assert [p.id for p in extensions.load_plugins()] == ["b", "c", "a"]
    assert calls == ["b", "c", "a"]
    extensions.run_shutdown(object())
    assert calls[3:] == ["stop a", "stop c", "stop b"]


@pytest.mark.parametrize(
    "requires, message",
    [
        ({"a": ["b"], "b": ["a"]}, "cycle: a -> b -> a"),
        ({"a": ["a"]}, "cycle: a -> a"),
        ({"a": ["gone"]}, "requires the extension 'gone'"),
    ],
)
def test_bad_requires_stops_startup_without_imports(fresh, requires, message):
    eps = [_ep(i, requires=r) for i, r in requires.items()]
    fresh(*eps)
    with pytest.raises(extensions.PluginLoadError, match=message):
        extensions.load_plugins()
    assert not any(ep.loaded for ep in eps)


def test_kill_switch_also_skips_dependents(fresh, monkeypatch, caplog):
    a, b, c, d = (
        _ep("a"),
        _ep("b", requires=["a"]),
        _ep("c", requires=["b"]),
        _ep("d"),
    )
    fresh(a, b, c, d)
    monkeypatch.setenv(extensions.ENV_KILL, "a, not-installed")
    with caplog.at_level("WARNING", logger="netmapper.extensions"):
        assert [p.id for p in extensions.load_plugins()] == ["d"]
    assert not (a.loaded or b.loaded or c.loaded)
    assert "not-installed" in caplog.text


def test_kill_switch_covers_a_broken_extension(fresh, monkeypatch):
    broken = _ep("demo", version="not-a-version")
    fresh(broken)
    with pytest.raises(extensions.PluginLoadError, match="Semantic Version"):
        extensions.load_plugins()
    monkeypatch.setenv(extensions.ENV_KILL, "demo")
    assert extensions.load_plugins() == []
    assert broken.loaded is False


def test_kill_switch_is_audited(fresh, monkeypatch, test_db):
    from sqlalchemy.orm import sessionmaker

    from netmapper import database

    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=test_db.get_bind()))
    fresh(_ep("demo"))
    monkeypatch.setenv(extensions.ENV_KILL, "demo")
    extensions.run_startup(object(), None)
    row = test_db.query(AuditLog).filter_by(action="extension.killed_by_env").one()
    assert (row.actor_username, row.target_id) == ("system", "demo")


# ---------------------------------------------------------------------------
# Only what the manifest declares
# ---------------------------------------------------------------------------


async def _handler(config, subject, message, context, *, severity="info"):
    return True


_UNDECLARED = {
    "channel": lambda ctx: ctx.register_notification_channel("x", _handler),
    "format": lambda ctx: ctx.register_audit_export_format("x", str, "a/b", "x"),
    "scope": lambda ctx: ctx.register_token_scopes(["x:read"]),
    "permission": lambda ctx: ctx.register_permissions(["demo:run"]),
    "secrets": lambda ctx: ctx.register_secrets_provider("x", object),
    "coordinator": lambda ctx: ctx.set_scheduler_coordinator(object()),
    "legal": lambda ctx: ctx.register_legal_acceptance_hook(print),
    "update": lambda ctx: ctx.disable_update_check("no"),
    # The module functions are limited too, not only the context.
    "module function": lambda ctx: extensions.register_notification_channel(
        "x", _handler
    ),
}


@pytest.mark.parametrize("what", sorted(_UNDECLARED))
def test_undeclared_registration_is_refused(fresh, what):
    fresh(_demo(register=lambda self, ctx: _UNDECLARED[what](ctx)))
    with pytest.raises(extensions.PluginLoadError, match="does not declare"):
        extensions.load_plugins()
    assert extensions._channel_kinds == {}
    assert extensions._scheduler_coordinator is None


def test_swallowed_refusal_still_fails(fresh):
    def register(self, ctx):
        try:
            ctx.register_token_scopes(["x:read"])
        except ValueError:
            pass

    fresh(_demo(register=register))
    with pytest.raises(extensions.PluginLoadError, match="does not declare"):
        extensions.load_plugins()


def test_core_scope_and_permission_cannot_be_taken(fresh, monkeypatch):
    # The second extension appears after the first sync, so name it.
    monkeypatch.setenv(extensions.ENV_ENABLE, "devices")
    fresh(
        _demo(
            {"token_scopes": ["write"]},
            register=lambda self, ctx: ctx.register_token_scopes(["write"]),
        )
    )
    with pytest.raises(extensions.PluginLoadError, match="never replace"):
        extensions.load_plugins()

    # An id like a Core permission category must not reuse a Core key.
    fresh(
        _ep(
            "devices",
            type(
                "D",
                (extensions.Extension,),
                {
                    "register": lambda self, ctx: ctx.register_permissions(
                        ["devices:write"]
                    )
                },
            ),
            {"permissions": [("devices:write", "x")]},
        )
    )
    with pytest.raises(extensions.PluginLoadError, match="never replace"):
        extensions.load_plugins()


def test_migration_paths_must_match_the_manifest(fresh):
    fresh(_demo(migration_paths=lambda self: ("/somewhere",)))
    with pytest.raises(extensions.PluginLoadError, match="does not match"):
        extensions.load_plugins()


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "router, declared",
    [
        (_router(), {"GET /ext/demo/x": "devices:read"}),
        (_router("/x", prefix="/ext/demo"), {"GET /ext/demo/x": "devices:read"}),
        (
            _router("/admin/ext/demo/x", "post", ("admin", "csrf")),
            {"POST /admin/ext/demo/x": "admin"},
        ),
        (
            _router(dependencies=("own",)),
            {"GET /ext/demo/x": "demo:run"},
        ),
    ],
)
def test_declared_route_is_added(fresh, router, declared):
    fresh(
        _with_router(
            router, declared, permissions=[("demo:run", "Run"), ("demo:x", "X")]
        )
    )
    app = FastAPI()
    extensions.setup_app(app)
    assert len(app.openapi()["paths"]) == 1


def test_nested_router_is_checked(fresh):
    outer = APIRouter()
    outer.include_router(_router("/devices"))
    fresh(_with_router(outer, {"GET /devices": "devices:read"}))
    with pytest.raises(extensions.PluginLoadError, match="outside its declared"):
        extensions.setup_app(FastAPI())


def _websocket_router():
    router = APIRouter()
    router.websocket("/ext/demo/ws")(lambda websocket: None)
    return router


@pytest.mark.parametrize(
    "router, declared, message",
    [
        (
            _router("/devices"),
            {"GET /devices": "devices:read"},
            "outside its declared route prefixes",
        ),
        (
            _router("/ext/demo-other/x"),
            {"GET /ext/demo-other/x": "devices:read"},
            "outside its declared route prefixes",
        ),
        (_router(), {}, "route_permissions declares None"),
        (_router(), {"GET /ext/demo/x": "user"}, "declares 'user'"),
        (
            _router(dependencies=()),
            {"GET /ext/demo/x": "public"},
            "needs no sign-in",
        ),
        (
            _router(dependencies=("other",)),
            {"GET /ext/demo/x": "nope:run"},
            "does not declare and Core does not have",
        ),
        (
            _router(dependencies=("admin",)),
            {"GET /ext/demo/x": "admin"},
            "needs admin, so it must be under",
        ),
        (
            _router(method="post"),
            {"POST /ext/demo/x": "devices:read"},
            "lacks Depends\\(require_csrf\\)",
        ),
        (_websocket_router(), {}, "not an HTTP API route"),
    ],
)
def test_route_is_refused(fresh, router, declared, message):
    fresh(_with_router(router, declared))
    app = FastAPI()
    before = len(app.routes)
    with pytest.raises(extensions.PluginLoadError, match=message):
        extensions.setup_app(app)
    assert len(app.routes) == before


# ---------------------------------------------------------------------------
# The app is changed only through the context
# ---------------------------------------------------------------------------


class _Middleware:
    def __init__(self, app):
        self.app = app


@pytest.mark.parametrize(
    "change, what",
    [
        (lambda app: app.add_middleware(_Middleware), "middleware"),
        (lambda app: app.middleware("http")(_handler), "middleware"),
        (lambda app: app.get("/devices")(lambda: {}), "routes"),
        (lambda app: app.exception_handler(KeyError)(_handler), "exception"),
        (
            lambda app: app.dependency_overrides.update({require_admin: print}),
            "dependency overrides",
        ),
    ],
)
def test_direct_app_change_is_refused(fresh, change, what):
    # ctx._app is private; this stands for any other way to reach the app.
    fresh(_demo(setup_app=lambda self, ctx: change(ctx._app)))
    with pytest.raises(extensions.PluginLoadError, match=f"changed the app's {what}"):
        extensions.setup_app(FastAPI())


# ---------------------------------------------------------------------------
# Jobs and audit
# ---------------------------------------------------------------------------


def test_job_is_named_and_runs_only_while_loaded(fresh):
    runs = []
    fresh(
        _demo(
            {"jobs": ["tick"]},
            on_startup=lambda self, ctx: ctx.add_job(
                lambda: runs.append(1), "tick", trigger="interval", seconds=60
            ),
        )
    )
    scheduler = BackgroundScheduler()
    extensions.run_startup(FastAPI(), scheduler)
    (job,) = scheduler.get_jobs()
    assert job.id == "ext.demo.tick"
    job.func()
    assert runs == [1]
    fresh()  # no longer loaded
    job.func()
    assert runs == [1]


async def _coroutine_job():
    return None


@pytest.mark.parametrize(
    "func, name, message",
    [
        (print, "other", "does not declare"),
        (_coroutine_job, "tick", "not a coroutine"),
    ],
)
def test_job_is_refused(fresh, func, name, message):
    fresh(
        _demo(
            {"jobs": ["tick"]},
            on_startup=lambda self, ctx: ctx.add_job(func, name, trigger="date"),
        )
    )
    scheduler = BackgroundScheduler()
    with pytest.raises(extensions.PluginLoadError, match=message):
        extensions.run_startup(FastAPI(), scheduler)
    assert scheduler.get_jobs() == []


def test_audit_action_is_prefixed(fresh, test_db):
    contexts = []
    fresh(_demo(register=lambda self, ctx: contexts.append(ctx)))
    extensions.load_plugins()
    (ctx,) = contexts
    for action, expected in [
        ("ran", "ext.demo.ran"),
        ("ext.demo.ran", "ext.demo.ran"),
        ("switch.delete", "ext.demo.switch.delete"),
        ("ext.other.ran", "ext.demo.ext.other.ran"),
    ]:
        row = ctx.audit(test_db, action, actor_username="u")
        assert row.action == expected


@pytest.mark.parametrize("hook", ["setup_app", "on_startup"])
def test_failing_hook_stops_startup(fresh, hook):
    def boom(self, ctx):
        raise RuntimeError("no key")

    fresh(_demo(**{hook: boom}))
    with pytest.raises(extensions.PluginLoadError, match=f"{hook}\\(\\): no key"):
        if hook == "setup_app":
            extensions.setup_app(FastAPI())
        else:
            extensions.run_startup(FastAPI(), None)
