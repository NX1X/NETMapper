"""Every Core route needs an auth dependency unless it is on the allowlist.

The test walks ``app.routes`` (including routes added with
``include_router``) and the full dependency tree of each route. A route
counts as protected when ``auth.get_current_user`` appears anywhere in
that tree. ``require_permission``, ``require_admin`` and ``require_role``
all depend on it.

A new route without auth fails this test. To make a route public on
purpose, add it to ``PUBLIC_ROUTES`` with the reason.

Routes from loaded plugins (``plugin_module_prefixes()``) are checked by the
plugin's own test suite, so this file looks only at Core modules.
"""

from __future__ import annotations

from typing import Callable, Iterator, Optional, Tuple

import pytest
from fastapi import Depends, FastAPI
from fastapi.routing import APIRoute

from netmapper.auth import get_current_user, require_permission
from netmapper.main import app

# (method, path) -> reason the route is public.
PUBLIC_ROUTES: dict[Tuple[str, str], str] = {
    ("GET", "/health"): "liveness probe",
    ("GET", "/ready"): "readiness probe (DB ping)",
    ("GET", "/capabilities"): "edition and feature flags the login page reads",
    ("GET", "/"): "static legacy HTML page; its JS calls authenticated routes",
    ("POST", "/auth/login"): "login",
    ("POST", "/auth/login/json"): "login (JSON body)",
    ("POST", "/auth/login/totp"): "2FA step; needs the short-lived TOTP token",
    ("POST", "/auth/logout"): "logout; works with or without a valid session",
    ("GET", "/auth/bootstrap-status"): "tells the SPA whether a first admin exists",
    ("POST", "/auth/bootstrap"): "first admin; needs the one-time setup code",
    ("POST", "/auth/forgot-password"): "self-service password reset request",
    ("GET", "/auth/reset-password/{token}"): "reset link check; needs reset token",
    ("POST", "/auth/reset-password"): "password reset; needs reset token",
    ("GET", "/switches/import/template.csv"): "static CSV header template",
    ("GET", "/metrics"): "own NETMAPPER_METRICS_TOKEN bearer gate",
    ("GET", "/organization/logo"): "white-label logo for the login page",
    # The four API docs routes exist only outside production: the app is
    # built with docs_url / redoc_url / openapi_url set to None when
    # NETMAPPER_ENV=production (see test_auth_hardening.TestApiDocs).
    ("GET", "/openapi.json"): "API schema only; off in production",
    ("GET", "/docs"): "Swagger UI shell; off in production",
    ("GET", "/docs/oauth2-redirect"): "Swagger UI helper page; off in production",
    ("GET", "/redoc"): "ReDoc shell; off in production",
    ("HEAD", "/openapi.json"): "same as GET",
    ("HEAD", "/docs"): "same as GET",
    ("HEAD", "/docs/oauth2-redirect"): "same as GET",
    ("HEAD", "/redoc"): "same as GET",
}


def plugin_module_prefixes() -> Tuple[str, ...]:
    """Top-level packages of the loaded plugins (empty for Core alone).

    Core names no plugin package: the prefixes come from whatever plugins
    ``NETMAPPER_PLUGIN_ALLOWLIST`` let load in this process."""
    from netmapper import extensions

    packages = {
        (type(plugin).__module__ or "").split(".")[0]
        for plugin in extensions.load_plugins()
    }
    packages.discard("")
    packages.discard("netmapper")
    return tuple(sorted(packages))


def _iter_routes(
    routes,
) -> Iterator[Tuple[str, set, Optional[object], Optional[Callable]]]:
    """Yield ``(path, methods, dependant, endpoint)`` for every route.

    FastAPI 0.165+ wraps ``include_router`` results in an object that
    exposes ``effective_route_contexts()``; older versions flatten them
    into ``APIRoute`` entries. Both shapes are handled.
    """
    for route in routes:
        if isinstance(route, APIRoute):
            yield route.path, set(route.methods or ()), route.dependant, route.endpoint
        elif hasattr(route, "effective_route_contexts"):
            for ctx in route.effective_route_contexts():
                yield ctx.path, set(ctx.methods), ctx.dependant, ctx.endpoint
        else:
            methods = set(getattr(route, "methods", None) or {"GET"})
            yield getattr(route, "path", repr(route)), methods, None, None


def _dependency_calls(dependant) -> Iterator[Callable]:
    for sub in dependant.dependencies:
        yield sub.call
        yield from _dependency_calls(sub)


def _has_auth(dependant) -> bool:
    return any(call is get_current_user for call in _dependency_calls(dependant))


def _unprotected(target_app: FastAPI, prefixes=None):
    """Return sorted ``(method, path)`` pairs with no auth dependency.

    Routes from modules under ``prefixes`` are skipped; the default is
    :func:`plugin_module_prefixes`."""
    if prefixes is None:
        prefixes = plugin_module_prefixes()
    found = set()
    for path, methods, dependant, endpoint in _iter_routes(target_app.routes):
        module = getattr(endpoint, "__module__", "") or ""
        if module.startswith(prefixes):
            continue
        if dependant is not None and _has_auth(dependant):
            continue
        for method in methods:
            found.add((method, path))
    return sorted(found)


def test_every_core_route_has_auth_or_is_allowlisted():
    unexpected = [route for route in _unprotected(app) if route not in PUBLIC_ROUTES]
    assert not unexpected, (
        "Routes without an auth dependency (add Depends(get_current_user), "
        "require_permission(...) or require_admin, or add the route to "
        f"PUBLIC_ROUTES with a reason): {unexpected}"
    )


def test_allowlist_has_no_stale_entries():
    public_now = set(_unprotected(app))
    stale = sorted(set(PUBLIC_ROUTES) - public_now)
    assert not stale, (
        "PUBLIC_ROUTES lists routes that no longer exist or now require "
        f"auth; remove them: {stale}"
    )


@pytest.mark.parametrize(
    "path, permission",
    [
        ("/neighbors", "switches:read"),
        ("/switches/{switch_id}/neighbors", "switches:read"),
        ("/scan-history", "devices:read"),
        ("/history", "devices:read"),
        ("/devices/{device_id}/history", "devices:read"),
        ("/devices.csv", "devices:read"),
    ],
)
def test_formerly_public_reads_need_permission(path, permission):
    for route_path, methods, dependant, _ in _iter_routes(app.routes):
        if route_path == path and "GET" in methods:
            perms = set()
            for call in _dependency_calls(dependant):
                if getattr(call, "__qualname__", "").startswith("require_permission"):
                    for cell in call.__closure__ or ():
                        if isinstance(cell.cell_contents, str):
                            perms.add(cell.cell_contents)
            assert permission in perms, (path, perms)
            return
    pytest.fail(f"GET {path} not found")


def test_detector_flags_a_new_open_route():
    """The walker must catch an unauthenticated route, direct or nested."""
    from fastapi import APIRouter

    probe = FastAPI()

    @probe.get("/open")
    def _open():
        return {}

    @probe.get("/closed")
    def _closed(user=Depends(require_permission("devices:read"))):
        return {}

    router = APIRouter()

    @router.post("/nested-open")
    def _nested_open():
        return {}

    probe.include_router(router)

    flagged = _unprotected(probe, prefixes=())
    assert ("GET", "/open") in flagged
    assert ("POST", "/nested-open") in flagged
    assert ("GET", "/closed") not in flagged


@pytest.mark.parametrize(
    "path",
    [
        "/neighbors",
        "/switches/1/neighbors",
        "/scan-history",
        "/history",
        "/devices/1/history",
        "/devices.csv",
        "/system/oui-stats",
    ],
)
def test_formerly_public_reads_return_401_without_auth(client, path):
    client.cookies.clear()
    assert client.get(path).status_code == 401


@pytest.mark.parametrize(
    "path",
    ["/neighbors", "/scan-history", "/history", "/devices.csv"],
)
def test_viewer_can_still_read(client, viewer_headers, path):
    client.cookies.clear()
    assert client.get(path, headers=viewer_headers).status_code == 200
