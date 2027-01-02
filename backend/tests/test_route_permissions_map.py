"""``ROUTE_PERMISSIONS`` (GET /admin/permissions) lists every Core route.

The map is written by hand so the admin page can show it without runtime
introspection. This test walks the routes and their dependency trees
(``netmapper.route_map``) and fails when a route is missing from the map, a
listed route no longer exists, or the listed requirement differs from what the
dependencies check. It does the same for the API-token scope sets
(``ROUTE_SESSION_ONLY`` and ``ROUTE_GET_NEEDS_WRITE_SCOPE``).
"""

from __future__ import annotations

from typing import Dict

from netmapper import route_map
from netmapper.main import (
    ROUTE_GET_NEEDS_WRITE_SCOPE,
    ROUTE_PERMISSIONS,
    ROUTE_SESSION_ONLY,
    app,
    route_token_scope,
)
from netmapper.permissions import ALL_PERMISSION_KEYS
from tests.test_route_auth_coverage import plugin_module_prefixes

PSEUDO_PERMISSIONS = {"admin", "user", "public"}


def _derived() -> Dict[str, route_map.RouteRequirement]:
    """The requirement of each Core route, from its dependencies."""
    prefixes = plugin_module_prefixes()
    return {
        key: info
        for key, info in route_map.route_requirements(app.routes).items()
        if not (prefixes and info.module.startswith(prefixes))
    }


def test_no_route_checks_two_permissions():
    double = {k: v.permissions for k, v in _derived().items() if len(v.permissions) > 1}
    assert not double, double


def test_every_route_is_listed():
    missing = sorted(set(_derived()) - set(ROUTE_PERMISSIONS))
    assert not missing, (
        "Routes missing from ROUTE_PERMISSIONS in backend/netmapper/main.py; "
        f"add them with the permission they need: {missing}"
    )


def test_no_stale_entries():
    stale = sorted(set(ROUTE_PERMISSIONS) - set(_derived()))
    assert not stale, f"ROUTE_PERMISSIONS lists routes that do not exist: {stale}"


def test_listed_requirement_matches_dependencies():
    derived = _derived()
    wrong = {
        key: (ROUTE_PERMISSIONS[key], info.need)
        for key, info in derived.items()
        if key in ROUTE_PERMISSIONS and ROUTE_PERMISSIONS[key] != info.need
    }
    assert not wrong, f"(listed, real) requirement differs: {wrong}"


def test_values_are_known_permissions():
    unknown = {
        v for v in ROUTE_PERMISSIONS.values() if v not in PSEUDO_PERMISSIONS
    } - set(ALL_PERMISSION_KEYS)
    assert not unknown, unknown


def test_session_only_set_matches_dependencies():
    real = {k for k, info in _derived().items() if info.session_only}
    assert set(ROUTE_SESSION_ONLY) == real


def test_get_write_scope_set_matches_dependencies():
    real = {
        k for k, info in _derived().items() if info.token_write and k.startswith("GET ")
    }
    assert set(ROUTE_GET_NEEDS_WRITE_SCOPE) == real


def test_route_token_scope_values():
    assert route_token_scope("GET /devices") == "read"
    assert route_token_scope("DELETE /devices/{device_id}") == "write"
    assert route_token_scope("GET /tools/ping") == "write"
    assert route_token_scope("POST /admin/api-tokens") == "session"
    assert route_token_scope("GET /admin/api-tokens") == "session"
    assert route_token_scope("GET /health") == "none"


def test_endpoint_serves_map_and_scopes(client, auth_headers):
    resp = client.get("/admin/permissions", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["route_permissions"] == ROUTE_PERMISSIONS
    scopes = data["route_token_scopes"]
    assert set(scopes) == set(ROUTE_PERMISSIONS)
    assert set(scopes.values()) <= {"read", "write", "session", "none"}
    # Without an extension, the catalog is Core's.
    assert [p["key"] for p in data["permissions"]] == ALL_PERMISSION_KEYS
    assert {p["extension"] for p in data["permissions"]} == {None}
    assert data["route_extensions"] == {}
    # Routes added after the first version of the map are listed.
    for key in (
        "GET /search",
        "GET /alert-rule-types",
        "POST /me/visit",
        "POST /me/visit/mark-seen",
        "POST /scan",
    ):
        assert key in data["route_permissions"], key
    # Every requirement the map uses has a row in permission_to_roles, so
    # the admin page can tick the roles.
    p2r = data["permission_to_roles"]
    for need in set(ROUTE_PERMISSIONS.values()):
        assert need in p2r, need
    assert p2r["admin"] == ["admin"]
    assert sorted(p2r["user"]) == ["admin", "operator", "viewer"]
