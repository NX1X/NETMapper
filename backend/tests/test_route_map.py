"""``netmapper.route_map`` and ``netmapper.testing.assert_extension_routes``."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi import APIRouter, Depends

from netmapper import extensions, route_map
from netmapper.auth import (
    get_current_user,
    require_admin,
    require_cookie_session,
    require_csrf,
    require_permission,
    require_token_write_scope,
)
from netmapper.extension_manifest import parse_manifest
from netmapper.testing import assert_extension_routes
from tests._extension_fakes import manifest_text

_BACKEND = Path(__file__).resolve().parent.parent
_DIST = _BACKEND / "tests" / "fixtures" / "extension_dist"


def _add(router, method, path, *dependencies):
    getattr(router, method)(path, dependencies=[Depends(d) for d in dependencies])(
        lambda: {}
    )


def test_requirements_from_dependencies():
    inner = APIRouter()
    _add(inner, "get", "/public")
    _add(inner, "get", "/user", get_current_user)
    _add(inner, "get", "/perm", require_permission("devices:read"))
    _add(inner, "post", "/admin", require_admin, require_csrf)
    _add(inner, "get", "/session", require_admin, require_cookie_session)
    _add(inner, "get", "/probe", get_current_user, require_token_write_scope)
    inner.websocket("/ws")(lambda websocket: None)
    outer = APIRouter()
    outer.include_router(inner, prefix="/nested")

    found = route_map.route_requirements(outer.routes)

    assert {key: value.need for key, value in found.items()} == {
        "GET /nested/public": "public",
        "GET /nested/user": "user",
        "GET /nested/perm": "devices:read",
        "POST /nested/admin": "admin",
        "GET /nested/session": "admin",
        "GET /nested/probe": "user",
    }
    assert found["POST /nested/admin"].csrf
    assert not found["GET /nested/user"].csrf
    assert not found["GET /nested/public"].signed_in
    assert found["GET /nested/session"].session_only
    assert found["GET /nested/probe"].token_write
    assert found["GET /nested/perm"].permissions == {"devices:read"}


# ---------------------------------------------------------------------------
# assert_extension_routes
# ---------------------------------------------------------------------------


def _manifest():
    return parse_manifest(
        manifest_text(
            "demo",
            provides={
                "route_prefixes": ["/admin/ext/demo/", "/ext/demo/"],
                "permissions": [("demo:run", "Run")],
            },
        ).encode()
    )


def _extension(router, declared):
    cls = type(
        "Demo",
        (extensions.Extension,),
        {
            "route_permissions": declared,
            "setup_app": lambda self, ctx: ctx.include_router(router),
        },
    )
    return cls()


def _one(method="get", path="/ext/demo/x", *dependencies):
    router = APIRouter()
    _add(router, method, path, *dependencies)
    return router


def test_fixture_extension_passes(monkeypatch):
    monkeypatch.syspath_prepend(str(_DIST))
    from demo_export.extension import extension

    manifest = parse_manifest(
        (_DIST / "demo_export" / "netmapper-extension.toml").read_bytes()
    )
    assert_extension_routes(extension, manifest)
    assert extension.manifest is None  # the object is not changed


def test_uses_the_manifest_of_a_loaded_object():
    extension = _extension(
        _one("get", "/ext/demo/x", require_permission("demo:run")),
        {"GET /ext/demo/x": "demo:run"},
    )
    extension.manifest = _manifest()
    assert_extension_routes(extension)


def test_needs_a_manifest():
    with pytest.raises(AssertionError, match="no manifest"):
        assert_extension_routes(_extension(APIRouter(), {}))


_USER = get_current_user
_X = "GET /ext/demo/x"


@pytest.mark.parametrize(
    "router, declared, message",
    [
        (_one("get", "/devices", _USER), {"GET /devices": "user"}, "outside its"),
        (_one(), {_X: "public"}, "needs no sign-in"),
        (_one("get", "/ext/demo/x", _USER), {}, "route_permissions declares None"),
        (_one("get", "/ext/demo/x", _USER), {_X: "admin"}, "declares 'admin'"),
        (
            _one("get", "/ext/demo/x", require_permission("nope:run")),
            {_X: "nope:run"},
            "Core does not have",
        ),
        (
            _one(
                "get",
                "/ext/demo/x",
                require_permission("demo:run"),
                require_permission("devices:read"),
            ),
            {_X: "demo:run"},
            "more than one permission",
        ),
        (
            _one("get", "/ext/demo/x", require_admin),
            {_X: "admin"},
            "must be under /admin/ext/demo/",
        ),
        (
            _one("post", "/ext/demo/x", _USER),
            {"POST /ext/demo/x": "user"},
            r"lacks Depends\(require_csrf\)",
        ),
        (APIRouter(), {_X: "user"}, "has no such route"),
    ],
)
def test_broken_route_is_reported(router, declared, message):
    with pytest.raises(AssertionError, match=message):
        assert_extension_routes(_extension(router, declared), _manifest())


def test_all_problems_are_listed():
    router = APIRouter()
    _add(router, "get", "/ext/demo/open")
    _add(router, "post", "/ext/demo/x", _USER)
    router.websocket("/ext/demo/ws")(lambda websocket: None)

    with pytest.raises(AssertionError) as caught:
        assert_extension_routes(
            _extension(router, {"POST /ext/demo/x": "user"}), _manifest()
        )

    text = str(caught.value)
    assert "needs no sign-in" in text
    assert "require_csrf" in text
    assert "not an HTTP API route" in text


def test_import_needs_no_database():
    env = {"PATH": os.environ.get("PATH", "")}
    code = (
        "import sys, netmapper.testing; "
        "assert 'netmapper.database' not in sys.modules"
    )
    subprocess.run([sys.executable, "-c", code], cwd=_BACKEND, env=env, check=True)
