"""Permissions and routes of extensions in the admin views and role checks."""

from __future__ import annotations

import pytest
from fastapi import APIRouter, Depends, FastAPI, HTTPException

from netmapper import extension_state, extensions
from netmapper.auth import require_csrf, require_permission
from netmapper.permissions import ALL_PERMISSION_KEYS
from netmapper.rbac_shared import _validate_permission_keys
from tests._extension_fakes import FakeEntryPoint, manifest_text
from tests.test_extension_admin import install  # noqa: F401 - fixture

_KEY = "demo:run"
_GET = "GET /ext/demo/x"
_POST = "POST /ext/demo/x"


def _demo():
    router = APIRouter()
    run = Depends(require_permission(_KEY))
    router.get("/ext/demo/x", dependencies=[run])(lambda: {})
    router.post("/ext/demo/x", dependencies=[run, Depends(require_csrf)])(lambda: {})
    cls = type(
        "Demo",
        (extensions.Extension,),
        {
            "route_permissions": {_GET: _KEY, _POST: _KEY},
            "register": lambda self, ctx: ctx.register_permissions([_KEY]),
            "setup_app": lambda self, ctx: ctx.include_router(router),
        },
    )
    return FakeEntryPoint(
        "demo",
        cls,
        manifest=manifest_text(
            "demo",
            provides={
                "route_prefixes": ["/ext/demo/"],
                "permissions": [(_KEY, "Run the demo")],
            },
        ),
    )


@pytest.fixture
def demo(install):  # noqa: F811
    install(_demo())
    extensions.setup_app(FastAPI())


def _switch_off(db):
    extension_state.set_enabled(db, "demo", False, None)
    db.commit()
    extension_state.invalidate_cache()


def _entry(key=_KEY):
    return {
        "key": key,
        "description": "Run the demo",
        "category": "demo",
        "extension": "demo",
    }


def test_catalog_has_the_keys_of_an_extension_that_is_on(
    demo, client, auth_headers, test_db
):
    rbac = client.get("/admin/rbac/permissions", headers=auth_headers).json()
    assert rbac[-1] == _entry()
    assert [p["key"] for p in rbac[:-1]] == ALL_PERMISSION_KEYS
    assert {p["extension"] for p in rbac[:-1]} == {None}

    data = client.get("/admin/permissions", headers=auth_headers).json()
    assert data["permissions"] == rbac
    assert data["permission_to_roles"][_KEY] == ["admin"]
    assert data["route_extensions"] == {_GET: "demo", _POST: "demo"}
    assert data["route_permissions"][_GET] == _KEY
    assert data["route_token_scopes"][_GET] == "read"
    assert data["route_token_scopes"][_POST] == "write"


def test_catalog_drops_the_keys_of_an_extension_that_is_off(
    demo, client, auth_headers, test_db
):
    _switch_off(test_db)

    rbac = client.get("/admin/rbac/permissions", headers=auth_headers).json()
    assert [p["key"] for p in rbac] == ALL_PERMISSION_KEYS

    data = client.get("/admin/permissions", headers=auth_headers).json()
    assert data["permissions"] == rbac
    assert _KEY not in data["permission_to_roles"]
    assert data["route_extensions"] == {}
    assert _GET not in data["route_permissions"]
    assert _GET not in data["route_token_scopes"]


def test_auth_me_lists_the_keys_of_an_extension_that_is_on(demo, client, auth_headers):
    keys = client.get("/auth/me", headers=auth_headers).json()["permissions"]
    assert keys[: len(ALL_PERMISSION_KEYS)] == ALL_PERMISSION_KEYS
    assert keys[-1] == _KEY


def test_auth_me_drops_the_keys_of_an_extension_that_is_off(
    demo, client, auth_headers, test_db
):
    _switch_off(test_db)
    keys = client.get("/auth/me", headers=auth_headers).json()["permissions"]
    assert keys == ALL_PERMISSION_KEYS


def test_role_keys_of_an_extension_that_is_on_are_accepted(demo):
    _validate_permission_keys(["devices:read", _KEY])


@pytest.mark.parametrize("key", ["demo:other", "absent:run"])
def test_unknown_role_key_is_refused(demo, key):
    with pytest.raises(HTTPException) as caught:
        _validate_permission_keys([key])
    assert caught.value.status_code == 422


def test_off_extension_keeps_stored_keys_but_takes_no_new_one(demo, test_db):
    _switch_off(test_db)

    _validate_permission_keys(["devices:read", _KEY], stored=[_KEY])
    with pytest.raises(HTTPException):
        _validate_permission_keys([_KEY], stored=["devices:read"])
