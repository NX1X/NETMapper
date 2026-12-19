"""Core API token scope enforcement.

A ``read`` token may call only GET, HEAD and OPTIONS. Any other method
returns 403 with a clear message. A ``write`` token keeps the creator's
permissions, no more. The check runs once, in ``auth.get_current_user``,
right after the token authenticates.

Every test clears the TestClient cookie jar before it uses a token. A
login can set an ``access_token`` cookie, and a cookie wins over a Bearer
header, so a leftover cookie would mean the request does not use the token.
"""

from __future__ import annotations

import pytest

from netmapper.api_tokens import generate_token, hash_token
from netmapper.auth import SAFE_METHODS, token_scope_allows_write
from netmapper.database import ApiToken, Switch, User

pytestmark = [pytest.mark.integration, pytest.mark.api_tokens]


def _store_token(db, user: User, scope: str) -> str:
    """Insert an ApiToken row for ``user`` and return the plaintext."""
    plaintext, prefix = generate_token()
    db.add(
        ApiToken(
            user_id=user.id,
            name=f"test-{scope or 'empty'}",
            token_hash=hash_token(plaintext),
            token_prefix=prefix,
            scope=scope,
        )
    )
    db.commit()
    return plaintext


def _bearer(client, plaintext: str) -> dict:
    client.cookies.clear()
    return {"Authorization": f"Bearer {plaintext}"}


class TestReadScope:
    def test_read_token_can_get(self, client, test_db, admin_user):
        headers = _bearer(client, _store_token(test_db, admin_user, "read"))
        assert client.get("/devices", headers=headers).status_code == 200
        assert client.get("/neighbors", headers=headers).status_code == 200
        assert client.get("/auth/me", headers=headers).status_code == 200

    def test_read_token_can_head(self, client, test_db, admin_user):
        headers = _bearer(client, _store_token(test_db, admin_user, "read"))
        # HEAD on a GET route is not registered (405), but auth must not 403.
        resp = client.head("/devices", headers=headers)
        assert resp.status_code != 403

    def test_read_token_post_is_403(
        self, client, test_db, admin_user, sample_switch_data
    ):
        headers = _bearer(client, _store_token(test_db, admin_user, "read"))
        resp = client.post("/switches", json=sample_switch_data, headers=headers)
        assert resp.status_code == 403
        detail = resp.json()["detail"]
        assert "read-only scope" in detail
        assert "write" in detail
        assert test_db.query(Switch).count() == 0

    @pytest.mark.parametrize(
        "method, path",
        [
            ("PUT", "/switches/1"),
            ("PATCH", "/admin/log-settings"),
            ("DELETE", "/devices/1"),
            ("POST", "/scan"),
        ],
    )
    def test_read_token_unsafe_methods_are_403(
        self, client, test_db, admin_user, method, path
    ):
        headers = _bearer(client, _store_token(test_db, admin_user, "read"))
        resp = client.request(method, path, json={}, headers=headers)
        assert resp.status_code == 403
        assert "read-only scope" in resp.json()["detail"]

    def test_read_token_cannot_revoke_tokens(self, client, test_db, admin_user):
        headers = _bearer(client, _store_token(test_db, admin_user, "read"))
        row = test_db.query(ApiToken).first()
        resp = client.delete(f"/admin/api-tokens/{row.id}", headers=headers)
        assert resp.status_code == 403
        test_db.refresh(row)
        assert row.revoked_at is None

    def test_empty_stored_scope_is_read_only(
        self, client, test_db, admin_user, sample_switch_data
    ):
        headers = _bearer(client, _store_token(test_db, admin_user, ""))
        assert client.get("/devices", headers=headers).status_code == 200
        resp = client.post("/switches", json=sample_switch_data, headers=headers)
        assert resp.status_code == 403

    def test_invalid_stored_scope_is_read_only(
        self, client, test_db, admin_user, sample_switch_data
    ):
        # A scope the running edition does not know parses to an empty set.
        headers = _bearer(
            client, _store_token(test_db, admin_user, "write not-a-real-scope")
        )
        resp = client.post("/switches", json=sample_switch_data, headers=headers)
        assert resp.status_code == 403


class TestWriteScope:
    def test_write_token_can_post(
        self, client, test_db, admin_user, sample_switch_data
    ):
        headers = _bearer(client, _store_token(test_db, admin_user, "write"))
        resp = client.post("/switches", json=sample_switch_data, headers=headers)
        assert resp.status_code == 200, resp.text
        assert test_db.query(Switch).count() == 1

    def test_read_write_token_can_post(
        self, client, test_db, admin_user, sample_switch_data
    ):
        headers = _bearer(client, _store_token(test_db, admin_user, "read write"))
        resp = client.post("/switches", json=sample_switch_data, headers=headers)
        assert resp.status_code == 200, resp.text

    def test_write_token_cannot_revoke_token(self, client, test_db, admin_user):
        # Tokens cannot manage tokens, whatever their scope (0.1.3).
        headers = _bearer(client, _store_token(test_db, admin_user, "write"))
        row = test_db.query(ApiToken).first()
        resp = client.delete(f"/admin/api-tokens/{row.id}", headers=headers)
        assert resp.status_code == 403, resp.text
        assert "API tokens cannot manage API tokens" in resp.json()["detail"]
        test_db.refresh(row)
        assert row.revoked_at is None

    def test_write_token_keeps_creator_permissions_only(
        self, client, test_db, viewer_user, sample_switch_data
    ):
        # A viewer lacks switches:write, so a write token does not add it.
        headers = _bearer(client, _store_token(test_db, viewer_user, "write"))
        resp = client.post("/switches", json=sample_switch_data, headers=headers)
        assert resp.status_code == 403
        assert resp.json()["detail"] == "Missing permission: switches:write"
        assert client.get("/switches", headers=headers).status_code == 200


class TestCookieSessionUnaffected:
    def test_cookie_session_can_still_post(
        self, client, test_db, admin_user, sample_switch_data, monkeypatch
    ):
        # Non-Secure cookies so the http TestClient sends them back.
        monkeypatch.setenv("NETMAPPER_COOKIE_SECURE", "false")
        resp = client.post(
            "/auth/login", data={"username": "test-admin", "password": "admin-pw"}
        )
        assert resp.status_code == 200
        csrf = client.cookies.get("csrf_token", "")
        resp = client.post(
            "/switches", json=sample_switch_data, headers={"X-CSRF-Token": csrf}
        )
        assert resp.status_code == 200, resp.text


class TestScopeHelpers:
    def test_safe_methods(self):
        assert SAFE_METHODS == frozenset({"GET", "HEAD", "OPTIONS"})

    @pytest.mark.parametrize(
        "scope, expected",
        [
            (frozenset(), False),
            (frozenset({"read"}), False),
            (frozenset({"read:devices", "read:audit-log"}), False),
            (frozenset({"write"}), True),
            (frozenset({"read", "write"}), True),
            # Edition fine-grained write scopes pass the method gate; the
            # edition narrows them per endpoint with require_scope().
            (frozenset({"write:scan"}), True),
        ],
    )
    def test_token_scope_allows_write(self, scope, expected):
        assert token_scope_allows_write(scope) is expected
