"""Safer API tokens (0.2.0): probes, audit token id, per-token rate limits,
service users.

* ``/tools/{dns,ping,traceroute,port-scan,mtu}``: an API token needs a
  write scope; a web session needs only ``tools:run``, as before.
* Audit rows written during an API-token request carry ``api_token_id``;
  the admin audit API and the CSV export show it.
* The API rate limit applies to API-token requests, keyed by token id once
  the token is verified; web sessions are not limited by it (as before).
* Service users: cannot sign in, own tokens, act with their own role.

Every test that sends a token clears the cookie jar first: a cookie wins
over a Bearer header in ``get_current_user``.
"""

from __future__ import annotations

import csv
import io
from unittest.mock import MagicMock, patch

import pytest

from netmapper.api_tokens import generate_token, hash_token
from netmapper.auth import (
    _api_key_func,
    reset_api_rate_limiter,
    verified_api_tokens,
)
from netmapper.database import ApiToken, AuditLog, User

pytestmark = [pytest.mark.integration, pytest.mark.api_tokens]


def _store_token(db, user: User, scope: str, name: str | None = None) -> ApiToken:
    """Insert a token row for ``user``; return the row with ``.plaintext``."""
    plaintext, prefix = generate_token()
    row = ApiToken(
        user_id=user.id,
        name=name or f"test-{scope}",
        token_hash=hash_token(plaintext),
        token_prefix=prefix,
        scope=scope,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    row.plaintext = plaintext  # type: ignore[attr-defined]
    return row


def _bearer(client, plaintext: str) -> dict:
    client.cookies.clear()
    return {"Authorization": f"Bearer {plaintext}"}


def _make_service_user(client, headers, username="svc-agent", role="viewer"):
    resp = client.post(
        "/admin/service-users",
        json={"username": username, "role": role},
        headers=headers,
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


# (path, params, patched network_tools function, fake result)
_PROBES = [
    ("/tools/dns", {"name": "example.com"}, "dns_lookup", []),
    ("/tools/ping", {"target": "1.1.1.1"}, "ping", {"target": "1.1.1.1"}),
    ("/tools/traceroute", {"target": "1.1.1.1"}, "traceroute", []),
    ("/tools/port-scan", {"target": "1.1.1.1"}, "port_scan", []),
    ("/tools/mtu", {"target": "1.1.1.1"}, "mtu_probe", {"target": "1.1.1.1"}),
]


@pytest.fixture(autouse=True)
def _fresh_rate_limiter():
    reset_api_rate_limiter()
    yield
    reset_api_rate_limiter()


# ---------------------------------------------------------------------------
# 1. /tools/* probes
# ---------------------------------------------------------------------------


class TestToolsNeedWriteForTokens:
    @pytest.mark.parametrize("path,params,func,result", _PROBES)
    def test_read_token_gets_403(
        self, client, test_db, admin_user, path, params, func, result
    ):
        token = _store_token(test_db, admin_user, "read")
        with patch(f"netmapper.main.network_tools.{func}", return_value=result) as m:
            resp = client.get(
                path, params=params, headers=_bearer(client, token.plaintext)
            )
        assert resp.status_code == 403, resp.text
        assert "write" in resp.json()["detail"]
        m.assert_not_called()

    @pytest.mark.parametrize("path,params,func,result", _PROBES)
    def test_write_token_runs_probe(
        self, client, test_db, admin_user, path, params, func, result
    ):
        token = _store_token(test_db, admin_user, "write")
        with patch(f"netmapper.main.network_tools.{func}", return_value=result) as m:
            resp = client.get(
                path, params=params, headers=_bearer(client, token.plaintext)
            )
        assert resp.status_code == 200, resp.text
        m.assert_called_once()

    @pytest.mark.parametrize("path,params,func,result", _PROBES)
    def test_session_still_uses_get(
        self, client, admin_session_headers, path, params, func, result
    ):
        with patch(f"netmapper.main.network_tools.{func}", return_value=result):
            resp = client.get(path, params=params, headers=admin_session_headers)
        assert resp.status_code == 200, resp.text

    def test_session_without_tools_run_still_403(self, client, viewer_headers):
        resp = client.get(
            "/tools/ping", params={"target": "1.1.1.1"}, headers=viewer_headers
        )
        assert resp.status_code == 403

    def test_read_token_can_still_list_runs(self, client, test_db, admin_user):
        token = _store_token(test_db, admin_user, "read")
        resp = client.get("/tools/runs", headers=_bearer(client, token.plaintext))
        assert resp.status_code == 200


# ---------------------------------------------------------------------------
# 2. Audit rows name the token
# ---------------------------------------------------------------------------


class TestAuditTokenId:
    def test_token_request_records_token_id(
        self, client, test_db, admin_user, sample_switch_data
    ):
        token = _store_token(test_db, admin_user, "write", name="ci-agent")
        resp = client.post(
            "/switches",
            json=sample_switch_data,
            headers=_bearer(client, token.plaintext),
        )
        assert resp.status_code in (200, 201), resp.text
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "switch.create")
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert row is not None
        assert row.api_token_id == token.id
        assert row.actor_id == admin_user.id

    def test_session_request_has_no_token_id(
        self, client, test_db, admin_user, admin_session_headers, sample_switch_data
    ):
        # A token request first, so the shared session's User object has
        # carried a token id once; the session request must not reuse it.
        token = _store_token(test_db, admin_user, "read")
        cookies = dict(client.cookies)
        client.get("/devices", headers=_bearer(client, token.plaintext))
        client.cookies.update(cookies)
        resp = client.post(
            "/switches",
            json=sample_switch_data,
            headers=admin_session_headers,
        )
        assert resp.status_code in (200, 201), resp.text
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "switch.create")
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert row is not None
        assert row.api_token_id is None

    def test_admin_audit_api_and_export_show_token(
        self, client, test_db, admin_user, admin_session_headers
    ):
        token = _store_token(test_db, admin_user, "read", name="reader")
        test_db.add(
            AuditLog(
                actor_id=admin_user.id,
                actor_username=admin_user.username,
                action="test.token_row",
                api_token_id=token.id,
            )
        )
        test_db.add(AuditLog(action="test.session_row"))
        test_db.commit()

        resp = client.get(
            "/admin/audit-log",
            params={"action": "test.token_row"},
            headers=admin_session_headers,
        )
        assert resp.status_code == 200
        row = resp.json()["rows"][0]
        assert row["api_token_id"] == token.id
        assert row["api_token_name"] == "reader"
        assert row["api_token_prefix"] == token.token_prefix

        resp = client.get(
            "/admin/audit-log",
            params={"api_token_id": token.id},
            headers=admin_session_headers,
        )
        assert [r["action"] for r in resp.json()["rows"]] == ["test.token_row"]

        resp = client.get(
            "/audit-log",
            params={"action": "test.token_row"},
            headers=admin_session_headers,
        )
        assert resp.json()[0]["api_token_id"] == token.id

        resp = client.get(
            "/admin/audit-log/export",
            params={"format": "csv", "action": "test.token_row"},
            headers=admin_session_headers,
        )
        assert resp.status_code == 200
        rows = list(csv.DictReader(io.StringIO(resp.text)))
        assert rows[0]["api_token_id"] == str(token.id)

    def test_deleted_token_keeps_id_without_name(
        self, client, test_db, admin_session_headers
    ):
        test_db.add(AuditLog(action="test.gone_token", api_token_id=987654))
        test_db.commit()
        resp = client.get(
            "/admin/audit-log",
            params={"action": "test.gone_token"},
            headers=admin_session_headers,
        )
        row = resp.json()["rows"][0]
        assert row["api_token_id"] == 987654
        assert row["api_token_name"] is None
        assert row["api_token_prefix"] is None


# ---------------------------------------------------------------------------
# 3. Rate limits per token
# ---------------------------------------------------------------------------


def _mock_request(auth_header: str | None, client_host: str = "10.0.0.1"):
    req = MagicMock()
    req.url.path = "/devices"
    req.headers = {"Authorization": auth_header} if auth_header else {}
    req.client.host = client_host
    return req


class TestPerTokenRateLimit:
    def test_unverified_token_uses_ip_bucket(self):
        plaintext, _ = generate_token()
        key = _api_key_func(_mock_request(f"Bearer {plaintext}", "10.1.1.1"))
        assert key == "ip:10.1.1.1"

    def test_verified_token_uses_token_bucket(self, client, test_db, admin_user):
        token = _store_token(test_db, admin_user, "read")
        resp = client.get("/devices", headers=_bearer(client, token.plaintext))
        assert resp.status_code == 200
        key = _api_key_func(_mock_request(f"Bearer {token.plaintext}", "10.1.1.1"))
        assert key == f"token:{token.id}"

    def test_two_tokens_get_two_buckets(self, client, test_db, admin_user):
        a = _store_token(test_db, admin_user, "read", name="a")
        b = _store_token(test_db, admin_user, "read", name="b")
        for t in (a, b):
            client.get("/devices", headers=_bearer(client, t.plaintext))
        key_a = _api_key_func(_mock_request(f"Bearer {a.plaintext}"))
        key_b = _api_key_func(_mock_request(f"Bearer {b.plaintext}"))
        assert key_a != key_b
        assert {key_a, key_b} == {f"token:{a.id}", f"token:{b.id}"}

    def test_revoked_token_falls_back_to_ip(self, client, test_db, admin_user):
        token = _store_token(test_db, admin_user, "read")
        client.get("/devices", headers=_bearer(client, token.plaintext))
        assert verified_api_tokens.get(token.plaintext) == token.id
        from datetime import datetime, timezone

        token.revoked_at = datetime.now(timezone.utc).replace(tzinfo=None)
        test_db.commit()
        resp = client.get("/devices", headers=_bearer(client, token.plaintext))
        assert resp.status_code == 401
        assert verified_api_tokens.get(token.plaintext) is None
        key = _api_key_func(_mock_request(f"Bearer {token.plaintext}", "10.2.2.2"))
        assert key == "ip:10.2.2.2"

    def test_session_keying_unchanged(self):
        from netmapper.security import create_access_token

        jwt = create_access_token(subject="alice", role="admin")
        assert _api_key_func(_mock_request(f"Bearer {jwt}")) == "user:alice"
        assert _api_key_func(_mock_request(None, "10.3.3.3")) == "ip:10.3.3.3"

    @pytest.fixture
    def tiny_limit(self, monkeypatch):
        """Swap in an API limiter with a 3/minute budget for one test."""
        from slowapi import Limiter

        from netmapper import auth

        limiter = Limiter(
            key_func=_api_key_func, default_limits=["3/minute"], headers_enabled=True
        )
        monkeypatch.setattr(auth, "api_limiter", limiter)
        yield limiter
        limiter.reset()

    def test_each_token_has_its_own_budget(
        self, client, test_db, admin_user, tiny_limit
    ):
        a = _store_token(test_db, admin_user, "read", name="a")
        b = _store_token(test_db, admin_user, "read", name="b")
        ha = _bearer(client, a.plaintext)
        hb = {"Authorization": f"Bearer {b.plaintext}"}
        # Token a: the first request counts against the IP (not yet
        # verified); the next three use the token:<a> bucket of 3.
        codes_a = [client.get("/devices", headers=ha).status_code for _ in range(5)]
        assert codes_a == [200, 200, 200, 200, 429]
        resp = client.get("/devices", headers=ha)
        assert resp.status_code == 429
        assert "Retry-After" in resp.headers
        # Token b from the same IP still has its own budget.
        codes_b = [client.get("/devices", headers=hb).status_code for _ in range(4)]
        assert codes_b == [200, 200, 200, 200]

    def test_sessions_are_not_limited(self, client, admin_session_headers, tiny_limit):
        codes = [
            client.get("/devices", headers=admin_session_headers).status_code
            for _ in range(6)
        ]
        assert codes == [200] * 6

    def test_guessed_tokens_share_the_ip_budget(self, client, tiny_limit):
        client.cookies.clear()
        codes = []
        for _ in range(4):
            fake, _prefix = generate_token()
            codes.append(
                client.get(
                    "/devices", headers={"Authorization": f"Bearer {fake}"}
                ).status_code
            )
        assert codes == [401, 401, 401, 429]


# ---------------------------------------------------------------------------
# 4. Service users
# ---------------------------------------------------------------------------


class TestServiceUsers:
    def test_create_service_user(self, client, test_db, admin_session_headers):
        body = _make_service_user(client, admin_session_headers, "svc-read")
        assert body["is_service_account"] is True
        assert body["role"] == "viewer"
        assert body["must_change_password"] is False
        audit = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "admin.service_user.create")
            .one()
        )
        assert audit.target_id == str(body["id"])
        users = client.get("/admin/users", headers=admin_session_headers).json()
        assert any(
            u["username"] == "svc-read" and u["is_service_account"] for u in users
        )

    @pytest.mark.parametrize("username", ["", "-bad", "has space", "x" * 65])
    def test_bad_username_422(self, client, admin_session_headers, username):
        resp = client.post(
            "/admin/service-users",
            json={"username": username, "role": "viewer"},
            headers=admin_session_headers,
        )
        assert resp.status_code == 422

    def test_admin_role_refused(self, client, admin_session_headers):
        resp = client.post(
            "/admin/service-users",
            json={"username": "svc-admin", "role": "admin"},
            headers=admin_session_headers,
        )
        assert resp.status_code == 422

    def test_duplicate_username_409(self, client, admin_session_headers):
        _make_service_user(client, admin_session_headers, "svc-dup")
        resp = client.post(
            "/admin/service-users",
            json={"username": "svc-dup"},
            headers=admin_session_headers,
        )
        assert resp.status_code == 409

    def test_needs_cookie_session(self, client, test_db, admin_user, auth_headers):
        # Login JWT as bearer: refused.
        client.cookies.clear()
        resp = client.post(
            "/admin/service-users",
            json={"username": "svc-x"},
            headers=auth_headers,
        )
        assert resp.status_code == 403
        # API token (write): refused.
        token = _store_token(test_db, admin_user, "write")
        resp = client.post(
            "/admin/service-users",
            json={"username": "svc-y"},
            headers=_bearer(client, token.plaintext),
        )
        assert resp.status_code == 403

    def test_service_user_cannot_log_in(self, client, test_db, admin_session_headers):
        body = _make_service_user(client, admin_session_headers, "svc-login")
        user = test_db.get(User, body["id"])
        # Even with a known password, every login path refuses it.
        from netmapper.security import hash_password

        user.hashed_password = hash_password("Known-pass-123!")
        test_db.commit()
        client.cookies.clear()
        for path, kwargs in (
            (
                "/auth/login",
                {"data": {"username": "svc-login", "password": "Known-pass-123!"}},
            ),
            (
                "/auth/login/json",
                {"json": {"username": "svc-login", "password": "Known-pass-123!"}},
            ),
        ):
            resp = client.post(path, **kwargs)
            assert resp.status_code == 401, (path, resp.text)
        assert (
            test_db.query(AuditLog)
            .filter(
                AuditLog.action == "auth.login.failure",
                AuditLog.actor_username == "svc-login",
            )
            .count()
            == 2
        )

    def test_session_jwt_for_service_user_refused(self, client, admin_session_headers):
        _make_service_user(client, admin_session_headers, "svc-jwt")
        from netmapper.security import create_access_token

        jwt = create_access_token(subject="svc-jwt", role="viewer")
        client.cookies.clear()
        resp = client.get("/auth/me", headers={"Authorization": f"Bearer {jwt}"})
        assert resp.status_code == 401

    def test_password_routes_refused(self, client, admin_session_headers):
        body = _make_service_user(client, admin_session_headers, "svc-pw")
        for path in (
            f"/admin/users/{body['id']}/reset-password",
            f"/admin/users/{body['id']}/force-password-rotation",
        ):
            resp = client.post(path, headers=admin_session_headers)
            assert resp.status_code == 400, (path, resp.text)

    def test_forgot_password_creates_no_reset_token(
        self, client, test_db, admin_session_headers, monkeypatch
    ):
        from netmapper.database import PasswordRecoveryToken

        monkeypatch.setenv("NETMAPPER_BASE_URL", "https://nm.example.test")
        _make_service_user(client, admin_session_headers, "svc-forgot")
        resp = client.post(
            "/auth/forgot-password", json={"username_or_email": "svc-forgot"}
        )
        assert resp.status_code == 202
        assert test_db.query(PasswordRecoveryToken).count() == 0

    def test_cannot_become_admin(self, client, test_db, admin_session_headers):
        body = _make_service_user(client, admin_session_headers, "svc-promote")
        resp = client.patch(
            f"/admin/users/{body['id']}",
            json={"role": "admin"},
            headers=admin_session_headers,
        )
        assert resp.status_code == 422
        from netmapper.database import Role

        admin_role = test_db.query(Role).filter(Role.name == "admin").first()
        if admin_role is not None:
            resp = client.post(
                f"/admin/users/{body['id']}/role",
                json={"role_id": admin_role.id},
                headers=admin_session_headers,
            )
            assert resp.status_code == 422

    def test_token_for_service_user_uses_its_role(
        self, client, test_db, admin_user, admin_session_headers
    ):
        body = _make_service_user(client, admin_session_headers, "svc-viewer")
        resp = client.post(
            f"/admin/users/{body['id']}/api-tokens",
            json={"name": "agent:viewer", "scope": "write", "expires_in_days": 30},
            headers=admin_session_headers,
        )
        assert resp.status_code == 201, resp.text
        created = resp.json()
        assert created["plaintext_token"].startswith("nmt_")
        assert created["owner_id"] == body["id"]
        assert created["owner_username"] == "svc-viewer"
        assert created["owner_is_service_account"] is True
        audit = (
            test_db.query(AuditLog)
            .filter(
                AuditLog.action == "api_token.create",
                AuditLog.target_id == str(created["id"]),
            )
            .one()
        )
        assert audit.actor_id == admin_user.id
        assert audit.context["owner_user_id"] == body["id"]

        headers = _bearer(client, created["plaintext_token"])
        me = client.get("/auth/me", headers=headers).json()
        assert me["username"] == "svc-viewer"
        assert me["is_service_account"] is True
        assert me["token_id"] == created["id"]
        # Viewer RBAC, not admin RBAC, even with the write scope.
        assert client.get("/devices", headers=headers).status_code == 200
        assert client.get("/admin/users", headers=headers).status_code == 403
        assert client.get("/admin/audit-log", headers=headers).status_code == 403
        assert (
            client.get(
                "/tools/ping", params={"target": "1.1.1.1"}, headers=headers
            ).status_code
            == 403
        )
        # Service users cannot set a password through their token.
        resp = client.post(
            "/auth/change-password",
            json={"old_password": "x", "new_password": "y"},
            headers=headers,
        )
        assert resp.status_code == 400

    def test_token_only_for_service_users(
        self, client, viewer_user, admin_session_headers
    ):
        resp = client.post(
            f"/admin/users/{viewer_user.id}/api-tokens",
            json={"name": "x", "scope": "read"},
            headers=admin_session_headers,
        )
        assert resp.status_code == 400
        resp = client.post(
            "/admin/users/99999/api-tokens",
            json={"name": "x", "scope": "read"},
            headers=admin_session_headers,
        )
        assert resp.status_code == 404

    def test_disabled_service_user_gets_no_token(self, client, admin_session_headers):
        body = _make_service_user(client, admin_session_headers, "svc-off")
        client.patch(
            f"/admin/users/{body['id']}",
            json={"is_active": False},
            headers=admin_session_headers,
        )
        resp = client.post(
            f"/admin/users/{body['id']}/api-tokens",
            json={"name": "x", "scope": "read"},
            headers=admin_session_headers,
        )
        assert resp.status_code == 400

    def test_token_admin_refuses_api_tokens(
        self, client, test_db, admin_user, admin_session_headers
    ):
        body = _make_service_user(client, admin_session_headers, "svc-mint")
        token = _store_token(test_db, admin_user, "write")
        resp = client.post(
            f"/admin/users/{body['id']}/api-tokens",
            json={"name": "x", "scope": "write"},
            headers=_bearer(client, token.plaintext),
        )
        assert resp.status_code == 403

    def test_list_rotate_revoke_service_tokens(
        self, client, test_db, admin_user, admin_session_headers
    ):
        body = _make_service_user(client, admin_session_headers, "svc-list")
        created = client.post(
            f"/admin/users/{body['id']}/api-tokens",
            json={"name": "svc-tok", "scope": "read"},
            headers=admin_session_headers,
        ).json()
        own = client.post(
            "/admin/api-tokens",
            json={"name": "own-tok", "scope": "read"},
            headers=admin_session_headers,
        ).json()
        assert own["owner_id"] == admin_user.id
        assert own["owner_is_service_account"] is False

        listing = client.get("/admin/api-tokens", headers=admin_session_headers).json()
        names = {t["name"]: t for t in listing}
        assert {"svc-tok", "own-tok"} <= set(names)
        assert names["svc-tok"]["owner_username"] == "svc-list"

        only = client.get(
            "/admin/api-tokens",
            params={"user_id": body["id"]},
            headers=admin_session_headers,
        ).json()
        assert [t["name"] for t in only] == ["svc-tok"]

        resp = client.post(
            f"/admin/api-tokens/{created['id']}/rotate",
            headers=admin_session_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["owner_username"] == "svc-list"
        resp = client.delete(
            f"/admin/api-tokens/{created['id']}", headers=admin_session_headers
        )
        assert resp.status_code == 204
        actions = {
            r.action
            for r in test_db.query(AuditLog).filter(
                AuditLog.target_type == "api_token",
                AuditLog.target_id == str(created["id"]),
            )
        }
        assert actions == {"api_token.create", "api_token.rotate", "api_token.revoke"}

    def test_other_admins_and_people_tokens_stay_private(
        self, client, test_db, viewer_user, admin_session_headers
    ):
        theirs = _store_token(test_db, viewer_user, "read", name="viewer-own")
        listing = client.get("/admin/api-tokens", headers=admin_session_headers).json()
        assert "viewer-own" not in {t["name"] for t in listing}
        resp = client.get(
            "/admin/api-tokens",
            params={"user_id": viewer_user.id},
            headers=admin_session_headers,
        )
        assert resp.status_code == 404
        resp = client.delete(
            f"/admin/api-tokens/{theirs.id}", headers=admin_session_headers
        )
        assert resp.status_code == 404

    def test_disabled_service_user_token_stops_working(
        self, client, admin_session_headers
    ):
        body = _make_service_user(client, admin_session_headers, "svc-stop")
        created = client.post(
            f"/admin/users/{body['id']}/api-tokens",
            json={"name": "t", "scope": "read"},
            headers=admin_session_headers,
        ).json()
        csrf = admin_session_headers
        cookies = dict(client.cookies)
        client.patch(
            f"/admin/users/{body['id']}", json={"is_active": False}, headers=csrf
        )
        resp = client.get(
            "/devices", headers=_bearer(client, created["plaintext_token"])
        )
        assert resp.status_code == 401
        client.cookies.update(cookies)
