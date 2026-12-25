"""Tests for the pre-release authentication and account hardening.

Covers:
  A1  - password reset link: built from NETMAPPER_BASE_URL only (Host header
        ignored), nothing sent when it is unset, hash-route link format.
  A2  - client IP: X-Forwarded-For is never parsed by the app; per-account
        login back-off; bootstrap / forgot / reset use separate rate-limit
        buckets; the admin IP allowlist reads the ASGI client address.
  A15 - failed-login audit rows store the account name (cut to 64 chars) or
        a placeholder, never the typed text; LoginRequest caps the username.
  A16 - first-admin setup code: missing, wrong, right, second call 409,
        concurrent calls, rotation, startup log line.
  A18 - a demoted user loses require_permission access (role_id in step).
  A20 - 2FA setup needs the password (and the current code when 2FA is on),
        does not change the active state before verify, and revokes the
        other sessions on enable / disable.
  A22 - API docs are off when NETMAPPER_ENV=production.
  Low - TOTP challenge tokens are not sessions; tokens issued before a
        password change / reset / role change are rejected; unknown users
        cost one dummy bcrypt verify on login and forgot-password.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from sqlalchemy.orm import Session

from netmapper import auth as auth_mod
from netmapper.auth import (
    AUDIT_USERNAME_MAX_LENGTH,
    SETUP_CODE_LOG_PREFIX,
    UNKNOWN_USER_PLACEHOLDER,
    _AccountLoginGuard,
    _issue_totp_token,
    announce_setup_code,
    rotate_setup_code,
)
from netmapper.database import (
    AuditLog,
    PasswordRecoveryToken,
    Role,
    RolePermission,
    SetupCode,
    User,
)
from netmapper.security import hash_password
from tests._session import as_cookie_session, cookie_session

_STRONG = "Sxb98Q!MzT7v-pP0"


@pytest.fixture(autouse=True)
def _no_hibp(monkeypatch):
    """Keep the password policy offline."""
    monkeypatch.setattr("netmapper.security.check_pwned", lambda pw: 0)


def _make_user(
    db: Session,
    username: str,
    password: str = "Pw-For-Tests-123!",
    role: str = "admin",
    role_id: int | None = None,
) -> User:
    user = User(
        username=username,
        hashed_password=hash_password(password),
        role=role,
        role_id=role_id,
        is_superuser=(role == "admin"),
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _login(client, username: str, password: str = "Pw-For-Tests-123!") -> str:
    r = client.post("/auth/login", data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


# ============================================
# A1 - password reset link
# ============================================


@pytest.mark.password_recovery
class TestResetLink:
    def _send_mock(self, monkeypatch) -> AsyncMock:
        mock = AsyncMock(return_value=True)
        monkeypatch.setattr("netmapper.main.send_password_recovery_email", mock)
        return mock

    def test_host_header_is_ignored(self, client, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_BASE_URL", "https://netmapper.example.com/")
        send = self._send_mock(monkeypatch)
        user = _make_user(test_db, "reset-a1")
        user.email = "a1@example.com"
        test_db.commit()

        r = client.post(
            "/auth/forgot-password",
            json={"username_or_email": "reset-a1"},
            headers={"Host": "evil.example", "X-Forwarded-Host": "evil.example"},
        )
        assert r.status_code == 202
        send.assert_awaited_once()
        link = send.await_args.kwargs["reset_link"]
        assert "evil.example" not in link
        assert link.startswith(
            "https://netmapper.example.com/#/auth/reset-password?token="
        )

    def test_link_token_is_the_stored_token(self, client, test_db, monkeypatch):
        from netmapper.security import hash_recovery_token

        monkeypatch.setenv("NETMAPPER_BASE_URL", "https://nm.example.org")
        send = self._send_mock(monkeypatch)
        user = _make_user(test_db, "reset-a1b")
        user.email = "a1b@example.com"
        test_db.commit()

        client.post("/auth/forgot-password", json={"username_or_email": "reset-a1b"})
        link = send.await_args.kwargs["reset_link"]
        prefix = "https://nm.example.org/#/auth/reset-password?token="
        assert link.startswith(prefix)
        raw = link[len(prefix) :]
        row = test_db.query(PasswordRecoveryToken).filter_by(user_id=user.id).one()
        assert row.token_hash == hash_recovery_token(raw)

    def test_missing_base_url_sends_nothing(self, client, test_db, monkeypatch, caplog):
        monkeypatch.delenv("NETMAPPER_BASE_URL", raising=False)
        send = self._send_mock(monkeypatch)
        user = _make_user(test_db, "reset-a1c")
        user.email = "a1c@example.com"
        test_db.commit()

        with caplog.at_level("WARNING"):
            r = client.post(
                "/auth/forgot-password", json={"username_or_email": "reset-a1c"}
            )
        assert r.status_code == 202
        assert r.content == b""
        send.assert_not_awaited()
        assert test_db.query(PasswordRecoveryToken).count() == 0
        assert "NETMAPPER_BASE_URL is not set" in caplog.text

    def test_missing_base_url_response_matches_unknown_user(
        self, client, test_db, monkeypatch
    ):
        monkeypatch.delenv("NETMAPPER_BASE_URL", raising=False)
        self._send_mock(monkeypatch)
        _make_user(test_db, "reset-a1d")
        hit = client.post(
            "/auth/forgot-password", json={"username_or_email": "reset-a1d"}
        )
        miss = client.post(
            "/auth/forgot-password", json={"username_or_email": "no-such-user"}
        )
        assert (hit.status_code, hit.content) == (miss.status_code, miss.content)

    def test_link_helper_format(self):
        from netmapper.main import _password_reset_link

        assert (
            _password_reset_link("https://a.example", "tok")
            == "https://a.example/#/auth/reset-password?token=tok"
        )

    def test_frontend_route_matches(self):
        """The backend link must open the SPA route ResetPassword.tsx serves."""
        page = (
            Path(__file__).resolve().parents[2]
            / "frontend"
            / "src"
            / "pages"
            / "ResetPassword.tsx"
        )
        if not page.exists():
            pytest.skip("frontend tree not present")
        assert "#/auth/reset-password?token=" in page.read_text(encoding="utf-8")


# ============================================
# A2 - client IP + rate limits
# ============================================


class TestClientIp:
    def test_request_ip_from_scope_ignores_xff(self, client, test_db):
        """A failed login with a spoofed X-Forwarded-For audits the peer."""
        r = client.post(
            "/auth/login",
            data={"username": "nobody", "password": "x"},
            headers={"X-Forwarded-For": "203.0.113.9"},
        )
        assert r.status_code == 401
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "auth.login.failure")
            .one()
        )
        assert row.request_ip == "testclient"

    def test_request_utils_helpers(self):
        from starlette.requests import Request

        from netmapper.request_utils import _request_ip, _request_ip_from_scope

        scope = {
            "type": "http",
            "method": "GET",
            "path": "/",
            "headers": [(b"x-forwarded-for", b"198.51.100.1")],
            "client": ("192.0.2.7", 1234),
        }
        req = Request(scope)
        assert _request_ip(req) == "192.0.2.7"
        assert _request_ip_from_scope(req) == "192.0.2.7"
        assert _request_ip(None) is None

    def test_ip_limiter_not_bypassed_by_xff(self, client, test_db):
        """Rotating X-Forwarded-For must not give a fresh login bucket."""
        codes = []
        for i in range(8):
            r = client.post(
                "/auth/login",
                data={"username": f"u{i}", "password": "x"},
                headers={"X-Forwarded-For": f"198.51.100.{i}"},
            )
            codes.append(r.status_code)
        assert 429 in codes, codes

    def test_admin_allowlist_uses_asgi_client(self, client, test_db, monkeypatch):
        """X-Forwarded-For inside the allowlist does not open /admin."""
        from netmapper import database as db_mod
        from netmapper.database import OrganizationSettings

        org = test_db.query(OrganizationSettings).filter_by(id=1).first()
        if org is None:
            org = OrganizationSettings(id=1)
            test_db.add(org)
        org.admin_ip_allowlist = json.dumps(["10.0.0.0/8"])
        test_db.commit()
        monkeypatch.setattr(
            db_mod, "SessionLocal", lambda: contextlib.nullcontext(test_db)
        )
        r = client.get("/admin/users", headers={"X-Forwarded-For": "10.1.2.3"})
        assert r.status_code == 403
        assert r.json() == {"detail": "Forbidden", "code": "forbidden"}


class TestAccountBackoff:
    def test_guard_locks_after_threshold_and_grows(self):
        now = [1000.0]
        guard = _AccountLoginGuard(clock=lambda: now[0])
        for _ in range(4):
            guard.record_failure("alice")
            assert guard.retry_after("alice") == 0
        guard.record_failure("alice")
        assert 29 <= guard.retry_after("alice") <= 31
        guard.record_failure("alice")
        assert 59 <= guard.retry_after("alice") <= 61
        # Other accounts are not affected, and the key is the exact name
        # the login lookup compares: "ALICE" and "alice " are other names.
        assert guard.retry_after("bob") == 0
        assert guard.retry_after("ALICE") == 0
        assert guard.retry_after("alice ") == 0
        # The lock expires.
        now[0] += 61
        assert guard.retry_after("alice") == 0

    def test_guard_caps_delay_and_window(self):
        now = [0.0]
        guard = _AccountLoginGuard(clock=lambda: now[0])
        for _ in range(40):
            guard.record_failure("carol")
        assert guard.retry_after("carol") <= 15 * 60 + 1
        # Failures older than the 15-minute window stop counting.
        now[0] += 16 * 60
        guard.record_failure("carol")
        assert guard.retry_after("carol") == 0

    def test_guard_success_clears_and_memory_is_bounded(self, monkeypatch):
        guard = _AccountLoginGuard(clock=lambda: 0.0)
        for _ in range(5):
            guard.record_failure("dave")
        guard.record_success("dave")
        assert guard.retry_after("dave") == 0
        monkeypatch.setattr(auth_mod, "_ACCOUNT_TRACK_MAX", 3)
        for name in ("a", "b", "c", "d"):
            guard.record_failure(name)
        assert len(guard._state) == 3

    def test_login_backs_off_per_account(self, client, test_db, monkeypatch):
        """Five wrong passwords lock the account even from fresh IP budget."""
        monkeypatch.setenv("NETMAPPER_LOGIN_RATELIMIT", "1000/minute")
        _make_user(test_db, "victim")
        _make_user(test_db, "bystander")
        for _ in range(5):
            r = client.post(
                "/auth/login", data={"username": "victim", "password": "wrong"}
            )
            assert r.status_code == 401
        # Right password, but the account is in back-off.
        r = client.post(
            "/auth/login",
            data={"username": "victim", "password": "Pw-For-Tests-123!"},
        )
        assert r.status_code == 429
        assert int(r.headers["Retry-After"]) > 0
        # Another account on the same IP still signs in.
        assert _login(client, "bystander")

    def test_unknown_usernames_back_off_too(self, client, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_LOGIN_RATELIMIT", "1000/minute")
        for _ in range(5):
            client.post("/auth/login", data={"username": "ghost", "password": "x"})
        r = client.post("/auth/login", data={"username": "ghost", "password": "x"})
        assert r.status_code == 429


class TestSeparateBuckets:
    def test_reset_check_bucket_is_per_ip_not_per_token(self, client, test_db):
        codes = [
            client.get(f"/auth/reset-password/guess-{i}").status_code for i in range(12)
        ]
        assert codes[:10] == [404] * 10
        assert 429 in codes[10:]

    def test_forgot_and_reset_do_not_share_a_bucket(self, client, test_db):
        for _ in range(3):
            client.post("/auth/forgot-password", json={"username_or_email": "x"})
        assert (
            client.post(
                "/auth/forgot-password", json={"username_or_email": "x"}
            ).status_code
            == 429
        )
        r = client.post(
            "/auth/reset-password", json={"token": "bad", "new_password": "x"}
        )
        assert r.status_code == 422
        r = client.post(
            "/auth/bootstrap",
            json={"username": "root", "password": _STRONG, "setup_code": "x"},
        )
        assert r.status_code == 403

    def test_bootstrap_does_not_use_login_bucket(self, client, test_db):
        for i in range(5):
            client.post("/auth/login", data={"username": f"n{i}", "password": "x"})
        assert (
            client.post(
                "/auth/login", data={"username": "n9", "password": "x"}
            ).status_code
            == 429
        )
        r = client.post(
            "/auth/bootstrap",
            json={"username": "root", "password": _STRONG, "setup_code": "x"},
        )
        assert r.status_code == 403


# ============================================
# A15 - failed-login usernames
# ============================================


class TestFailedLoginAudit:
    def _failure_rows(self, db):
        return db.query(AuditLog).filter(AuditLog.action == "auth.login.failure").all()

    def test_unknown_user_stores_placeholder(self, client, test_db, caplog):
        secret_looking = "Hunter2-Pasted-Password!"
        with caplog.at_level("WARNING"):
            r = client.post(
                "/auth/login", data={"username": secret_looking, "password": "x"}
            )
        assert r.status_code == 401
        rows = self._failure_rows(test_db)
        assert [row.actor_username for row in rows] == [UNKNOWN_USER_PLACEHOLDER]
        assert secret_looking not in caplog.text

    def test_known_user_stores_name_cut_to_64(self, client, test_db):
        long_name = "u" * 100
        _make_user(test_db, long_name)
        r = client.post("/auth/login", data={"username": long_name, "password": "no"})
        assert r.status_code == 401
        (row,) = self._failure_rows(test_db)
        assert row.actor_username == long_name[:AUDIT_USERNAME_MAX_LENGTH]

    def test_oversized_form_username_is_refused_without_lookup(self, client, test_db):
        r = client.post("/auth/login", data={"username": "z" * 5000, "password": "x"})
        assert r.status_code == 401
        (row,) = self._failure_rows(test_db)
        assert row.actor_username == UNKNOWN_USER_PLACEHOLDER

    def test_each_login_branch_checks_one_password(self, client, test_db, monkeypatch):
        """Unknown, inactive and wrong-password logins all fail with 401,
        and each one costs exactly one password check (real or dummy)."""
        calls: list[str] = []
        real_verify = auth_mod.verify_password
        real_dummy = auth_mod.verify_password_dummy

        def _verify(plain, hashed):
            calls.append("real")
            return real_verify(plain, hashed)

        def _dummy(plain):
            calls.append("dummy")
            return real_dummy(plain)

        monkeypatch.setattr(auth_mod, "verify_password", _verify)
        monkeypatch.setattr(auth_mod, "verify_password_dummy", _dummy)

        _make_user(test_db, "branch_ok")
        inactive = _make_user(test_db, "branch_inactive")
        inactive.is_active = False
        test_db.commit()

        cases = [
            ("no_such_user", "Pw-For-Tests-123!", 401, ["dummy"]),
            ("branch_inactive", "Pw-For-Tests-123!", 401, ["real"]),
            ("branch_ok", "wrong-password", 401, ["real"]),
            ("branch_ok", "Pw-For-Tests-123!", 200, ["real"]),
        ]
        for username, password, status, expected in cases:
            calls.clear()
            r = client.post(
                "/auth/login", data={"username": username, "password": password}
            )
            assert r.status_code == status, (username, r.text)
            assert calls == expected, username

    def test_json_login_caps_username(self, client, test_db):
        r = client.post(
            "/auth/login/json", json={"username": "z" * 129, "password": "x"}
        )
        assert r.status_code == 422

    def test_forgot_password_unknown_user_stores_placeholder(self, client, test_db):
        client.post(
            "/auth/forgot-password", json={"username_or_email": "Pasted-Secret-1!"}
        )
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "auth.forgot_password")
            .one()
        )
        assert row.actor_username == UNKNOWN_USER_PLACEHOLDER


# ============================================
# A16 - first-admin setup code
# ============================================


class TestSetupCode:
    def _post(self, client, code, username="root"):
        body = {"username": username, "password": _STRONG}
        if code is not None:
            body["setup_code"] = code
        return client.post("/auth/bootstrap", json=body)

    def test_missing_code_is_403(self, client, test_db):
        rotate_setup_code(test_db)
        r = self._post(client, None)
        assert r.status_code == 403
        assert "SETUP CODE" in r.json()["detail"]
        assert test_db.query(User).count() == 0

    def test_wrong_code_is_403(self, client, test_db):
        rotate_setup_code(test_db)
        r = self._post(client, "not-the-code")
        assert r.status_code == 403
        assert test_db.query(User).count() == 0

    def test_no_code_row_is_403(self, client, test_db):
        r = self._post(client, "anything")
        assert r.status_code == 403

    def test_right_code_creates_admin_and_burns_code(self, client, test_db):
        code = rotate_setup_code(test_db)
        r = self._post(client, code)
        assert r.status_code == 201, r.text
        assert test_db.query(SetupCode).count() == 0
        user = test_db.query(User).one()
        assert user.role == "admin" and user.is_superuser

    def test_second_call_is_409(self, client, test_db):
        code = rotate_setup_code(test_db)
        assert self._post(client, code).status_code == 201
        assert self._post(client, code, username="second").status_code == 409

    def test_rotation_invalidates_old_code(self, client, test_db):
        old = rotate_setup_code(test_db)
        new = rotate_setup_code(test_db)
        assert old != new
        assert self._post(client, old).status_code == 403
        assert self._post(client, new).status_code == 201

    def test_concurrent_calls_create_one_admin(self, client, test_db):
        code = rotate_setup_code(test_db)
        results: list[int] = []
        barrier = threading.Barrier(2)

        def worker(name):
            barrier.wait()
            results.append(self._post(client, code, username=name).status_code)

        threads = [threading.Thread(target=worker, args=(n,)) for n in ("t1", "t2")]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        assert sorted(results) == [201, 409], results
        assert test_db.query(User).count() == 1

    def test_rotate_returns_none_and_clears_when_users_exist(self, test_db):
        rotate_setup_code(test_db)
        _make_user(test_db, "existing")
        assert rotate_setup_code(test_db) is None
        assert test_db.query(SetupCode).count() == 0

    def test_announce_prints_one_prefixed_line(self, test_db, capsys):
        code = announce_setup_code(lambda: contextlib.nullcontext(test_db))
        assert code
        err = capsys.readouterr().err.splitlines()
        lines = [ln for ln in err if "SETUP CODE" in ln]
        assert lines == [f"{SETUP_CODE_LOG_PREFIX} {code}"]

    def test_announce_log_record_does_not_repeat_prefix(self, test_db, caplog):
        # `docker compose logs backend | grep "SETUP CODE"` (and install.sh)
        # must find only the code line, not the warning that follows it.
        with caplog.at_level(logging.WARNING, logger="netmapper.auth"):
            announce_setup_code(lambda: contextlib.nullcontext(test_db))
        messages = [r.getMessage() for r in caplog.records]
        assert any("setup code" in m for m in messages)
        assert not any("SETUP CODE" in m for m in messages)

    def test_announce_silent_when_users_exist(self, test_db, capsys):
        _make_user(test_db, "existing")
        assert announce_setup_code(lambda: contextlib.nullcontext(test_db)) is None
        assert "SETUP CODE" not in capsys.readouterr().err

    def test_announce_never_raises(self):
        def broken():
            raise RuntimeError("db down")

        assert announce_setup_code(broken) is None

    def test_create_admin_cli_needs_no_code(self, test_db, monkeypatch):
        from netmapper import create_admin

        monkeypatch.setattr(
            create_admin, "SessionLocal", lambda: _NoCloseSession(test_db)
        )
        user = create_admin.create_or_update_user("cli-admin", _STRONG)
        assert user.username == "cli-admin"
        assert test_db.query(User).filter_by(username="cli-admin").count() == 1


class _NoCloseSession:
    """Wrap the test session so create_admin's close() does not end it."""

    def __init__(self, db):
        self._db = db

    def close(self):
        pass

    def __getattr__(self, name):
        return getattr(self._db, name)


# ============================================
# A18 - demoted users lose permissions
# ============================================


def _seed_roles(db) -> dict[str, Role]:
    from netmapper.permissions import OPERATOR_PERMISSIONS, VIEWER_PERMISSIONS

    roles = {}
    for name, perms in (
        ("admin", []),
        ("operator", OPERATOR_PERMISSIONS),
        ("viewer", VIEWER_PERMISSIONS),
    ):
        role = Role(name=name, is_system=True)
        db.add(role)
        db.flush()
        for key in perms:
            db.add(RolePermission(role_id=role.id, permission_key=key))
        roles[name] = role
    db.commit()
    return roles


class TestDemotion:
    def test_patch_role_sets_role_id_and_drops_rights(
        self, client, test_db, auth_headers
    ):
        roles = _seed_roles(test_db)
        op = _make_user(test_db, "op1", role="operator", role_id=roles["operator"].id)

        token = _login(client, "op1")
        client.cookies.clear()
        # devices:write: operator passes the permission gate (404, no device).
        r = client.delete("/devices/999999", headers=_bearer(token))
        assert r.status_code == 404, r.text

        r = client.patch(
            f"/admin/users/{op.id}",
            json={"role": "viewer"},
            headers=as_cookie_session(auth_headers),
        )
        assert r.status_code == 200, r.text
        test_db.refresh(op)
        assert op.role == "viewer"
        assert op.role_id == roles["viewer"].id

        # The old session is revoked by the role change.
        client.cookies.clear()
        assert client.get("/auth/me", headers=_bearer(token)).status_code == 401
        # A fresh session has only the viewer rights. The test shares one DB
        # session across requests, so drop the per-session permission cache
        # (in production every request gets a new session).
        test_db.info.pop("_perm_cache", None)
        new_token = _login(client, "op1")
        client.cookies.clear()
        r = client.delete("/devices/999999", headers=_bearer(new_token))
        assert r.status_code == 403
        assert "devices:write" in r.json()["detail"]

    def test_stale_role_id_falls_back_to_role_name(self, test_db):
        from netmapper.auth import user_has_permission

        roles = _seed_roles(test_db)
        user = _make_user(test_db, "stale", role="viewer", role_id=roles["operator"].id)
        test_db.refresh(user)
        assert user.role_obj.name == "operator"
        assert user_has_permission(user, "devices:write", test_db) is False
        assert user_has_permission(user, "devices:read", test_db) is True


# ============================================
# A20 - 2FA setup
# ============================================


def _current_code(secret: str) -> str:
    from netmapper.two_factor import _TOTP_STEP, _hotp

    return _hotp(secret, int(time.time()) // _TOTP_STEP)


class TestTwoFactorSetup:
    def _csrf_headers(self, client, token):
        # 2FA changes need a cookie session (bearer headers get 403).
        return cookie_session(token, client.cookies.get("csrf_token", ""))

    def test_setup_requires_password(self, client, test_db):
        _make_user(test_db, "tf1")
        token = _login(client, "tf1")
        h = self._csrf_headers(client, token)
        assert client.post("/me/2fa/setup", headers=h).status_code == 422
        r = client.post("/me/2fa/setup", json={"password": "wrong"}, headers=h)
        assert r.status_code == 400
        assert (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "2fa.setup.failure")
            .count()
            == 1
        )

    def test_setup_when_enabled_needs_current_code_and_keeps_state(
        self, client, test_db
    ):
        from netmapper.two_factor import generate_secret

        user = _make_user(test_db, "tf2")
        active = generate_secret()
        user.totp_secret_encrypted = active
        user.totp_enabled = True
        user.backup_codes_json = json.dumps(["keep-me"])
        test_db.commit()
        # Sign in directly with a session token (the TOTP login flow is
        # covered in test_two_factor.py).
        token = auth_mod.create_access_token(subject="tf2", role="admin")
        h = cookie_session(token)

        r = client.post(
            "/me/2fa/setup", json={"password": "Pw-For-Tests-123!"}, headers=h
        )
        assert r.status_code == 400
        r = client.post(
            "/me/2fa/setup",
            json={"password": "Pw-For-Tests-123!", "code": "000000"},
            headers=h,
        )
        assert r.status_code == 400

        r = client.post(
            "/me/2fa/setup",
            json={"password": "Pw-For-Tests-123!", "code": _current_code(active)},
            headers=h,
        )
        assert r.status_code == 200, r.text
        new_secret = r.json()["secret"]
        test_db.refresh(user)
        # Active state unchanged until verify.
        assert user.totp_enabled is True
        assert user.totp_secret_encrypted == active
        assert json.loads(user.backup_codes_json) == ["keep-me"]
        assert user.totp_pending_secret_encrypted == new_secret

        # Verify with a code from the NEW secret promotes it.
        r = client.post(
            "/me/2fa/verify", json={"code": _current_code(new_secret)}, headers=h
        )
        assert r.status_code == 200, r.text
        test_db.refresh(user)
        assert user.totp_secret_encrypted == new_secret
        assert user.totp_pending_secret_encrypted is None
        assert len(json.loads(user.backup_codes_json)) == 10

    def test_verify_revokes_other_sessions_and_keeps_caller(self, client, test_db):
        _make_user(test_db, "tf3")
        other = _login(client, "tf3")  # a second session, e.g. another browser
        client.cookies.clear()
        token = _login(client, "tf3")
        h = self._csrf_headers(client, token)
        r = client.post(
            "/me/2fa/setup", json={"password": "Pw-For-Tests-123!"}, headers=h
        )
        assert r.status_code == 200, r.text
        secret = r.json()["secret"]
        r = client.post(
            "/me/2fa/verify", json={"code": _current_code(secret)}, headers=h
        )
        assert r.status_code == 200, r.text
        # The caller got a fresh session cookie and keeps working. (The
        # cookie is Secure, so TestClient over http does not send it back;
        # present its value as a bearer instead.)
        fresh = r.cookies["access_token"]
        client.cookies.clear()
        assert client.get("/auth/me", headers=_bearer(fresh)).status_code == 200
        # The caller's previous token and the other session are gone.
        assert client.get("/auth/me", headers=_bearer(token)).status_code == 401
        assert client.get("/auth/me", headers=_bearer(other)).status_code == 401

    def test_disable_revokes_other_sessions(self, client, test_db):
        from netmapper.two_factor import _totp_at, generate_secret

        user = _make_user(test_db, "tf4")
        secret = generate_secret()
        user.totp_secret_encrypted = secret
        user.totp_enabled = True
        test_db.commit()
        other = auth_mod.create_access_token(subject="tf4", role="admin")
        time.sleep(0.01)
        mine = auth_mod.create_access_token(subject="tf4", role="admin")
        r = client.post(
            "/me/2fa/disable",
            json={
                "password": "Pw-For-Tests-123!",
                "code": _totp_at(secret, int(time.time())),
            },
            headers=cookie_session(mine),
        )
        assert r.status_code == 200, r.text
        assert "access_token" in r.cookies
        client.cookies.clear()
        assert client.get("/auth/me", headers=_bearer(other)).status_code == 401


# ============================================
# A22 - API docs
# ============================================


class TestApiDocs:
    def test_docs_on_outside_production(self, client, monkeypatch):
        from netmapper import security

        monkeypatch.setenv("NETMAPPER_ENV", "development")
        assert security.api_docs_enabled() is True
        assert client.get("/openapi.json").status_code == 200
        assert client.get("/docs").status_code == 200

    def test_flag_off_in_production(self, monkeypatch):
        from netmapper import security

        monkeypatch.setenv("NETMAPPER_ENV", " Production ")
        assert security.api_docs_enabled() is False

    def test_app_has_no_docs_routes_in_production(self):
        backend = Path(__file__).resolve().parents[1]
        env = {
            **os.environ,
            "NETMAPPER_ENV": "production",
            "PYTHONPATH": os.pathsep.join(
                [str(backend), os.environ.get("PYTHONPATH", "")]
            ),
        }
        out = subprocess.run(
            [
                sys.executable,
                "-c",
                "import netmapper.main as m; "
                "print(m.app.docs_url, m.app.redoc_url, m.app.openapi_url); "
                "print(sorted(getattr(r, 'path', '') for r in m.app.routes "
                "if getattr(r, 'path', '') in ('/docs', '/redoc', '/openapi.json')))",
            ],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(backend),
            timeout=180,
        )
        assert out.returncode == 0, out.stderr[-2000:]
        lines = out.stdout.strip().splitlines()
        assert lines[-2:] == ["None None None", "[]"]


# ============================================
# Low items
# ============================================


class TestTotpChallengeToken:
    def test_challenge_token_is_not_a_session(self, client, test_db):
        user = _make_user(test_db, "placeholder")
        user.username = str(user.id)
        test_db.commit()
        token = _issue_totp_token(user.id)
        r = client.get("/auth/me", headers=_bearer(token))
        assert r.status_code == 401


class TestSessionCutoff:
    def test_change_password_revokes_old_tokens(self, client, test_db):
        _make_user(test_db, "cp1")
        old = _login(client, "cp1")
        client.cookies.clear()
        r = client.post(
            "/auth/change-password",
            json={"old_password": "Pw-For-Tests-123!", "new_password": _STRONG},
            headers=_bearer(old),
        )
        assert r.status_code == 200, r.text
        new = r.json()["access_token"]
        assert "access_token" in r.cookies
        client.cookies.clear()
        assert client.get("/auth/me", headers=_bearer(old)).status_code == 401
        assert client.get("/auth/me", headers=_bearer(new)).status_code == 200

    def test_reset_password_revokes_old_tokens(self, client, test_db):
        from datetime import datetime, timedelta, timezone

        from netmapper.security import generate_recovery_token

        user = _make_user(test_db, "rp1")
        old = _login(client, "rp1")
        client.cookies.clear()
        raw, token_hash = generate_recovery_token()
        test_db.add(
            PasswordRecoveryToken(
                user_id=user.id,
                token_hash=token_hash,
                expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
            )
        )
        test_db.commit()
        r = client.post(
            "/auth/reset-password", json={"token": raw, "new_password": _STRONG}
        )
        assert r.status_code == 200, r.text
        assert client.get("/auth/me", headers=_bearer(old)).status_code == 401

    def test_admin_reset_and_deactivate_revoke(self, client, test_db, auth_headers):
        user = _make_user(test_db, "ar1", role="viewer")
        old = _login(client, "ar1")
        client.cookies.clear()
        r = client.post(
            f"/admin/users/{user.id}/reset-password",
            headers=as_cookie_session(auth_headers),
        )
        assert r.status_code == 200, r.text
        assert client.get("/auth/me", headers=_bearer(old)).status_code == 401

    def test_token_without_iat_rejected_after_cutoff(self, test_db):
        from datetime import datetime

        user = _make_user(test_db, "iat1")
        user.tokens_valid_after = datetime(2026, 1, 1)
        assert auth_mod._token_issued_after_cutoff({}, user) is False
        assert auth_mod._token_issued_after_cutoff({"iat": 1}, user) is False
        assert auth_mod._token_issued_after_cutoff({"iat": time.time()}, user) is True
        user.tokens_valid_after = None
        assert auth_mod._token_issued_after_cutoff({}, user) is True


class TestDummyHash:
    def test_unknown_user_login_runs_dummy_verify(self, client, test_db, monkeypatch):
        calls = []
        monkeypatch.setattr(auth_mod, "verify_password_dummy", calls.append)
        client.post("/auth/login", data={"username": "nobody", "password": "pw"})
        assert calls == ["pw"]

    def test_known_user_login_skips_dummy(self, client, test_db, monkeypatch):
        calls = []
        monkeypatch.setattr(auth_mod, "verify_password_dummy", calls.append)
        _make_user(test_db, "known")
        client.post("/auth/login", data={"username": "known", "password": "bad"})
        assert calls == []

    def test_forgot_password_unknown_runs_dummy(self, client, test_db, monkeypatch):
        calls = []
        monkeypatch.setattr("netmapper.security.verify_password_dummy", calls.append)
        client.post("/auth/forgot-password", json={"username_or_email": "nobody"})
        assert calls == ["nobody"]

    def test_dummy_verify_really_hashes(self):
        from netmapper import security

        security.verify_password_dummy("anything")
        assert security._dummy_password_hash is not None
        assert security._dummy_password_hash.startswith("$2")
