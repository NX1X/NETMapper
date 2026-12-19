"""Tests for the fixes from the 0.1.0 security re-review.

1. /auth/forgot-password does the same visible work on every path.
2. The setup code is masked in logs and diagnostics, not on the stderr line.
3. A recreated username does not accept tokens of the deleted user.
4. The create_admin CLI ends sessions on update and can reset 2FA.
6. Account lockout: exact key, admin unlock endpoint.
7. A cancelled network-tool request keeps its slot until the thread ends.
10. Email headers lose control characters.
11. Disabling 2FA and regenerating backup codes need a second factor.
Also (Postgres only): the device_observation default partition and the
roles.id sequence.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import io
import json
import logging
import re
import subprocess
import threading
import time
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import BackgroundTasks
from starlette.requests import Request

from netmapper.database import (
    AuditLog,
    DeviceObservation,
    PasswordRecoveryToken,
    Role,
    User,
)
from netmapper.security import create_access_token, hash_password
from tests._session import as_cookie_session

REPO = Path(__file__).resolve().parents[2]
_PW = "Pw-For-Rereview-123!"


@pytest.fixture(autouse=True)
def _offline_policy(monkeypatch):
    """Keep the password policy offline (no HIBP call)."""
    monkeypatch.setattr("netmapper.security.check_pwned", lambda pw: 0)


def _make_user(db, username: str, *, role: str = "admin", **extra) -> User:
    user = User(
        username=username,
        hashed_password=hash_password(_PW),
        role=role,
        is_superuser=(role == "admin"),
        is_active=extra.pop("is_active", True),
        **extra,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _bearer(username: str, role: str = "admin") -> dict:
    return {
        "Authorization": f"Bearer {create_access_token(subject=username, role=role)}"
    }


def _session(username: str, role: str = "admin") -> dict:
    """Cookie-session headers: 2FA and user changes need a cookie session."""
    return as_cookie_session(_bearer(username, role))


# ============================================
# 1. Forgot-password timing
# ============================================


class TestForgotPasswordSameWork:
    def _post(self, client, name):
        return client.post("/auth/forgot-password", json={"username_or_email": name})

    def test_dummy_bcrypt_runs_once_on_every_path(self, client, test_db, monkeypatch):
        from netmapper.auth import reset_login_rate_limiter

        send = AsyncMock(return_value=True)
        monkeypatch.setattr("netmapper.main.send_password_recovery_email", send)
        dummy = MagicMock()
        monkeypatch.setattr("netmapper.security.verify_password_dummy", dummy)
        _make_user(test_db, "fp-active", email="fp@example.com")
        _make_user(test_db, "fp-inactive", is_active=False)

        cases = [
            ("miss", "no-such-user", None),
            ("inactive", "fp-inactive", None),
            ("hit, no base url", "fp-active", None),
            ("hit, base url", "fp-active", "https://nm.example.com"),
        ]
        bodies = set()
        for label, name, base_url in cases:
            if base_url:
                monkeypatch.setenv("NETMAPPER_BASE_URL", base_url)
            else:
                monkeypatch.delenv("NETMAPPER_BASE_URL", raising=False)
            dummy.reset_mock()
            reset_login_rate_limiter()  # the route allows 3 calls a minute
            r = self._post(client, name)
            assert r.status_code == 202, label
            bodies.add(r.content)
            assert dummy.call_count == 1, label
        assert bodies == {b""}
        # Only the last case sends mail; the token row comes from the task.
        send.assert_awaited_once()
        assert test_db.query(PasswordRecoveryToken).count() == 1

    def test_smtp_send_is_not_awaited_inside_the_request(self, test_db, monkeypatch):
        """The handler queues the token + email; it awaits no SMTP send."""
        from netmapper import main

        monkeypatch.setenv("NETMAPPER_BASE_URL", "https://nm.example.com")
        send = AsyncMock(return_value=True)
        monkeypatch.setattr(main, "send_password_recovery_email", send)
        user = _make_user(test_db, "fp-direct", email="d@example.com")

        handler = main.forgot_password.__wrapped__  # without the rate limiter
        request = Request(
            {
                "type": "http",
                "method": "POST",
                "path": "/auth/forgot-password",
                "headers": [],
                "client": ("192.0.2.5", 1234),
            }
        )
        tasks = BackgroundTasks()

        async def run():
            response = await handler(
                payload=main.ForgotPasswordRequest(username_or_email="fp-direct"),
                request=request,
                background_tasks=tasks,
                db=test_db,
            )
            assert response.status_code == 202
            # Response ready: no send, no token yet, one queued task.
            send.assert_not_awaited()
            assert test_db.query(PasswordRecoveryToken).count() == 0
            assert len(tasks.tasks) == 1
            await tasks()

        asyncio.run(run())
        send.assert_awaited_once()
        row = test_db.query(PasswordRecoveryToken).filter_by(user_id=user.id).one()
        assert row.requested_from_ip == "192.0.2.5"

    def test_miss_queues_no_task(self, test_db):
        from netmapper import main

        tasks = BackgroundTasks()
        request = Request(
            {
                "type": "http",
                "method": "POST",
                "path": "/",
                "headers": [],
                "client": None,
            }
        )
        asyncio.run(
            main.forgot_password.__wrapped__(
                payload=main.ForgotPasswordRequest(username_or_email="ghost"),
                request=request,
                background_tasks=tasks,
                db=test_db,
            )
        )
        assert tasks.tasks == []

    def test_background_failure_is_logged_not_raised(
        self, test_db, monkeypatch, caplog
    ):
        from netmapper import main

        monkeypatch.setenv("NETMAPPER_BASE_URL", "https://nm.example.com")
        monkeypatch.setattr(
            main,
            "send_password_recovery_email",
            AsyncMock(side_effect=RuntimeError("smtp down")),
        )
        user = _make_user(test_db, "fp-fail", email="f@example.com")
        with caplog.at_level(logging.ERROR):
            asyncio.run(main._deliver_password_reset(test_db.get_bind(), user.id, None))
        assert "could not create or send the reset" in caplog.text


# ============================================
# 2. Setup code: masked in logs and diagnostics, real on stderr
# ============================================


class TestSetupCodeRedaction:
    def test_redact_text_masks_setup_code(self):
        from netmapper.redaction import REDACTED, redact_text

        line = "2026 backend | NETMAPPER SETUP CODE: aB3_x-Y9zQ"
        assert redact_text(line) == f"2026 backend | NETMAPPER SETUP CODE: {REDACTED}"
        assert "aB3_x-Y9zQ" not in redact_text("setup code:aB3_x-Y9zQ")

    def test_announcement_on_stderr_keeps_the_code_but_logs_mask_it(
        self, test_db, capsys
    ):
        from netmapper.auth import SETUP_CODE_LOG_PREFIX, announce_setup_code
        from netmapper.redaction import REDACTED, RedactingFilter

        sink = io.StringIO()
        handler = logging.StreamHandler(sink)
        handler.addFilter(RedactingFilter())
        root = logging.getLogger()
        root.addHandler(handler)
        try:
            code = announce_setup_code(lambda: contextlib.nullcontext(test_db))
            assert code
            # Any log line that carries the code is masked by the filter.
            logging.getLogger("netmapper.test").warning(
                "copied from the log: %s %s", SETUP_CODE_LOG_PREFIX, code
            )
        finally:
            root.removeHandler(handler)

        err_lines = capsys.readouterr().err.splitlines()
        assert f"{SETUP_CODE_LOG_PREFIX} {code}" in err_lines
        logged = sink.getvalue()
        assert code not in logged
        assert f"{SETUP_CODE_LOG_PREFIX} {REDACTED}" in logged

    def test_collect_diagnostics_masks_setup_code(self, tmp_path):
        script = (REPO / "scripts" / "collect-diagnostics.sh").read_text()
        start = script.index("SECRET_NAME=")
        end = script.index("\n}\n", script.index("redact_secrets() {")) + 3
        lib = tmp_path / "redact.sh"
        lib.write_text(script[start:end] + "redact_secrets\n")
        sample = (
            "backend-1  | NETMAPPER SETUP CODE: aB3_x-Y9zQ\n"
            "backend-1  | normal line\n"
        )
        out = subprocess.run(
            ["bash", str(lib)], input=sample, capture_output=True, text=True, check=True
        ).stdout
        assert "aB3_x-Y9zQ" not in out
        assert "NETMAPPER SETUP CODE: [REDACTED]" in out
        assert "normal line" in out


# ============================================
# 3. Recreated username
# ============================================


class TestRecreatedUsername:
    def test_old_token_rejected_after_delete_and_recreate(
        self, client, test_db, auth_headers
    ):
        r = client.post(
            "/admin/users",
            json={"username": "reused", "password": _PW, "role": "viewer"},
            headers=as_cookie_session(auth_headers),
        )
        assert r.status_code == 201, r.text
        first_id = r.json()["id"]
        old = _bearer("reused", "viewer")
        assert client.get("/auth/me", headers=old).status_code == 200

        # No audit rows name the user as actor, so this is a hard delete.
        r = client.delete(
            f"/admin/users/{first_id}", headers=as_cookie_session(auth_headers)
        )
        assert r.status_code == 200
        assert "deleted" in r.json()["message"]
        time.sleep(0.01)
        r = client.post(
            "/admin/users",
            json={"username": "reused", "password": _PW, "role": "viewer"},
            headers=as_cookie_session(auth_headers),
        )
        assert r.status_code == 201

        assert client.get("/auth/me", headers=old).status_code == 401
        assert (
            client.get("/auth/me", headers=_bearer("reused", "viewer")).status_code
            == 200
        )

    def test_every_create_path_sets_the_cutoff(self, test_db, monkeypatch):
        from netmapper import create_admin

        orm_user = _make_user(test_db, "orm-path")
        assert orm_user.tokens_valid_after is not None

        monkeypatch.setattr(
            create_admin, "SessionLocal", lambda: _NoCloseSession(test_db)
        )
        cli_user = create_admin.create_or_update_user("cli-path", _PW)
        assert cli_user.tokens_valid_after is not None

    def test_bootstrap_user_has_cutoff_and_working_session(self, client, test_db):
        from netmapper.auth import rotate_setup_code

        code = rotate_setup_code(test_db)
        r = client.post(
            "/auth/bootstrap",
            json={"username": "first-admin", "password": _PW, "setup_code": code},
        )
        assert r.status_code == 201, r.text
        user = test_db.query(User).filter_by(username="first-admin").one()
        assert user.tokens_valid_after is not None
        token = r.json()["access_token"]
        me = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert me.status_code == 200


class _NoCloseSession:
    """Wrap the test session so create_admin's close() does not end it."""

    def __init__(self, db):
        self._db = db

    def close(self):
        pass

    def __getattr__(self, name):
        return getattr(self._db, name)


# ============================================
# 4. create_admin CLI
# ============================================


class TestCreateAdminCli:
    def test_update_revokes_existing_sessions(self, client, test_db, monkeypatch):
        from netmapper import create_admin

        monkeypatch.setattr(
            create_admin, "SessionLocal", lambda: _NoCloseSession(test_db)
        )
        create_admin.create_or_update_user("cli-admin", _PW, must_change_password=False)
        old = _bearer("cli-admin")
        assert client.get("/auth/me", headers=old).status_code == 200

        time.sleep(0.01)
        create_admin.create_or_update_user(
            "cli-admin", _PW + "x", must_change_password=False
        )
        assert client.get("/auth/me", headers=old).status_code == 401
        assert client.get("/auth/me", headers=_bearer("cli-admin")).status_code == 200

    def test_reset_2fa_flag_clears_totp(self, test_db, monkeypatch, capsys):
        from netmapper import create_admin

        monkeypatch.setattr(
            create_admin, "SessionLocal", lambda: _NoCloseSession(test_db)
        )
        monkeypatch.setattr(create_admin, "init_db", lambda: None)
        _make_user(
            test_db,
            "cli-2fa",
            totp_enabled=True,
            totp_secret_encrypted="JBSWY3DPEHPK3PXP",
            totp_pending_secret_encrypted="KRSXG5CTMVRXEZLU",
            backup_codes_json='["h1"]',
            totp_pending_backup_codes_json='["h2"]',
            totp_verified_at=datetime(2026, 1, 1),
        )
        rc = create_admin.main(
            ["--username", "cli-2fa", "--password", _PW, "--reset-2fa"]
        )
        assert rc == 0
        user = test_db.query(User).filter_by(username="cli-2fa").one()
        test_db.refresh(user)
        assert user.totp_enabled is False
        assert user.totp_secret_encrypted is None
        assert user.totp_pending_secret_encrypted is None
        assert user.backup_codes_json is None
        assert user.totp_pending_backup_codes_json is None
        assert user.totp_verified_at is None
        out = capsys.readouterr().out
        assert "Two-factor authentication is off" in out
        assert "Ended every existing session" in out

    def test_without_flag_2fa_stays(self, test_db, monkeypatch):
        from netmapper import create_admin

        monkeypatch.setattr(
            create_admin, "SessionLocal", lambda: _NoCloseSession(test_db)
        )
        _make_user(
            test_db,
            "cli-keep",
            totp_enabled=True,
            totp_secret_encrypted="JBSWY3DPEHPK3PXP",
        )
        create_admin.create_or_update_user("cli-keep", _PW)
        user = test_db.query(User).filter_by(username="cli-keep").one()
        test_db.refresh(user)
        assert user.totp_enabled is True


# ============================================
# 6. Account lockout
# ============================================


class TestAccountUnlock:
    def test_guard_key_is_exact(self):
        from netmapper.auth import _AccountLoginGuard

        guard = _AccountLoginGuard(clock=lambda: 0.0)
        for _ in range(10):
            guard.record_failure("ADMIN ")
        assert guard.retry_after("admin") == 0
        assert guard.retry_after("ADMIN ") > 0
        long_name = "x" * 500
        for _ in range(5):
            guard.record_failure(long_name)
        assert guard.retry_after(long_name) > 0
        assert all(len(k) <= 128 for k in guard._state)

    def test_admin_unlock_clears_the_lock(self, client, test_db, auth_headers):
        from netmapper.auth import account_login_guard

        target = _make_user(test_db, "locked-user", role="viewer")
        for _ in range(5):
            account_login_guard.record_failure("locked-user")
        assert account_login_guard.retry_after("locked-user") > 0

        r = client.post(
            f"/admin/users/{target.id}/unlock", headers=as_cookie_session(auth_headers)
        )
        assert r.status_code == 200, r.text
        assert r.json() == {"username": "locked-user", "was_locked": True}
        assert account_login_guard.retry_after("locked-user") == 0
        row = test_db.query(AuditLog).filter_by(action="user.unlock").one()
        assert row.target_id == str(target.id)

        again = client.post(
            f"/admin/users/{target.id}/unlock", headers=as_cookie_session(auth_headers)
        )
        assert again.json()["was_locked"] is False

    def test_unlock_needs_admin_and_existing_user(
        self, client, test_db, auth_headers, viewer_headers, viewer_user
    ):
        assert (
            client.post(
                f"/admin/users/{viewer_user.id}/unlock", headers=viewer_headers
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/admin/users/99999/unlock", headers=as_cookie_session(auth_headers)
            ).status_code
            == 404
        )


# ============================================
# 7. Network tool slot on cancel
# ============================================


class TestToolSlotOnCancel:
    @pytest.fixture(autouse=True)
    def _reset_gate(self):
        from netmapper import network_tools

        network_tools.TOOL_GATE.reset()
        yield
        network_tools.TOOL_GATE.reset()

    def test_cancelled_request_keeps_slot_until_thread_ends(self):
        from netmapper import main, network_tools

        started = threading.Event()
        release = threading.Event()
        finished = threading.Event()

        def slow_tool():
            started.set()
            release.wait(10)
            finished.set()
            return {"ok": True}

        user = types.SimpleNamespace(id=4242)

        async def scenario():
            task = asyncio.create_task(main._run_network_tool(user, None, slow_tool))
            while not started.is_set():
                await asyncio.sleep(0.01)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            # The request is gone but the tool still runs: the slot is held.
            assert network_tools.TOOL_GATE._active == 1
            assert network_tools.TOOL_GATE._per_user == {4242: 1}
            release.set()
            for _ in range(500):
                if network_tools.TOOL_GATE._active == 0:
                    break
                await asyncio.sleep(0.01)

        asyncio.run(scenario())
        assert finished.is_set()
        assert network_tools.TOOL_GATE._active == 0
        assert network_tools.TOOL_GATE._per_user == {}

    def test_slot_released_when_thread_never_started(self, monkeypatch):
        from netmapper import main, network_tools

        ran = []

        async def cancelled_before_start(fn, *a, **kw):
            raise asyncio.CancelledError

        monkeypatch.setattr(main.asyncio, "to_thread", cancelled_before_start)
        user = types.SimpleNamespace(id=7)

        async def scenario():
            with pytest.raises(asyncio.CancelledError):
                await main._run_network_tool(user, None, lambda: ran.append(1))

        asyncio.run(scenario())
        assert ran == []
        assert network_tools.TOOL_GATE._active == 0

    def test_value_error_is_422_and_releases(self):
        from fastapi import HTTPException

        from netmapper import main, network_tools

        def bad():
            raise ValueError("bad target")

        async def scenario():
            with pytest.raises(HTTPException) as exc:
                await main._run_network_tool(types.SimpleNamespace(id=1), None, bad)
            assert exc.value.status_code == 422

        asyncio.run(scenario())
        assert network_tools.TOOL_GATE._active == 0

    def test_busy_is_429(self):
        from fastapi import HTTPException

        from netmapper import main, network_tools

        network_tools.TOOL_GATE.acquire(9)

        async def scenario():
            with pytest.raises(HTTPException) as exc:
                await main._run_network_tool(
                    types.SimpleNamespace(id=9), None, lambda: None
                )
            assert exc.value.status_code == 429

        asyncio.run(scenario())
        assert network_tools.TOOL_GATE._active == 1


# ============================================
# 10. Email header values
# ============================================


class TestEmailHeaders:
    def test_header_value_strips_control_characters(self):
        from netmapper.notifications import email_header_value

        hostile = "Device sw1\r\nBcc: evil@example.com\x00\x7f" + chr(0x2028) + "end"
        clean = email_header_value(hostile)
        assert not re.search(r"[\x00-\x1f\x7f-\x9f]", clean)
        assert chr(0x2028) not in clean
        assert clean == "Device sw1 Bcc: evil@example.com end"
        assert email_header_value(None) == ""
        assert len(email_header_value("a" * 5000)) == 900

    def test_alert_email_with_hostile_device_name_is_sent(self, monkeypatch):
        from netmapper import notifications

        sent = []

        class FakeSMTP:
            def __init__(self, host, port, timeout=None):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def starttls(self):
                pass

            def login(self, *a):
                pass

            def send_message(self, msg):
                sent.append(msg.as_string())

        monkeypatch.setattr(notifications.smtplib, "SMTP", FakeSMTP)
        monkeypatch.setattr(
            notifications, "check_smtp_target", lambda host, port: (host, port)
        )
        monkeypatch.setattr(
            notifications._outbound, "resolve_and_check", lambda *a, **k: ["10.0.0.1"]
        )
        notifications.NotificationService._send_email_sync(
            {"host": "mail.example.com", "port": 25, "to": "ops@example.com"},
            "New device: evil\r\nBcc: attacker@example.com",
            "body",
        )
        assert len(sent) == 1
        headers = sent[0].split("\n\n", 1)[0]
        assert "\nBcc:" not in headers
        assert "Subject: New device: evil Bcc: attacker@example.com" in headers


# ============================================
# 11. 2FA changes need a second factor
# ============================================


@pytest.fixture
def totp_user(test_db):
    from netmapper.two_factor import generate_secret, hash_backup_code

    secret = generate_secret()
    user = _make_user(
        test_db,
        "tfa-user",
        totp_enabled=True,
        totp_secret_encrypted=secret,
        backup_codes_json=json.dumps(
            [hash_backup_code("ABCDEFGHJK"), hash_backup_code("MNPQRSTUVW")]
        ),
        totp_verified_at=datetime(2026, 1, 1),
    )
    return user, secret


def _current_totp(secret: str) -> str:
    from netmapper.two_factor import _totp_at

    return _totp_at(secret, int(time.time()))


class TestTwoFactorReauth:
    def test_disable_with_password_only_is_refused(self, client, test_db, totp_user):
        user, _ = totp_user
        r = client.post(
            "/me/2fa/disable", json={"password": _PW}, headers=_session(user.username)
        )
        assert r.status_code == 400
        test_db.refresh(user)
        assert user.totp_enabled is True
        row = test_db.query(AuditLog).filter_by(action="2fa.disable.failure").one()
        assert row.context == {"reason": "bad_totp_code"}

    def test_disable_with_wrong_code_or_password(self, client, test_db, totp_user):
        user, secret = totp_user
        hdr = _session(user.username)
        r = client.post(
            "/me/2fa/disable", json={"password": _PW, "code": "000000"}, headers=hdr
        )
        assert r.status_code == 400
        r = client.post(
            "/me/2fa/disable",
            json={"password": "wrong", "code": _current_totp(secret)},
            headers=hdr,
        )
        assert r.status_code == 401
        test_db.refresh(user)
        assert user.totp_enabled is True

    def test_disable_with_totp_code(self, client, test_db, totp_user):
        user, secret = totp_user
        r = client.post(
            "/me/2fa/disable",
            json={"password": _PW, "code": _current_totp(secret)},
            headers=_session(user.username),
        )
        assert r.status_code == 200, r.text
        test_db.refresh(user)
        assert user.totp_enabled is False
        assert user.totp_secret_encrypted is None

    def test_disable_with_backup_code(self, client, test_db, totp_user):
        user, _ = totp_user
        r = client.post(
            "/me/2fa/disable",
            json={"password": _PW, "code": "abcdefghjk"},
            headers=_session(user.username),
        )
        assert r.status_code == 200, r.text
        test_db.refresh(user)
        assert user.totp_enabled is False

    def test_regenerate_needs_code(self, client, test_db, totp_user):
        user, secret = totp_user
        hdr = _session(user.username)
        r = client.post(
            "/me/2fa/regenerate-backup-codes", json={"password": _PW}, headers=hdr
        )
        assert r.status_code == 400
        r = client.post(
            "/me/2fa/regenerate-backup-codes",
            json={"password": "wrong", "code": _current_totp(secret)},
            headers=hdr,
        )
        assert r.status_code == 401
        r = client.post(
            "/me/2fa/regenerate-backup-codes",
            json={"password": _PW, "code": _current_totp(secret)},
            headers=hdr,
        )
        assert r.status_code == 200, r.text
        assert len(r.json()["backup_codes"]) == 10

    def test_regenerate_with_backup_code_consumes_it_then_replaces_all(
        self, client, test_db, totp_user
    ):
        from netmapper.two_factor import verify_backup_code

        user, _ = totp_user
        hdr = _session(user.username)
        r = client.post(
            "/me/2fa/regenerate-backup-codes",
            json={"password": _PW, "code": "MNPQRSTUVW"},
            headers=hdr,
        )
        assert r.status_code == 200, r.text
        test_db.refresh(user)
        hashes = json.loads(user.backup_codes_json)
        assert len(hashes) == 10
        assert verify_backup_code("MNPQRSTUVW", hashes) is None
        # The used code is gone for good.
        r = client.post(
            "/me/2fa/regenerate-backup-codes",
            json={"password": _PW, "code": "MNPQRSTUVW"},
            headers=hdr,
        )
        assert r.status_code == 400

    def test_disable_without_2fa_needs_only_password(self, client, test_db):
        user = _make_user(test_db, "no-tfa")
        r = client.post(
            "/me/2fa/disable", json={"password": _PW}, headers=_session(user.username)
        )
        assert r.status_code == 200


# ============================================
# 5. Trusted proxy lists (backend entrypoint, frontend nginx check)
# ============================================

_FN_RE = re.compile(
    r"# --- nm_check_trusted_ips \(begin\) ---\n.*?# --- nm_check_trusted_ips \(end\) ---",
    re.S,
)
_BACKEND_ENTRYPOINT = REPO / "backend" / "docker-entrypoint.sh"
_FRONTEND_CHECK = (
    REPO / "frontend" / "docker-entrypoint.d" / "05-netmapper-check-real-ip.sh"
)

_GOOD = [
    "127.0.0.1",
    "10.0.0.0/8",
    "172.30.0.0/24, 10.247.53.10",
    "fd00::/16",
    "::1",
    "2001:db8::/32",
    " 127.0.0.1 , 10.1.0.0/16 ",
]
_BAD = [
    "*",
    "127.0.0.1,*",
    "0.0.0.0",
    "0.0.0.0/8",
    "::",
    "::/0",
    "0:0::0",
    "10.0.0.0/7",
    "1.0.0.0/0",
    "fd00::/15",
    "10.0.0.0/",
    "10.0.0.0/x",
]


def _function_source(path: Path) -> str:
    match = _FN_RE.search(path.read_text())
    assert match, f"nm_check_trusted_ips markers missing in {path}"
    return match.group(0)


def test_both_copies_of_the_check_are_identical():
    backend = _function_source(_BACKEND_ENTRYPOINT)
    frontend = _function_source(_FRONTEND_CHECK)
    strip = lambda s: "\n".join(  # noqa: E731
        ln for ln in s.splitlines() if "The same function is in" not in ln
    )
    assert strip(backend) == strip(frontend)


@pytest.mark.parametrize("shell", ["sh", "bash"])
@pytest.mark.parametrize(
    "value,ok", [(v, True) for v in _GOOD] + [(v, False) for v in _BAD]
)
def test_trusted_ip_check(tmp_path, shell, value, ok):
    lib = tmp_path / "fn.sh"
    lib.write_text(_function_source(_BACKEND_ENTRYPOINT))
    proc = subprocess.run(
        [shell, "-c", f'. "{lib}"; nm_check_trusted_ips "$1"', "x", value],
        capture_output=True,
        text=True,
    )
    assert (proc.returncode == 0) is ok, value


@pytest.mark.parametrize("value", ["0.0.0.0/0", "10.0.0.0/7", "::/0"])
def test_backend_entrypoint_refuses_wide_list(tmp_path, value):
    proc = subprocess.run(
        ["bash", str(_BACKEND_ENTRYPOINT)],
        env={
            "PATH": "/usr/bin:/bin",
            "DATABASE_URL": "postgresql+psycopg://x@db/x",
            "NETMAPPER_FORWARDED_ALLOW_IPS": value,
        },
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    assert "trusts too many addresses" in proc.stderr


@pytest.mark.parametrize(
    "drop_in,ok",
    [
        ("server_name netmapper.invalid;\n\n", True),
        ("server_name a;\nset_real_ip_from 10.247.53.1;\n", True),
        ("set_real_ip_from 172.30.0.0/24;\nset_real_ip_from fd00::/48;\n", True),
        ("server_name a;\nset_real_ip_from 0.0.0.0/0;\n", False),
        ("  set_real_ip_from   10.0.0.0/7 ;\n", False),
        ("set_real_ip_from 10.0.0.1;\nset_real_ip_from ::/0;\n", False),
    ],
)
def test_frontend_real_ip_check(tmp_path, drop_in, ok):
    (tmp_path / "server-names.conf").write_text(drop_in)
    proc = subprocess.run(
        ["sh", str(_FRONTEND_CHECK)],
        env={"PATH": "/usr/bin:/bin", "NETMAPPER_REAL_IP_DIR": str(tmp_path)},
        capture_output=True,
        text=True,
    )
    assert (proc.returncode == 0) is ok, proc.stderr


# ============================================
# Postgres only: partitions and the roles sequence
# ============================================


def _load_migration(filename: str):
    path = REPO / "backend" / "netmapper" / "alembic" / "versions" / filename
    spec = importlib.util.spec_from_file_location(path.stem, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_migration_revision_chain():
    m53 = _load_migration("20261213_040000_0053_audit_log_append_only.py")
    m54 = _load_migration("20261213_050000_0054_obs_default_partition.py")
    m55 = _load_migration("20261213_060000_0055_roles_id_sequence.py")
    assert m53.down_revision == "0052_tools_run_permission"
    assert m54.down_revision == m53.revision
    assert m55.down_revision == m54.revision


@pytest.mark.postgres_only
def test_observation_outside_monthly_partitions_is_stored(test_db):
    from sqlalchemy import text

    old = datetime.now(timezone.utc) - timedelta(days=3 * 365)
    future = datetime.now(timezone.utc) + timedelta(days=3 * 365)
    for ts in (old, future):
        test_db.add(
            DeviceObservation(
                mac_address="aa:bb:cc:dd:ee:ff", event_type="new", observed_at=ts
            )
        )
    test_db.commit()
    assert test_db.query(DeviceObservation).count() == 2
    default = test_db.execute(
        text(
            "SELECT p.partdefid::regclass::text FROM pg_partitioned_table p "
            "WHERE p.partrelid = 'device_observation'::regclass"
        )
    ).scalar()
    assert default == "device_observation_default"


@pytest.mark.postgres_only
def test_roles_sequence_sync_after_explicit_ids(test_db):
    from sqlalchemy import text

    m55 = _load_migration("20261213_060000_0055_roles_id_sequence.py")
    test_db.add(Role(id=500, name="explicit-id", is_system=False))
    test_db.commit()
    test_db.execute(text(m55.SYNC_SQL))
    test_db.commit()
    custom = Role(name="after-sync", is_system=False)
    test_db.add(custom)
    test_db.commit()
    assert custom.id == 501
