"""test_password_recovery.py - Tests for self-service password recovery.

Endpoints under test:
  POST /auth/forgot-password  (no auth, rate-limited 3/minute)
  GET  /auth/reset-password/{token}
  POST /auth/reset-password   (no auth, rate-limited 3/minute)

Coverage (>= 12 tests):
  1.  Happy path round-trip: forgot -> validate token -> reset -> login
  2.  Username enumeration prevention: missing user returns 202 same as hit
  3.  Email-based lookup: forgot-password accepts email address
  4.  Token expiry: expired token returns 404 / 422
  5.  Token reuse rejection: second reset with same token returns 422
  6.  Token tamper rejection: mutated token returns 404 / 422
  7.  Rate limit returns 429 (flood the endpoint)
  8.  Weak password rejects with 422 + violations
  9.  HIBP rejects known-breached password (mocked)
  10. Session invalidation: new password hashes on login
  11. AuditLog row for forgot_password request
  12. AuditLog row for successful reset
  13. AuditLog row for invalid token attempt
  14. Inactive user does not receive token
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from netmapper.database import AuditLog, PasswordRecoveryToken, User
from netmapper.security import generate_recovery_token, hash_password


@pytest.fixture(autouse=True)
def _public_base_url(monkeypatch):
    """forgot-password sends nothing without NETMAPPER_BASE_URL; set it."""
    monkeypatch.setenv("NETMAPPER_BASE_URL", "https://netmapper.example.com")


# ============================================
# Helpers
# ============================================


def _make_user(
    db,
    username: str,
    email: str | None = None,
    role: str = "admin",
    active: bool = True,
) -> User:
    user = User(
        username=username,
        email=email,
        hashed_password=hash_password("TestP@ss123!"),
        role=role,
        is_superuser=(role == "admin"),
        is_active=active,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _make_token(
    db, user_id: int, *, minutes_until_expiry: int = 30, used: bool = False
) -> tuple[str, PasswordRecoveryToken]:
    """Create a PasswordRecoveryToken row and return (raw_token, row)."""
    raw, token_hash = generate_recovery_token()
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=minutes_until_expiry)
    row = PasswordRecoveryToken(
        user_id=user_id,
        token_hash=token_hash,
        expires_at=expires_at,
        used_at=datetime.now(timezone.utc) if used else None,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return raw, row


# ============================================
# POST /auth/forgot-password
# ============================================


@pytest.mark.password_recovery
class TestForgotPassword:
    def test_existing_user_returns_202(self, client, test_db):
        """Known username returns 202 - standard enumeration-safe response."""
        _make_user(test_db, "recovery-user-1", email="r1@example.com")
        with patch(
            "netmapper.notifications.NotificationService.send_email", return_value=True
        ):
            resp = client.post(
                "/auth/forgot-password",
                json={"username_or_email": "recovery-user-1"},
            )
        assert resp.status_code == 202

    def test_nonexistent_user_also_returns_202(self, client, test_db):
        """Unknown username ALSO returns 202 - prevents enumeration."""
        resp = client.post(
            "/auth/forgot-password",
            json={"username_or_email": "does-not-exist-abc"},
        )
        assert resp.status_code == 202

    def test_email_lookup_accepted(self, client, test_db):
        """POST with an email address resolves to the correct user."""
        _make_user(test_db, "email-lookup-user", email="lookup@example.com")
        with patch(
            "netmapper.notifications.NotificationService.send_email", return_value=True
        ):
            resp = client.post(
                "/auth/forgot-password",
                json={"username_or_email": "lookup@example.com"},
            )
        assert resp.status_code == 202
        # Token row should have been created.
        user = test_db.query(User).filter_by(username="email-lookup-user").first()
        token_row = (
            test_db.query(PasswordRecoveryToken).filter_by(user_id=user.id).first()
        )
        assert token_row is not None

    def test_token_row_created_for_valid_user(self, client, test_db):
        user = _make_user(test_db, "token-create-user", email="tc@example.com")
        with patch(
            "netmapper.notifications.NotificationService.send_email", return_value=True
        ):
            client.post(
                "/auth/forgot-password",
                json={"username_or_email": "token-create-user"},
            )
        row = test_db.query(PasswordRecoveryToken).filter_by(user_id=user.id).first()
        assert row is not None
        assert row.used_at is None
        assert row.expires_at > datetime.now(timezone.utc).replace(
            tzinfo=None
        )  # naive-UTC parity with DB column

    def test_inactive_user_no_token(self, client, test_db):
        """Inactive user always returns 202 but no token is created."""
        user = _make_user(test_db, "inactive-recovery", active=False)
        resp = client.post(
            "/auth/forgot-password",
            json={"username_or_email": "inactive-recovery"},
        )
        assert resp.status_code == 202
        row = test_db.query(PasswordRecoveryToken).filter_by(user_id=user.id).first()
        assert row is None

    def test_audit_log_row_written(self, client, test_db):
        """AuditLog row is written regardless of whether user exists."""
        _make_user(test_db, "audit-forgot-user")
        with patch(
            "netmapper.notifications.NotificationService.send_email", return_value=True
        ):
            client.post(
                "/auth/forgot-password",
                json={"username_or_email": "audit-forgot-user"},
            )
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "auth.forgot_password")
            .filter(AuditLog.actor_username == "audit-forgot-user")
            .first()
        )
        assert row is not None

    def test_audit_log_for_nonexistent_user(self, client, test_db):
        """Audit row is written even when user does not exist."""
        client.post(
            "/auth/forgot-password",
            json={"username_or_email": "ghost-user-xyz"},
        )
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "auth.forgot_password")
            .first()
        )
        assert row is not None

    def test_rate_limit_returns_429(self, client, test_db):
        """Flooding beyond 3/minute returns 429."""
        from netmapper.auth import reset_login_rate_limiter

        reset_login_rate_limiter()

        responses = []
        for _ in range(8):
            r = client.post(
                "/auth/forgot-password",
                json={"username_or_email": "ratelimit-test-user"},
            )
            responses.append(r.status_code)

        assert 429 in responses, f"Expected 429 in responses: {responses}"
        reset_login_rate_limiter()


# ============================================
# GET /auth/reset-password/{token}
# ============================================


@pytest.mark.password_recovery
class TestValidateResetToken:
    def test_valid_token_returns_200_with_username(self, client, test_db):
        user = _make_user(test_db, "validate-token-user")
        raw, _ = _make_token(test_db, user.id)
        resp = client.get(f"/auth/reset-password/{raw}")
        assert resp.status_code == 200
        assert resp.json()["username"] == "validate-token-user"

    def test_expired_token_returns_404(self, client, test_db):
        user = _make_user(test_db, "expired-token-user")
        raw, _ = _make_token(test_db, user.id, minutes_until_expiry=-5)
        resp = client.get(f"/auth/reset-password/{raw}")
        assert resp.status_code == 404

    def test_used_token_returns_404(self, client, test_db):
        user = _make_user(test_db, "used-token-user")
        raw, _ = _make_token(test_db, user.id, used=True)
        resp = client.get(f"/auth/reset-password/{raw}")
        assert resp.status_code == 404

    def test_tampered_token_returns_404(self, client, test_db):
        user = _make_user(test_db, "tamper-user")
        raw, _ = _make_token(test_db, user.id)
        tampered = raw[:-4] + "XXXX"
        resp = client.get(f"/auth/reset-password/{tampered}")
        assert resp.status_code == 404

    def test_unknown_token_returns_404(self, client, test_db):
        resp = client.get("/auth/reset-password/totally-unknown-token-xyz123")
        assert resp.status_code == 404


# ============================================
# POST /auth/reset-password
# ============================================


@pytest.mark.password_recovery
class TestResetPassword:
    def test_happy_path_round_trip(self, client, test_db):
        """Full round-trip: token valid, new password accepted, can log in."""
        user = _make_user(test_db, "happy-reset-user")
        raw, _ = _make_token(test_db, user.id)

        with patch("netmapper.security.check_pwned", return_value=0):
            resp = client.post(
                "/auth/reset-password",
                json={"token": raw, "new_password": "NewSecureP@ss999!"},
            )
        assert resp.status_code == 200, resp.text

        # Token should be marked used.
        row = test_db.query(PasswordRecoveryToken).filter_by(user_id=user.id).first()
        assert row.used_at is not None

        # Should now be able to log in with the new password.
        login_resp = client.post(
            "/auth/login",
            data={"username": "happy-reset-user", "password": "NewSecureP@ss999!"},
        )
        assert login_resp.status_code == 200

    def test_token_reuse_rejected(self, client, test_db):
        """After a successful reset, the same token is rejected."""
        user = _make_user(test_db, "reuse-reject-user")
        raw, _ = _make_token(test_db, user.id)

        with patch("netmapper.security.check_pwned", return_value=0):
            resp1 = client.post(
                "/auth/reset-password",
                json={"token": raw, "new_password": "NewSecureP@ss999!"},
            )
        assert resp1.status_code == 200

        with patch("netmapper.security.check_pwned", return_value=0):
            resp2 = client.post(
                "/auth/reset-password",
                json={"token": raw, "new_password": "AnotherP@ssword!!"},
            )
        assert resp2.status_code == 422

    def test_expired_token_rejected(self, client, test_db):
        user = _make_user(test_db, "expired-reset-user")
        raw, _ = _make_token(test_db, user.id, minutes_until_expiry=-5)

        with patch("netmapper.security.check_pwned", return_value=0):
            resp = client.post(
                "/auth/reset-password",
                json={"token": raw, "new_password": "NewSecureP@ss999!"},
            )
        assert resp.status_code == 422

    def test_tampered_token_rejected(self, client, test_db):
        user = _make_user(test_db, "tamper-reset-user")
        raw, _ = _make_token(test_db, user.id)
        tampered = raw[:-4] + "AAAA"

        with patch("netmapper.security.check_pwned", return_value=0):
            resp = client.post(
                "/auth/reset-password",
                json={"token": tampered, "new_password": "NewSecureP@ss999!"},
            )
        assert resp.status_code == 422

    def test_weak_password_rejected(self, client, test_db):
        """Short / common password triggers 422 with violations list."""
        user = _make_user(test_db, "weak-pw-user")
        raw, _ = _make_token(test_db, user.id)

        with patch("netmapper.security.check_pwned", return_value=0):
            resp = client.post(
                "/auth/reset-password",
                json={"token": raw, "new_password": "short"},
            )
        assert resp.status_code == 422

    def test_hibp_breached_password_rejected(self, client, test_db):
        """Password known to HIBP is rejected (mocked check_pwned returns > 0)."""
        user = _make_user(test_db, "hibp-user")
        raw, _ = _make_token(test_db, user.id)

        with patch("netmapper.security.check_pwned", return_value=9999):
            resp = client.post(
                "/auth/reset-password",
                json={"token": raw, "new_password": "LongEnoughP@ssword42!"},
            )
        assert resp.status_code == 422
        detail = resp.json()
        assert "violations" in detail.get("detail", detail)

    def test_audit_log_on_success(self, client, test_db):
        """AuditLog row with action=auth.reset_password on success."""
        user = _make_user(test_db, "audit-success-user")
        raw, _ = _make_token(test_db, user.id)

        with patch("netmapper.security.check_pwned", return_value=0):
            client.post(
                "/auth/reset-password",
                json={"token": raw, "new_password": "ValidNewP@ss88!"},
            )
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "auth.reset_password")
            .filter(AuditLog.actor_id == user.id)
            .first()
        )
        assert row is not None

    def test_audit_log_on_invalid_token(self, client, test_db):
        """AuditLog row with action=auth.reset_password.invalid_token on bad token."""
        resp = client.post(
            "/auth/reset-password",
            json={
                "token": "completely-invalid-token",
                "new_password": "ValidNewP@ss88!",
            },
        )
        assert resp.status_code == 422
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "auth.reset_password.invalid_token")
            .first()
        )
        assert row is not None

    def test_rate_limit_returns_429(self, client, test_db):
        """Flooding POST /auth/reset-password beyond 3/minute returns 429."""
        from netmapper.auth import reset_login_rate_limiter

        reset_login_rate_limiter()
        responses = []
        for _ in range(8):
            r = client.post(
                "/auth/reset-password",
                json={"token": "any-token", "new_password": "P@ssword1234!"},
            )
            responses.append(r.status_code)

        assert 429 in responses, f"Expected 429 in responses: {responses}"
        reset_login_rate_limiter()
