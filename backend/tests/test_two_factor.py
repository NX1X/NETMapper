"""
tests/test_two_factor.py - Unit and integration tests for TOTP 2FA.

Tests cover:
1.  Secret generation shape (base32, 32 chars)
2.  Provisioning URI shape (otpauth://)
3.  verify_totp accepts the current-time code
4.  verify_totp accepts codes in the ±1 window
5.  verify_totp rejects a code outside the window
6.  Backup code hash + verify round-trip
7.  Used backup code is consumed (removed from list)
8.  POST /me/2fa/setup returns secret + 10 backup codes
9.  POST /me/2fa/verify enables 2FA only when code is correct
10. Login returns totp_required when user has 2FA enabled
11. Failed TOTP attempts beyond 5/5min return 429
12. Backup code can complete the /auth/login/totp flow (lost phone)
13. verify_totp rejects garbage input gracefully
14. Wrong TOTP code at /auth/login/totp returns 401
"""

from __future__ import annotations

import json
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from tests._session import cookie_session

from netmapper.database import (
    Base,
    User,
    UserTotpAttempt,
    get_db,
    create_all_for_sqlite_tests,
)
from netmapper.main import app
from netmapper.security import hash_password
from netmapper.two_factor import (
    generate_backup_codes,
    generate_provisioning_uri,
    generate_secret,
    hash_backup_code,
    verify_backup_code,
    verify_totp,
    _hotp,
    _TOTP_STEP,
)

pytestmark = pytest.mark.two_factor


# ============================================
# Fixtures
# ============================================


@pytest.fixture(scope="function")
def test_db():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    create_all_for_sqlite_tests(bind=engine)
    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = Session()
    try:
        yield db
    finally:
        db.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture(scope="function")
def client_2fa(test_db):
    """TestClient that overrides get_db and resets the rate-limiter."""
    try:
        from netmapper.auth import reset_login_rate_limiter

        reset_login_rate_limiter()
    except Exception:
        pass

    # FastAPI caches every dependency callable it sees, so the closure must
    # not keep test_db alive after the test. See the ``client`` fixture in
    # conftest.py.
    session_holder = [test_db]

    def override_get_db():
        yield session_holder[0]

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()
    session_holder.clear()
    try:
        from netmapper.auth import reset_login_rate_limiter

        reset_login_rate_limiter()
    except Exception:
        pass


def _make_user(
    db,
    username="alice",
    password="SecurePass123!!",
    totp_enabled=False,
    totp_secret=None,
):
    """Insert a User row into the test DB and return it."""
    user = User(
        username=username,
        hashed_password=hash_password(password),
        role="admin",
        is_superuser=True,
        is_active=True,
        totp_enabled=totp_enabled,
        totp_secret_encrypted=totp_secret,
    )
    if totp_secret and totp_enabled:
        # Pre-hash a few backup codes so TOTP-login-with-backup tests work.
        codes = generate_backup_codes(10)
        user.backup_codes_json = json.dumps([hash_backup_code(c) for c in codes])
        # Return the plaintext codes alongside the user so tests can use one.
        db.add(user)
        db.commit()
        db.refresh(user)
        return user, codes
    db.add(user)
    db.commit()
    db.refresh(user)
    return user, None


def _login_token(client, username, password):
    resp = client.post("/auth/login", data={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    data = resp.json()
    return data.get("access_token"), data


def _csrf(client):
    """Extract CSRF token from cookies after a request that set them."""
    return client.cookies.get("csrf_token", "")


# ============================================
# Unit tests - two_factor.py
# ============================================


class TestGenerateSecret:
    def test_is_base32_and_32_chars(self):
        """Secret must be 32 upper-case base32 characters (160-bit key)."""
        s = generate_secret()
        assert len(s) == 32
        # base32 alphabet: A-Z, 2-7 only
        import base64

        # Verify it decodes without error
        decoded = base64.b32decode(s.upper())
        assert len(decoded) == 20  # 20 bytes = 160 bits

    def test_secrets_are_unique(self):
        """Two calls must not produce the same secret."""
        s1 = generate_secret()
        s2 = generate_secret()
        assert s1 != s2


class TestProvisioningUri:
    def test_uri_shape(self):
        """URI must follow the otpauth://totp/<issuer>:<email>?... format."""
        secret = generate_secret()
        uri = generate_provisioning_uri(secret, "user@example.com")
        assert uri.startswith("otpauth://totp/")
        assert "NETMapper" in uri
        assert f"secret={secret}" in uri
        assert "issuer=NETMapper" in uri
        assert "algorithm=SHA1" in uri
        assert "digits=6" in uri
        assert "period=30" in uri
        assert "user@example.com" in uri

    def test_different_emails(self):
        """Each email address results in a distinct URI."""
        secret = generate_secret()
        uri1 = generate_provisioning_uri(secret, "alice@example.com")
        uri2 = generate_provisioning_uri(secret, "bob@example.com")
        assert "alice@example.com" in uri1
        assert "bob@example.com" in uri2
        assert uri1 != uri2


class TestVerifyTotp:
    def test_current_code_accepted(self):
        """A code generated for the current time step must be accepted."""
        secret = generate_secret()
        now = int(time.time())
        counter = now // _TOTP_STEP
        expected = _hotp(secret, counter)
        assert verify_totp(secret, expected)

    def test_window_minus_one_accepted(self):
        """Code from the previous time step (T-1) must be accepted."""
        secret = generate_secret()
        now = int(time.time())
        counter = (now // _TOTP_STEP) - 1
        prev_code = _hotp(secret, counter)
        assert verify_totp(secret, prev_code)

    def test_window_plus_one_accepted(self):
        """Code from the next time step (T+1) must be accepted."""
        secret = generate_secret()
        now = int(time.time())
        counter = (now // _TOTP_STEP) + 1
        next_code = _hotp(secret, counter)
        assert verify_totp(secret, next_code)

    def test_window_plus_two_rejected(self):
        """Code from T+2 must be outside the ±1 window and rejected."""
        secret = generate_secret()
        now = int(time.time())
        counter = (now // _TOTP_STEP) + 2
        far_code = _hotp(secret, counter)
        assert not verify_totp(secret, far_code)

    def test_wrong_code_rejected(self):
        """A wrong code is not accepted."""
        secret = generate_secret()
        assert not verify_totp(secret, "000000")

    def test_garbage_input_graceful(self):
        """verify_totp must not raise on clearly invalid input."""
        secret = generate_secret()
        # Not digits
        assert not verify_totp(secret, "ABCDEF")
        # Too short
        assert not verify_totp(secret, "123")
        # Empty string
        assert not verify_totp(secret, "")
        # None-like (spaces only)
        assert not verify_totp(secret, "      ")


class TestBackupCodes:
    def test_hash_verify_round_trip(self):
        """A plaintext backup code should verify against its own hash."""
        codes = generate_backup_codes(10)
        assert len(codes) == 10
        for code in codes:
            h = hash_backup_code(code)
            matched = verify_backup_code(code, [h])
            assert matched == h

    def test_wrong_code_not_verified(self):
        """A different code must not match a stored hash."""
        codes = generate_backup_codes(10)
        h = hash_backup_code(codes[0])
        result = verify_backup_code(codes[1], [h])
        assert result is None

    def test_used_code_removed(self):
        """Caller consuming the returned hash correctly removes it from the list."""
        codes = generate_backup_codes(3)
        stored_hashes = [hash_backup_code(c) for c in codes]

        matched = verify_backup_code(codes[0], stored_hashes)
        assert matched is not None
        # Simulate the caller consuming it:
        stored_hashes.remove(matched)
        assert len(stored_hashes) == 2

        # Trying to use the same plaintext again now finds no match.
        result = verify_backup_code(codes[0], stored_hashes)
        assert result is None

    def test_generate_10_codes(self):
        """Default generates exactly 10 codes of the correct length/format."""
        codes = generate_backup_codes()
        assert len(codes) == 10
        for code in codes:
            assert len(code) == 10
            # Only uppercase alphanum from the safe alphabet
            assert code.isalnum()
            assert code == code.upper()


# ============================================
# API integration tests
# ============================================


class TestSetupEndpoint:
    def test_setup_returns_secret_and_backup_codes(self, client_2fa, test_db):
        """POST /me/2fa/setup returns a secret and exactly 10 backup codes."""
        user, _ = _make_user(test_db)
        token, _ = _login_token(client_2fa, "alice", "SecurePass123!!")
        csrf = _csrf(client_2fa)

        resp = client_2fa.post(
            "/me/2fa/setup",
            json={"password": "SecurePass123!!"},
            headers=cookie_session(token, csrf),
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert "secret" in body
        assert "provisioning_uri" in body
        assert "backup_codes" in body
        assert len(body["backup_codes"]) == 10
        assert body["provisioning_uri"].startswith("otpauth://totp/")

    def test_setup_does_not_yet_enable_2fa(self, client_2fa, test_db):
        """Calling setup must not yet flip totp_enabled to True."""
        user, _ = _make_user(test_db)
        token, _ = _login_token(client_2fa, "alice", "SecurePass123!!")
        csrf = _csrf(client_2fa)

        client_2fa.post(
            "/me/2fa/setup",
            json={"password": "SecurePass123!!"},
            headers=cookie_session(token, csrf),
        )

        test_db.refresh(user)
        assert not user.totp_enabled


class TestVerifyEndpoint:
    def test_correct_code_enables_2fa(self, client_2fa, test_db):
        """POST /me/2fa/verify with a correct code sets totp_enabled=True."""
        user, _ = _make_user(test_db)
        token, _ = _login_token(client_2fa, "alice", "SecurePass123!!")
        csrf = _csrf(client_2fa)

        # Setup first
        setup_resp = client_2fa.post(
            "/me/2fa/setup",
            json={"password": "SecurePass123!!"},
            headers=cookie_session(token, csrf),
        )
        assert setup_resp.status_code == 200
        secret = setup_resp.json()["secret"]

        # Generate a valid code
        now = int(time.time())
        counter = now // _TOTP_STEP
        valid_code = _hotp(secret, counter)

        verify_resp = client_2fa.post(
            "/me/2fa/verify",
            json={"code": valid_code},
            headers=cookie_session(token, csrf),
        )
        assert verify_resp.status_code == 200, verify_resp.text
        assert verify_resp.json()["enabled"] is True

        test_db.refresh(user)
        assert user.totp_enabled is True
        assert user.totp_verified_at is not None

    def test_wrong_code_does_not_enable_2fa(self, client_2fa, test_db):
        """POST /me/2fa/verify with a wrong code returns 422."""
        user, _ = _make_user(test_db)
        token, _ = _login_token(client_2fa, "alice", "SecurePass123!!")
        csrf = _csrf(client_2fa)

        # Setup first
        client_2fa.post(
            "/me/2fa/setup",
            json={"password": "SecurePass123!!"},
            headers=cookie_session(token, csrf),
        )

        verify_resp = client_2fa.post(
            "/me/2fa/verify",
            json={"code": "000000"},
            headers=cookie_session(token, csrf),
        )
        assert verify_resp.status_code == 422

        test_db.refresh(user)
        assert not user.totp_enabled


class TestLoginTotpFlow:
    def test_login_returns_totp_required_when_2fa_enabled(self, client_2fa, test_db):
        """Login must return login_state=totp_required when totp_enabled=True."""
        secret = generate_secret()
        user, _ = _make_user(test_db, totp_enabled=True, totp_secret=secret)

        resp = client_2fa.post(
            "/auth/login",
            data={"username": "alice", "password": "SecurePass123!!"},
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body.get("login_state") == "totp_required"
        assert "totp_token" in body

    def test_login_json_returns_totp_required_when_2fa_enabled(
        self, client_2fa, test_db
    ):
        """login/json variant must also return totp_required when 2FA is on."""
        secret = generate_secret()
        user, _ = _make_user(test_db, totp_enabled=True, totp_secret=secret)

        resp = client_2fa.post(
            "/auth/login/json",
            json={"username": "alice", "password": "SecurePass123!!"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body.get("login_state") == "totp_required"

    def test_correct_totp_code_completes_login(self, client_2fa, test_db):
        """POST /auth/login/totp with a correct code issues a full access token."""
        secret = generate_secret()
        user, _ = _make_user(test_db, totp_enabled=True, totp_secret=secret)

        login_resp = client_2fa.post(
            "/auth/login",
            data={"username": "alice", "password": "SecurePass123!!"},
        )
        totp_token = login_resp.json()["totp_token"]

        now = int(time.time())
        counter = now // _TOTP_STEP
        valid_code = _hotp(secret, counter)

        totp_resp = client_2fa.post(
            "/auth/login/totp",
            json={"totp_token": totp_token, "code": valid_code},
        )
        assert totp_resp.status_code == 200, totp_resp.text
        body = totp_resp.json()
        assert "access_token" in body

    def test_wrong_code_at_totp_endpoint_returns_401(self, client_2fa, test_db):
        """POST /auth/login/totp with a wrong code returns 401."""
        secret = generate_secret()
        user, _ = _make_user(test_db, totp_enabled=True, totp_secret=secret)

        login_resp = client_2fa.post(
            "/auth/login",
            data={"username": "alice", "password": "SecurePass123!!"},
        )
        totp_token = login_resp.json()["totp_token"]

        totp_resp = client_2fa.post(
            "/auth/login/totp",
            json={"totp_token": totp_token, "code": "000000"},
        )
        assert totp_resp.status_code == 401

    def test_totp_rate_limit_429_after_5_failures(self, client_2fa, test_db):
        """More than 5 failed TOTP attempts in the window returns 429."""
        secret = generate_secret()
        user, _ = _make_user(test_db, totp_enabled=True, totp_secret=secret)

        # Pre-populate 5 failed attempt rows directly in the DB.
        for _ in range(5):
            attempt = UserTotpAttempt(user_id=user.id, success=False)
            test_db.add(attempt)
        test_db.commit()

        login_resp = client_2fa.post(
            "/auth/login",
            data={"username": "alice", "password": "SecurePass123!!"},
        )
        totp_token = login_resp.json()["totp_token"]

        # Next attempt (even with the wrong code) should get rate-limited.
        totp_resp = client_2fa.post(
            "/auth/login/totp",
            json={"totp_token": totp_token, "code": "000000"},
        )
        assert totp_resp.status_code == 429

    def test_backup_code_completes_login(self, client_2fa, test_db):
        """A backup code (simulating lost phone) must complete login."""
        secret = generate_secret()
        # _make_user with totp_enabled creates backup codes and returns them.
        user, plaintext_codes = _make_user(
            test_db, totp_enabled=True, totp_secret=secret
        )
        assert plaintext_codes is not None and len(plaintext_codes) > 0

        login_resp = client_2fa.post(
            "/auth/login",
            data={"username": "alice", "password": "SecurePass123!!"},
        )
        totp_token = login_resp.json()["totp_token"]

        # Use the first backup code instead of a TOTP code.
        backup_code = plaintext_codes[0]
        totp_resp = client_2fa.post(
            "/auth/login/totp",
            json={"totp_token": totp_token, "code": backup_code},
        )
        assert totp_resp.status_code == 200, totp_resp.text
        body = totp_resp.json()
        assert "access_token" in body

        # The used backup code must be consumed (removed from DB).
        test_db.refresh(user)
        remaining = json.loads(user.backup_codes_json or "[]")
        assert len(remaining) == 9  # started with 10, used 1
