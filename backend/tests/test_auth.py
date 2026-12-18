"""
Unit + integration tests for the auth layer.

Covers:
- password hash/verify (security.py)
- JWT issue/verify roundtrip + tamper/expiry/garbage rejection
- POST /auth/login happy path + wrong-password + unknown-user + inactive
- POST /auth/login/json variant
- GET /auth/me with and without a valid token

Markers `unit` / `integration` are already registered in pytest.ini.
"""

import pytest

from netmapper.database import User
from netmapper.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)

# ============================================
# Password hashing
# ============================================


@pytest.mark.unit
class TestPasswordHashing:
    def test_hash_is_not_plaintext(self):
        h = hash_password("correct horse battery staple")
        assert h != "correct horse battery staple"
        assert h.startswith("$2")  # bcrypt prefix

    def test_verify_correct_password(self):
        h = hash_password("s3cret-pw")
        assert verify_password("s3cret-pw", h) is True

    def test_verify_wrong_password(self):
        h = hash_password("s3cret-pw")
        assert verify_password("wrong-pw", h) is False

    def test_verify_malformed_hash_returns_false(self):
        assert verify_password("anything", "not-a-real-hash") is False

    def test_hashes_are_salted(self):
        assert hash_password("same") != hash_password("same")


# ============================================
# JWT
# ============================================


@pytest.mark.unit
class TestJWT:
    def test_issue_and_verify(self):
        token = create_access_token(subject="alice", role="admin")
        claims = decode_access_token(token)
        assert claims is not None
        assert claims["sub"] == "alice"
        assert claims["role"] == "admin"

    def test_default_role_claim(self):
        claims = decode_access_token(create_access_token(subject="dave"))
        assert claims["role"] == "admin"

    def test_tampered_token_rejected(self):
        token = create_access_token(subject="bob")
        tampered = token[:-2] + ("AB" if token[-2:] != "AB" else "CD")
        assert decode_access_token(tampered) is None

    def test_garbage_token_rejected(self):
        assert decode_access_token("not.a.jwt") is None

    def test_expired_token_rejected(self):
        token = create_access_token(subject="carol", expires_minutes=-1)
        assert decode_access_token(token) is None


# ============================================
# /auth/login + /auth/me
# ============================================


@pytest.mark.integration
class TestAuthEndpoints:
    def _make_user(
        self, db, username="admin", password="adminpw", role="admin", active=True
    ):
        user = User(
            username=username,
            hashed_password=hash_password(password),
            role=role,
            is_superuser=(role == "admin"),
            is_active=active,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return user

    def test_login_success_returns_token(self, client, test_db):
        self._make_user(test_db, "admin", "adminpw")

        resp = client.post(
            "/auth/login",
            data={"username": "admin", "password": "adminpw"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["token_type"] == "bearer"
        assert body["access_token"]
        claims = decode_access_token(body["access_token"])
        assert claims["sub"] == "admin"

    def test_login_json_variant(self, client, test_db):
        self._make_user(test_db, "admin", "adminpw")
        resp = client.post(
            "/auth/login/json",
            json={"username": "admin", "password": "adminpw"},
        )
        assert resp.status_code == 200
        assert resp.json()["access_token"]

    def test_login_wrong_password(self, client, test_db):
        self._make_user(test_db, "admin", "adminpw")
        resp = client.post(
            "/auth/login",
            data={"username": "admin", "password": "WRONG"},
        )
        assert resp.status_code == 401
        assert "Incorrect username or password" in resp.json()["detail"]

    def test_login_unknown_user(self, client):
        resp = client.post(
            "/auth/login",
            data={"username": "ghost", "password": "whatever"},
        )
        assert resp.status_code == 401

    def test_login_inactive_user(self, client, test_db):
        self._make_user(test_db, "dormant", "pw", active=False)
        resp = client.post(
            "/auth/login",
            data={"username": "dormant", "password": "pw"},
        )
        assert resp.status_code == 401

    def test_me_requires_token(self, client):
        resp = client.get("/auth/me")
        assert resp.status_code == 401

    def test_me_with_valid_token(self, client, test_db):
        self._make_user(test_db, "admin", "adminpw", role="admin")
        login = client.post(
            "/auth/login",
            data={"username": "admin", "password": "adminpw"},
        )
        token = login.json()["access_token"]

        resp = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 200
        body = resp.json()
        assert body["username"] == "admin"
        assert body["role"] == "admin"
        assert body["is_superuser"] is True
        assert body["is_active"] is True

    def test_me_with_bad_token(self, client):
        resp = client.get("/auth/me", headers={"Authorization": "Bearer not-a-token"})
        assert resp.status_code == 401


# ============================================
# Rate limiting on /auth/login(/json)
# ============================================


@pytest.mark.integration
class TestLoginRateLimit:
    """slowapi rate-limit applied to the two login routes.

    The default budget is 5/minute (see settings_registry login_rate_limit and
    .env.example). Each test resets the limiter explicitly so we don't rely
    on the conftest's reset alone in case of fixture ordering.
    """

    def _make_user(self, db, username="admin", password="adminpw"):
        from netmapper.database import User

        user = User(
            username=username,
            hashed_password=hash_password(password),
            role="admin",
            is_superuser=True,
            is_active=True,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return user

    def test_sixth_login_returns_429(self, client, test_db):
        from netmapper.auth import reset_login_rate_limiter

        reset_login_rate_limiter()
        self._make_user(test_db, "admin", "adminpw")

        # 5 rapid wrong-password attempts (401) - each still counts against
        # the per-IP budget because the limit is wired BEFORE the credential
        # check (slowapi decorates the route handler).
        for _ in range(5):
            resp = client.post(
                "/auth/login",
                data={"username": "admin", "password": "WRONG"},
            )
            assert resp.status_code == 401, resp.text

        # 6th attempt must be rate-limited.
        resp = client.post(
            "/auth/login",
            data={"username": "admin", "password": "adminpw"},
        )
        assert resp.status_code == 429, resp.text
        # 429 response carries a Retry-After header so clients can back off.
        assert resp.headers.get("Retry-After") is not None
        body = resp.json()
        assert body.get("error") == "rate_limit_exceeded"
        assert "detail" in body

    def test_json_login_shares_limit(self, client, test_db):
        """The JSON variant must respect the same per-IP budget."""
        from netmapper.auth import reset_login_rate_limiter

        reset_login_rate_limiter()
        self._make_user(test_db, "admin", "adminpw")

        for _ in range(5):
            client.post(
                "/auth/login/json",
                json={"username": "admin", "password": "WRONG"},
            )

        resp = client.post(
            "/auth/login/json",
            json={"username": "admin", "password": "adminpw"},
        )
        assert resp.status_code == 429, resp.text

    def test_reset_restores_budget(self, client, test_db):
        """After ``reset_login_rate_limiter()`` a successful login works again.

        Stand-in for the "after the limit window resets" case so the test
        stays deterministic (no clock-skew, no real 60s wait).
        """
        from netmapper.auth import reset_login_rate_limiter

        reset_login_rate_limiter()
        self._make_user(test_db, "admin", "adminpw")

        # Burn the budget...
        for _ in range(5):
            client.post(
                "/auth/login",
                data={"username": "admin", "password": "WRONG"},
            )
        assert (
            client.post(
                "/auth/login",
                data={"username": "admin", "password": "adminpw"},
            ).status_code
            == 429
        )

        # ...reset and try again.
        reset_login_rate_limiter()
        resp = client.post(
            "/auth/login",
            data={"username": "admin", "password": "adminpw"},
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["access_token"]


# ============================================
# Production secret gate
# ============================================


@pytest.mark.unit
class TestProductionSecretGate:
    """``security.enforce_production_secrets()``.

    Confirms the gate is a no-op outside production AND refuses to start
    when production is declared without real secrets.
    """

    def test_no_op_outside_production(self, monkeypatch):
        from netmapper.security import enforce_production_secrets

        monkeypatch.delenv("NETMAPPER_ENV", raising=False)
        # Even with no secrets set, dev mode must NOT raise.
        monkeypatch.delenv("NETMAPPER_JWT_SECRET", raising=False)
        monkeypatch.delenv("NETMAPPER_ENCRYPTION_KEY", raising=False)
        monkeypatch.delenv("NETMAPPER_ENCRYPTION_PASSPHRASE", raising=False)
        enforce_production_secrets()  # should not raise

    def test_production_without_jwt_refuses(self, monkeypatch):
        from netmapper.security import enforce_production_secrets

        monkeypatch.setenv("NETMAPPER_ENV", "production")
        monkeypatch.delenv("NETMAPPER_JWT_SECRET", raising=False)
        monkeypatch.setenv("NETMAPPER_ENCRYPTION_KEY", "x" * 44)  # any value
        with pytest.raises(RuntimeError, match="NETMAPPER_JWT_SECRET"):
            enforce_production_secrets()

    def test_production_with_dev_jwt_refuses(self, monkeypatch):
        from netmapper.security import _DEV_JWT_SECRET, enforce_production_secrets

        monkeypatch.setenv("NETMAPPER_ENV", "production")
        monkeypatch.setenv("NETMAPPER_JWT_SECRET", _DEV_JWT_SECRET)
        monkeypatch.setenv("NETMAPPER_ENCRYPTION_PASSPHRASE", "a-strong-passphrase")
        with pytest.raises(RuntimeError, match="INSECURE development"):
            enforce_production_secrets()

    def test_production_with_short_jwt_refuses(self, monkeypatch):
        from netmapper.security import enforce_production_secrets

        monkeypatch.setenv("NETMAPPER_ENV", "production")
        monkeypatch.setenv("NETMAPPER_JWT_SECRET", "tooshort")  # < 32 bytes
        monkeypatch.setenv("NETMAPPER_ENCRYPTION_PASSPHRASE", "x")
        with pytest.raises(RuntimeError, match="shorter than"):
            enforce_production_secrets()

    def test_production_without_encryption_key_refuses(self, monkeypatch):
        from netmapper.security import enforce_production_secrets

        monkeypatch.setenv("NETMAPPER_ENV", "production")
        # 64-char secret (token_urlsafe(48)-ish)
        monkeypatch.setenv("NETMAPPER_JWT_SECRET", "x" * 64)
        monkeypatch.delenv("NETMAPPER_ENCRYPTION_KEY", raising=False)
        monkeypatch.delenv("NETMAPPER_ENCRYPTION_PASSPHRASE", raising=False)
        with pytest.raises(RuntimeError, match="NETMAPPER_ENCRYPTION_KEY"):
            enforce_production_secrets()

    def test_production_with_real_secrets_passes(self, monkeypatch):
        from netmapper.security import enforce_production_secrets

        monkeypatch.setenv("NETMAPPER_ENV", "production")
        monkeypatch.setenv("NETMAPPER_JWT_SECRET", "x" * 64)
        monkeypatch.setenv("NETMAPPER_ENCRYPTION_PASSPHRASE", "any-real-pass")
        enforce_production_secrets()  # must not raise

    def test_is_configured_rejects_dev_fallback(self, monkeypatch):
        """``security.is_configured()`` returns False when no JWT secret is
        set AND False when the in-source dev fallback was explicitly set."""
        from netmapper import security as sec

        monkeypatch.delenv("NETMAPPER_JWT_SECRET", raising=False)
        assert sec.is_configured() is False
        monkeypatch.setenv("NETMAPPER_JWT_SECRET", sec._DEV_JWT_SECRET)
        assert sec.is_configured() is False
        monkeypatch.setenv("NETMAPPER_JWT_SECRET", "a-real-secret-value")
        assert sec.is_configured() is True


# ============================================
# Cookie auth + CSRF
# ============================================


@pytest.mark.csrf
class TestCookieAuth:
    """Cookie-based auth tests.

    The autouse fixture disables the Secure cookie flag so the httpx-based
    TestClient can attach cookies to http://testserver requests.  The Secure
    flag itself is tested by test_cookie_secure_flag_env_toggle.
    """

    @pytest.fixture(autouse=True)
    def _no_secure_cookies(self, monkeypatch):
        """Disable Secure flag so TestClient sends cookies over http://testserver."""
        monkeypatch.setenv("NETMAPPER_COOKIE_SECURE", "false")

    def _make_user(self, db, username="admin", password="adminpw"):
        from netmapper.database import User

        user = User(
            username=username,
            hashed_password=hash_password(password),
            role="admin",
            is_superuser=True,
            is_active=True,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return user

    def test_login_sets_cookies(self, client, test_db):
        """Login response sets HttpOnly access_token and non-HttpOnly csrf_token.

        Uses resp.headers.multi_items() to get each Set-Cookie as its own
        entry (httpx/Starlette guarantee that when COOKIE_SECURE=false, each
        set_cookie() call produces a separate header line).
        """
        self._make_user(test_db)
        resp = client.post(
            "/auth/login", data={"username": "admin", "password": "adminpw"}
        )
        assert resp.status_code == 200

        set_cookie_headers = [
            v for k, v in resp.headers.multi_items() if k.lower() == "set-cookie"
        ]
        assert any(
            "access_token=" in h for h in set_cookie_headers
        ), "access_token cookie not set"
        assert any(
            "csrf_token=" in h for h in set_cookie_headers
        ), "csrf_token cookie not set"

        access_cookie = next(
            (h for h in set_cookie_headers if "access_token=" in h), ""
        )
        assert (
            "httponly" in access_cookie.lower()
        ), f"access_token cookie must be HttpOnly, got: {access_cookie!r}"
        csrf_cookie = next((h for h in set_cookie_headers if "csrf_token=" in h), "")
        assert (
            "httponly" not in csrf_cookie.lower()
        ), f"csrf_token cookie must NOT be HttpOnly, got: {csrf_cookie!r}"
        assert "samesite=strict" in access_cookie.lower()
        assert "samesite=strict" in csrf_cookie.lower()

    def test_login_returns_json_too(self, client, test_db):
        """Login still returns the Bearer-compatible JSON body (transition)."""
        self._make_user(test_db)
        resp = client.post(
            "/auth/login", data={"username": "admin", "password": "adminpw"}
        )
        assert resp.status_code == 200
        body = resp.json()
        assert "access_token" in body
        assert body["token_type"] == "bearer"

    def test_protected_route_works_with_cookie(self, client, test_db):
        """GET /auth/me works when the cookie is set (no Authorization header)."""
        self._make_user(test_db)
        client.post("/auth/login", data={"username": "admin", "password": "adminpw"})
        resp = client.get("/auth/me")
        assert resp.status_code == 200
        assert resp.json()["username"] == "admin"

    def test_protected_route_works_with_bearer(self, client, test_db):
        """Classic Bearer-only flow still works (transition period).

        Mints a JWT directly via create_access_token so no cookies are
        placed in the TestClient jar, keeping this an Authorization-header-
        only request.  This mirrors what a headless API consumer (curl, SDK)
        would do.
        """
        user = self._make_user(test_db)
        token = create_access_token(subject=user.username, role=user.role)
        resp = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 200
        assert resp.json()["username"] == "admin"

    def test_cookie_wins_over_bearer_when_both_present(self, client, test_db):
        """Cookie identity wins when both cookie and Bearer are present."""
        self._make_user(test_db, "admin", "adminpw")
        self._make_user(test_db, "other", "otherpw")

        other_login = client.post(
            "/auth/login/json", json={"username": "other", "password": "otherpw"}
        )
        other_token = other_login.json()["access_token"]

        client.post("/auth/login", data={"username": "admin", "password": "adminpw"})

        resp = client.get(
            "/auth/me", headers={"Authorization": f"Bearer {other_token}"}
        )
        assert resp.status_code == 200
        assert resp.json()["username"] == "admin"

    def test_logout_clears_cookies(self, client, test_db):
        """POST /auth/logout sets both cookies to max-age=0 (cleared)."""
        self._make_user(test_db)
        client.post("/auth/login", data={"username": "admin", "password": "adminpw"})

        resp = client.post("/auth/logout")
        assert resp.status_code == 204

        set_cookie_headers = [
            v for k, v in resp.headers.multi_items() if k.lower() == "set-cookie"
        ]
        access_c = next((h for h in set_cookie_headers if "access_token=" in h), "")
        csrf_c = next((h for h in set_cookie_headers if "csrf_token=" in h), "")
        assert access_c, "access_token Set-Cookie not in logout response"
        assert csrf_c, "csrf_token Set-Cookie not in logout response"
        assert (
            "max-age=0" in access_c.lower()
        ), f"access_token not cleared: {access_c!r}"
        assert "max-age=0" in csrf_c.lower(), f"csrf_token not cleared: {csrf_c!r}"

    def test_logout_revokes_token(self, client, test_db):
        """After cookie-logout the captured JWT is rejected as Bearer."""
        self._make_user(test_db)
        login = client.post(
            "/auth/login", data={"username": "admin", "password": "adminpw"}
        )
        token = login.json()["access_token"]
        client.post("/auth/logout")
        resp = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 401

    def test_logout_idempotent(self, client):
        """POST /auth/logout with no session returns 204 (idempotent)."""
        resp = client.post("/auth/logout")
        assert resp.status_code == 204

    def test_cookie_secure_flag_env_toggle(self, monkeypatch, client, test_db):
        """NETMAPPER_COOKIE_SECURE=false removes the Secure flag from cookies.

        Uses multi_items() for Set-Cookie parsing; the Secure=false branch
        (set by autouse _no_secure_cookies) gives separate header lines, the
        Secure=true branch may concatenate them but 'secure' will be present
        in whichever entry is found.
        """
        self._make_user(test_db)

        # Secure=false is already set by _no_secure_cookies autouse fixture;
        # set explicitly to be clear about what this test is asserting.
        monkeypatch.setenv("NETMAPPER_COOKIE_SECURE", "false")
        resp = client.post(
            "/auth/login", data={"username": "admin", "password": "adminpw"}
        )
        set_cookie_headers = [
            v for k, v in resp.headers.multi_items() if k.lower() == "set-cookie"
        ]
        access_cookie = next(
            (h for h in set_cookie_headers if "access_token=" in h), ""
        )
        assert (
            "secure" not in access_cookie.lower()
        ), f"Secure should be absent with NETMAPPER_COOKIE_SECURE=false: {access_cookie!r}"

        monkeypatch.setenv("NETMAPPER_COOKIE_SECURE", "true")
        resp2 = client.post(
            "/auth/login", data={"username": "admin", "password": "adminpw"}
        )
        # With Secure=true, httpx may merge both Set-Cookie lines into one;
        # find the entry that contains access_token= and verify 'secure' is there.
        set_cookie_headers2 = [
            v for k, v in resp2.headers.multi_items() if k.lower() == "set-cookie"
        ]
        access_cookie2 = next(
            (h for h in set_cookie_headers2 if "access_token=" in h), ""
        )
        assert (
            "secure" in access_cookie2.lower()
        ), f"Secure should be present with NETMAPPER_COOKIE_SECURE=true: {access_cookie2!r}"
