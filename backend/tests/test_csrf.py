"""
test_csrf.py - CSRF double-submit cookie protection tests.

Covers the require_csrf dependency behaviour:
- Mutation endpoint without X-CSRF-Token header -> 403 (when cookie-authed)
- Mutation endpoint with matching X-CSRF-Token -> 201/success
- Mutation endpoint with mismatched X-CSRF-Token -> 403
- Mutation endpoint via Bearer (no cookie) -> CSRF skipped -> 201/success
- GET (read-only) endpoint -> CSRF dependency not present -> 200 always

All tests use POST /switches as the representative mutating endpoint because
it requires require_admin AND require_csrf and returns 201 on success.

Cookie mechanics note:
  Starlette's TestClient (httpx-based) only sends cookies over http://testserver
  when the Secure flag is absent.  Production cookies carry Secure=true; for
  cookie-reliant tests we therefore set NETMAPPER_COOKIE_SECURE=false via an
  autouse fixture so the test client's in-process cookie jar works correctly.
  The Secure-flag behaviour itself is exercised in test_auth.py.
"""

import pytest

from netmapper.security import hash_password

# ============================================
# Helpers
# ============================================


def _make_admin(db, username="csrfadmin", password="csrfpw"):
    """Insert an admin user directly into the test DB."""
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


def _switch_payload(ip="10.99.99.1"):
    """Minimal valid SwitchCreate body; device_type suppresses device-type auto-detect."""
    return {
        "name": "CSRF Test Switch",
        "ip_address": ip,
        "username": "admin",
        "password": "switchpw",
        "device_type": "hp_comware",
        "port": 22,
    }


def _login_cookie(client, username="csrfadmin", password="csrfpw"):
    """Log in via the form endpoint so both cookies are set on the client jar."""
    resp = client.post("/auth/login", data={"username": username, "password": password})
    assert resp.status_code == 200, f"login failed: {resp.text}"
    return resp


def _bearer_token(client, username="csrfadmin", password="csrfpw"):
    """Log in via JSON endpoint and return the raw Bearer token string.

    json-login does NOT set cookies, so the test client jar stays empty and
    subsequent requests are purely Bearer-based.
    """
    resp = client.post(
        "/auth/login/json",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, f"json login failed: {resp.text}"
    return resp.json()["access_token"]


# ============================================
# CSRF tests
# ============================================


@pytest.mark.csrf
class TestCSRFProtection:
    """Verify require_csrf guards all mutating endpoints correctly.

    The autouse fixture disables the Secure cookie flag so the httpx-based
    TestClient can attach cookies to http://testserver requests.
    """

    @pytest.fixture(autouse=True)
    def _no_secure_cookies(self, monkeypatch):
        """Disable Secure flag so TestClient sends cookies over http://testserver."""
        monkeypatch.setenv("NETMAPPER_COOKIE_SECURE", "false")

    def test_mutation_without_csrf_returns_403(self, client, test_db):
        """
        Cookie-authed POST /switches with NO X-CSRF-Token header must return 403.

        The browser has the HttpOnly access_token cookie but the JS hasn't
        read csrf_token and forwarded it - this is exactly the CSRF attack
        scenario that the double-submit pattern blocks.
        """
        _make_admin(test_db)
        _login_cookie(client)  # cookie jar now holds both cookies

        resp = client.post("/switches", json=_switch_payload())
        assert (
            resp.status_code == 403
        ), f"Expected 403 (CSRF missing), got {resp.status_code}: {resp.text}"

    def test_mutation_with_matching_csrf_succeeds(self, client, test_db):
        """
        Cookie-authed POST /switches WITH X-CSRF-Token matching the cookie -> 201.

        The frontend reads the non-HttpOnly csrf_token cookie and echoes it in
        the header. This is the legitimate first-party flow.
        """
        _make_admin(test_db)
        login_resp = _login_cookie(client)
        # resp.cookies gives properly parsed name->value dict
        csrf_value = login_resp.cookies.get("csrf_token")
        assert csrf_value, "csrf_token cookie not found in login response"

        resp = client.post(
            "/switches",
            json=_switch_payload(),
            headers={"X-CSRF-Token": csrf_value},
        )
        assert (
            resp.status_code == 200
        ), f"Expected 200 (CSRF matched), got {resp.status_code}: {resp.text}"

    def test_mutation_with_mismatched_csrf_returns_403(self, client, test_db):
        """
        Cookie-authed POST /switches with WRONG X-CSRF-Token -> 403.

        An attacker's page cannot read the HttpOnly access_token cookie, but
        they might try to guess or forge the csrf_token value. Even if they
        supply a header, a mismatch is rejected by constant-time comparison.
        """
        _make_admin(test_db)
        _login_cookie(client)

        resp = client.post(
            "/switches",
            json=_switch_payload(ip="10.99.99.2"),
            headers={"X-CSRF-Token": "not-the-real-csrf-value-XXXXX"},
        )
        assert (
            resp.status_code == 403
        ), f"Expected 403 (CSRF mismatch), got {resp.status_code}: {resp.text}"

    def test_mutation_csrf_skipped_when_bearer(self, client, test_db):
        """
        Bearer-only auth (no cookie) bypasses CSRF check entirely -> 201.

        Browser-initiated CSRF requires a cookie to carry credentials. A
        Bearer-only API call cannot be triggered by a cross-origin page, so
        CSRF protection is inapplicable and must not block it.
        """
        _make_admin(test_db)
        token = _bearer_token(client)

        # No X-CSRF-Token header, no cookie - pure Bearer.
        resp = client.post(
            "/switches",
            json=_switch_payload(ip="10.99.99.3"),
            headers={"Authorization": f"Bearer {token}"},
        )
        assert (
            resp.status_code == 200
        ), f"Expected 200 (Bearer skips CSRF), got {resp.status_code}: {resp.text}"

    def test_get_endpoint_doesnt_require_csrf(self, client, test_db):
        """
        GET /devices with a Bearer token does NOT need an X-CSRF-Token header.

        GET endpoints never carry a require_csrf dependency; a Bearer-authed
        read request must always pass without CSRF.  (The devices:read
        auth gate requires a Bearer token, but CSRF is still explicitly NOT
        required.)
        """
        _make_admin(test_db)
        token = _bearer_token(client)
        # No X-CSRF-Token header - just Bearer auth.
        resp = client.get("/devices", headers={"Authorization": f"Bearer {token}"})
        assert (
            resp.status_code == 200
        ), f"Expected 200 (GET never needs CSRF), got {resp.status_code}: {resp.text}"

    def test_unauthenticated_mutation_returns_401_not_403(self, client):
        """
        POST /switches with no cookie and no Bearer -> 401 (auth error), not 403.

        require_csrf must bail out early when no csrf_cookie is present,
        allowing the downstream require_admin dependency to produce the correct
        401 based on auth state rather than a misleading CSRF 403.
        """
        resp = client.post("/switches", json=_switch_payload(ip="10.99.99.4"))
        # No cookie, no Bearer: expect 401 from require_admin, not 403 from CSRF
        assert (
            resp.status_code == 401
        ), f"Expected 401 (unauthenticated), got {resp.status_code}: {resp.text}"
