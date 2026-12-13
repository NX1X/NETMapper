"""tests/test_welcome_seen.py - welcome_seen flag tests.

Covers:
1.  GET /me/welcome-status returns welcome_seen=false for a new user
2.  POST /me/welcome-seen sets welcome_seen=true
3.  Second POST is idempotent (204, no audit duplicate)
4.  GET reflects the toggle after POST
5.  User isolation: User A's POST does not affect User B's welcome_seen
6.  CSRF required on POST /me/welcome-seen (401/403 without token)
"""

from __future__ import annotations

import pytest

from netmapper.database import AuditLog, User
from netmapper.security import hash_password

pytestmark = pytest.mark.onboarding


# ============================================
# Helpers
# ============================================


def _make_user(db, username, password="TestPass123!!", role="viewer"):
    """Insert a User row directly and return it."""
    user = User(
        username=username,
        hashed_password=hash_password(password),
        role=role,
        is_superuser=(role == "admin"),
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _login_json(client, username, password="TestPass123!!"):
    """Log in via JSON endpoint and return Bearer token."""
    resp = client.post(
        "/auth/login/json",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, f"login failed: {resp.text}"
    return resp.json()["access_token"]


def _bearer(token):
    return {"Authorization": f"Bearer {token}"}


# ============================================
# 1. GET /me/welcome-status returns false for a new user
# ============================================


@pytest.mark.integration
class TestWelcomeStatus:
    def test_new_user_welcome_seen_is_false(self, client, test_db):
        _make_user(test_db, "fresh-user")
        token = _login_json(client, "fresh-user")
        resp = client.get("/me/welcome-status", headers=_bearer(token))
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert "welcome_seen" in body
        assert body["welcome_seen"] is False

    def test_get_requires_auth(self, client):
        """GET /me/welcome-status without auth returns 401."""
        resp = client.get("/me/welcome-status")
        assert resp.status_code == 401

    # ============================================
    # 4. GET reflects the toggle after POST
    # ============================================
    def test_get_reflects_toggle(self, client, test_db):
        _make_user(test_db, "toggle-user")
        token = _login_json(client, "toggle-user")
        headers = _bearer(token)

        # Before: false.
        resp = client.get("/me/welcome-status", headers=headers)
        assert resp.json()["welcome_seen"] is False

        # POST to mark seen.
        resp = client.post("/me/welcome-seen", headers=headers)
        assert resp.status_code == 204, resp.text

        # After: true.
        resp = client.get("/me/welcome-status", headers=headers)
        assert resp.json()["welcome_seen"] is True


# ============================================
# 2. POST /me/welcome-seen sets welcome_seen=true
# ============================================


@pytest.mark.integration
class TestWelcomeSeen:
    def test_post_sets_welcome_seen_true(self, client, test_db):
        _make_user(test_db, "seen-user")
        token = _login_json(client, "seen-user")
        headers = _bearer(token)

        resp = client.post("/me/welcome-seen", headers=headers)
        assert resp.status_code == 204, resp.text

        # Verify the DB row changed.
        test_db.expire_all()
        db_user = test_db.query(User).filter(User.username == "seen-user").first()
        assert db_user.welcome_seen is True

    # ============================================
    # 3. Second POST is idempotent
    # ============================================
    def test_post_is_idempotent(self, client, test_db):
        _make_user(test_db, "idempotent-user")
        token = _login_json(client, "idempotent-user")
        headers = _bearer(token)

        # First POST.
        resp1 = client.post("/me/welcome-seen", headers=headers)
        assert resp1.status_code == 204

        # Audit after first POST.
        test_db.expire_all()
        audit_count_1 = (
            test_db.query(AuditLog)
            .filter(
                AuditLog.action == "user.welcome_seen",
                AuditLog.actor_username == "idempotent-user",
            )
            .count()
        )
        assert audit_count_1 == 1

        # Second POST: still 204.
        resp2 = client.post("/me/welcome-seen", headers=headers)
        assert resp2.status_code == 204

        # Audit count must NOT have grown (idempotent - no duplicate row).
        test_db.expire_all()
        audit_count_2 = (
            test_db.query(AuditLog)
            .filter(
                AuditLog.action == "user.welcome_seen",
                AuditLog.actor_username == "idempotent-user",
            )
            .count()
        )
        assert audit_count_2 == 1, "Second POST wrote a duplicate audit row"

    # ============================================
    # 5. User isolation
    # ============================================
    def test_user_a_post_does_not_affect_user_b(self, client, test_db):
        _make_user(test_db, "user-a")
        _make_user(test_db, "user-b")

        token_a = _login_json(client, "user-a")

        # User A marks welcome as seen.
        resp = client.post("/me/welcome-seen", headers=_bearer(token_a))
        assert resp.status_code == 204

        # User B's flag must remain False.
        test_db.expire_all()
        db_b = test_db.query(User).filter(User.username == "user-b").first()
        assert db_b.welcome_seen is False

    # ============================================
    # 6. CSRF required on POST
    # ============================================
    def test_post_requires_csrf_when_cookie_auth(self, client, test_db, monkeypatch):
        """When the user is authenticated via cookie (not Bearer), the require_csrf
        dependency is active. A POST without the X-CSRF-Token header returns 403.

        Bearer-authenticated requests are exempt from CSRF (double-submit only
        applies to cookie-based auth). Since TestClient with Bearer skips CSRF,
        we verify the 403 path by using the cookie-based login flow.

        Note: TestClient in non-follow-redirect mode with Secure=false cookies
        is required for cookie-jar tests. This test uses the same pattern as
        test_csrf.py.
        """
        monkeypatch.setenv("NETMAPPER_COOKIE_SECURE", "false")

        _make_user(test_db, "csrf-welcome-user", role="admin")

        # Cookie-based login.
        login_resp = client.post(
            "/auth/login",
            data={"username": "csrf-welcome-user", "password": "TestPass123!!"},
        )
        assert login_resp.status_code == 200

        # POST WITHOUT X-CSRF-Token -> 403 (or the csrf dependency returns 403).
        resp = client.post("/me/welcome-seen")
        # 401 is returned when the cookie is missing; 403 when cookie is present
        # but CSRF header is absent. Either way, must NOT be 204.
        assert resp.status_code in (401, 403), resp.status_code


# ============================================
# Audit log correctness
# ============================================


@pytest.mark.integration
class TestWelcomeSeenAudit:
    def test_audit_row_written_on_first_post(self, client, test_db):
        _make_user(test_db, "audit-welcome-user")
        token = _login_json(client, "audit-welcome-user")
        headers = _bearer(token)

        resp = client.post("/me/welcome-seen", headers=headers)
        assert resp.status_code == 204

        test_db.expire_all()
        audit = (
            test_db.query(AuditLog)
            .filter(
                AuditLog.action == "user.welcome_seen",
                AuditLog.actor_username == "audit-welcome-user",
            )
            .first()
        )
        assert audit is not None
        assert audit.target_type == "user"
        ctx = audit.context or {}
        assert ctx.get("username") == "audit-welcome-user"
