"""Tests for the first-run bootstrap endpoints.

Covers:
  - GET /auth/bootstrap-status returns needs_bootstrap=True on an empty DB
  - GET /auth/bootstrap-status returns needs_bootstrap=False after any user exists
  - POST /auth/bootstrap creates an admin + sets the login cookies + returns 201
  - POST /auth/bootstrap refuses (409) when a user already exists
  - POST /auth/bootstrap rejects weak passwords with 422
  - POST /auth/bootstrap rejects empty / oversized usernames
  - POST /auth/bootstrap needs the one-time setup code (see
    test_auth_hardening.py for the missing / wrong / concurrent cases)
  - The created user is admin + superuser + active
  - Audit row is written with action == "auth.bootstrap"
"""

from __future__ import annotations

import pytest
from sqlalchemy.orm import Session

from netmapper.auth import rotate_setup_code
from netmapper.database import AuditLog, User
from netmapper.security import hash_password


@pytest.mark.unit
class TestBootstrapStatus:
    def test_needs_bootstrap_true_on_empty_db(self, client):
        """Empty user table -> needs_bootstrap=True."""
        r = client.get("/auth/bootstrap-status")
        assert r.status_code == 200
        assert r.json() == {"needs_bootstrap": True}

    def test_needs_bootstrap_false_after_user_exists(self, client, test_db: Session):
        """A single user in the DB flips needs_bootstrap to False."""
        test_db.add(
            User(
                username="someone",
                hashed_password=hash_password("SomethingStrong-123!"),
                role="viewer",
                is_active=True,
            )
        )
        test_db.commit()
        r = client.get("/auth/bootstrap-status")
        assert r.status_code == 200
        assert r.json() == {"needs_bootstrap": False}

    def test_bootstrap_status_does_not_require_auth(self, client):
        """The status endpoint is unauthenticated by design."""
        r = client.get("/auth/bootstrap-status")
        assert r.status_code == 200


@pytest.mark.unit
class TestBootstrapCreate:
    _STRONG = "Sxb98Q!MzT7v-pP0"

    @pytest.fixture(autouse=True)
    def _setup_code(self, client, test_db: Session):
        """Issue the one-time setup code the backend prints at startup.

        Depends on ``client`` so the code is issued after app startup. Startup
        rotates the code through ``SessionLocal``; on Postgres that is the
        same database as ``test_db``, so a code issued before it is replaced.
        """
        self.code = rotate_setup_code(test_db)

    def _payload(self, username: str = "root", password: str | None = None) -> dict:
        return {
            "username": username,
            "password": password or self._STRONG,
            "setup_code": self.code,
        }

    def test_creates_admin_and_returns_201(self, client, test_db: Session, monkeypatch):
        """Happy path: 201 Created + admin user + login cookies."""
        # Skip the HIBP breach check so the test doesn't need network.
        monkeypatch.setattr(
            "netmapper.security.check_password_breached",
            lambda pw: 0,
            raising=False,
        )
        r = client.post("/auth/bootstrap", json=self._payload())
        assert r.status_code == 201, r.text
        assert "access_token" in r.json()
        assert "access_token" in r.cookies
        assert "csrf_token" in r.cookies

        u = test_db.query(User).filter(User.username == "root").one()
        assert u.role == "admin"
        assert u.is_superuser is True
        assert u.is_active is True

    def test_writes_audit_row(self, client, test_db: Session, monkeypatch):
        """Audit log gets an auth.bootstrap row with first_admin=True."""
        monkeypatch.setattr(
            "netmapper.security.check_password_breached", lambda pw: 0, raising=False
        )
        r = client.post("/auth/bootstrap", json=self._payload())
        assert r.status_code == 201, r.text
        row = test_db.query(AuditLog).filter(AuditLog.action == "auth.bootstrap").one()
        assert row.target_type == "user"
        # context is stored as JSON; may be str or dict depending on dialect
        import json

        ctx = (
            row.context
            if isinstance(row.context, dict)
            else json.loads(row.context or "{}")
        )
        assert ctx["first_admin"] is True

    def test_refuses_when_user_already_exists(
        self, client, test_db: Session, monkeypatch
    ):
        """Bootstrap must 409 as soon as any user exists."""
        monkeypatch.setattr(
            "netmapper.security.check_password_breached", lambda pw: 0, raising=False
        )
        test_db.add(
            User(
                username="pre-existing",
                hashed_password=hash_password("SomethingStrong-123!"),
                role="viewer",
                is_active=True,
            )
        )
        test_db.commit()

        r = client.post("/auth/bootstrap", json=self._payload())
        assert r.status_code == 409, r.text
        assert "Bootstrap already completed" in r.json()["detail"]

    def test_rejects_weak_password(self, client, monkeypatch):
        """Password policy check runs (422 on failure)."""
        monkeypatch.setattr(
            "netmapper.security.check_password_breached", lambda pw: 0, raising=False
        )
        r = client.post(
            "/auth/bootstrap",
            json=self._payload(password="password"),
        )
        assert r.status_code == 422, r.text
        detail = r.json()["detail"]
        assert "violations" in detail

    def test_rejects_empty_username(self, client, monkeypatch):
        monkeypatch.setattr(
            "netmapper.security.check_password_breached", lambda pw: 0, raising=False
        )
        r = client.post("/auth/bootstrap", json=self._payload(username=""))
        assert r.status_code == 422
        assert "Username must not be empty" in r.json()["detail"]

    def test_rejects_oversized_username(self, client, monkeypatch):
        monkeypatch.setattr(
            "netmapper.security.check_password_breached", lambda pw: 0, raising=False
        )
        r = client.post("/auth/bootstrap", json=self._payload(username="a" * 65))
        assert r.status_code == 422
        assert "64 characters" in r.json()["detail"]

    def test_second_bootstrap_after_first_is_conflict(self, client, monkeypatch):
        """Serial bootstraps: the second call must 409 even against the
        same client / same rate-limit window."""
        monkeypatch.setattr(
            "netmapper.security.check_password_breached", lambda pw: 0, raising=False
        )
        r1 = client.post("/auth/bootstrap", json=self._payload())
        assert r1.status_code == 201, r1.text

        r2 = client.post("/auth/bootstrap", json=self._payload(username="second"))
        assert r2.status_code == 409
