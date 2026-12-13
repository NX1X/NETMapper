"""Tests for T21 password policy + change-password endpoint.

Covers:

* The pure ``validate_password_strength`` function: too short / too long /
  common-password / equals-username / acceptable / multi-violation.
* The new ``POST /auth/change-password`` endpoint: 401 on bad old, 422 on
  policy violation (with the documented response body shape), 200 on
  success + clears ``must_change_password``.
* The ``must_change_password`` gate inside ``get_current_user``: a user
  with the flag set gets 403 on any non-allowlisted path, but can still
  hit ``/auth/me`` and ``/auth/change-password``.
"""

from __future__ import annotations

import pytest

from netmapper.security import (
    PASSWORD_MAX_LENGTH,
    _password_min_length,
    password_policy_description,
    validate_password_strength,
)
from netmapper.database import User
from netmapper.auth import _MUST_CHANGE_PASSWORD_ALLOWLIST

# ---------------------------------------------------------------- validator


@pytest.mark.unit
class TestValidatePasswordStrength:
    def test_acceptable_password(self):
        # A 16-char password not in the common list, not equal to username.
        violations = validate_password_strength("ZebraSurfBoard42!", username="admin")
        assert violations == []

    def test_too_short(self):
        violations = validate_password_strength("Short1!")
        assert any("at least" in v for v in violations)

    def test_too_long(self):
        too_long = "a" * (PASSWORD_MAX_LENGTH + 1)
        violations = validate_password_strength(too_long)
        assert any("at most" in v for v in violations)

    def test_common_password(self):
        violations = validate_password_strength("password123")
        assert any("common" in v.lower() for v in violations)

    def test_common_password_case_insensitive(self):
        # The common-list match is lowercase, so "Password123" tripping it
        # exercises the case-insensitive path.
        violations = validate_password_strength("Password123")
        assert any("common" in v.lower() for v in violations)

    def test_equals_username(self):
        violations = validate_password_strength(
            "MyVeryLongPassword99", username="MyVeryLongPassword99"
        )
        assert any("username" in v.lower() for v in violations)

    def test_equals_username_case_insensitive(self):
        violations = validate_password_strength(
            "MyVeryLongPassword99", username="myverylongpassword99"
        )
        assert any("username" in v.lower() for v in violations)

    def test_multi_violation(self):
        # Short AND common. Both should land in the list.
        violations = validate_password_strength("admin")
        assert len(violations) >= 2
        assert any("at least" in v for v in violations)
        assert any("common" in v.lower() for v in violations)

    def test_policy_description_shape(self):
        desc = password_policy_description()
        n = _password_min_length()
        assert str(n) in desc
        assert str(PASSWORD_MAX_LENGTH) in desc


# -------------------------------------------------- /auth/change-password


@pytest.mark.integration
class TestChangePasswordEndpoint:
    """End-to-end through the FastAPI test client."""

    def _make_user(
        self, db, username="testadmin", password="OriginalPass123!", must_change=False
    ) -> User:
        from netmapper.security import hash_password

        u = User(
            username=username,
            hashed_password=hash_password(password),
            role="admin",
            is_active=True,
            is_superuser=True,
            must_change_password=must_change,
        )
        db.add(u)
        db.commit()
        db.refresh(u)
        return u

    def _login(self, client, username, password):
        r = client.post(
            "/auth/login/json",
            json={"username": username, "password": password},
        )
        assert r.status_code == 200, r.text
        return r.json()["access_token"]

    def test_unauthenticated_returns_401(self, client):
        r = client.post(
            "/auth/change-password",
            json={"old_password": "x", "new_password": "y"},
        )
        assert r.status_code == 401

    def test_bad_old_password_returns_401(self, client, test_db):
        self._make_user(test_db, password="OriginalPass123!")
        token = self._login(client, "testadmin", "OriginalPass123!")

        r = client.post(
            "/auth/change-password",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "old_password": "WrongOld!",
                "new_password": "ZebraSurfBoard42!",
            },
        )
        assert r.status_code == 401
        assert "incorrect" in r.json()["detail"].lower()

    def test_short_new_password_returns_422(self, client, test_db):
        self._make_user(test_db, password="OriginalPass123!")
        token = self._login(client, "testadmin", "OriginalPass123!")

        r = client.post(
            "/auth/change-password",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "old_password": "OriginalPass123!",
                "new_password": "Short1!",  # under 12 chars
            },
        )
        assert r.status_code == 422
        body = r.json()
        # The response body wraps the policy detail in `detail` per FastAPI
        # convention; verify the documented shape.
        detail = body["detail"]
        assert "violations" in detail
        assert "policy" in detail
        assert any("at least" in v for v in detail["violations"])

    def test_common_new_password_returns_422(self, client, test_db):
        self._make_user(test_db, password="OriginalPass123!")
        token = self._login(client, "testadmin", "OriginalPass123!")

        r = client.post(
            "/auth/change-password",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "old_password": "OriginalPass123!",
                "new_password": "password123",  # in common list
            },
        )
        assert r.status_code == 422
        body = r.json()
        assert any("common" in v.lower() for v in body["detail"]["violations"])

    def test_success_clears_must_change_password(self, client, test_db):
        user = self._make_user(test_db, password="OriginalPass123!", must_change=True)
        assert user.must_change_password is True
        token = self._login(client, "testadmin", "OriginalPass123!")

        r = client.post(
            "/auth/change-password",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "old_password": "OriginalPass123!",
                "new_password": "ZebraSurfBoard42!",
            },
        )
        assert r.status_code == 200, r.text

        # Re-read from DB to confirm the flag is cleared and the hash changed.
        test_db.refresh(user)
        assert user.must_change_password is False

        # And the new password actually works for login.
        new_token = self._login(client, "testadmin", "ZebraSurfBoard42!")
        assert new_token != token  # different JWT (different iat)


# -------------------------------------------------- must_change_password gate


@pytest.mark.integration
class TestMustChangePasswordGate:
    """The gate inside get_current_user that 403s every non-allowlisted path."""

    def _make_user_force_change(self, db, password="OriginalPass123!"):
        from netmapper.security import hash_password

        u = User(
            username="rotateme",
            hashed_password=hash_password(password),
            role="admin",
            is_active=True,
            is_superuser=True,
            must_change_password=True,
        )
        db.add(u)
        db.commit()
        db.refresh(u)
        return u

    def _login(self, client, username, password):
        r = client.post(
            "/auth/login/json",
            json={"username": username, "password": password},
        )
        assert r.status_code == 200, r.text
        return r.json()["access_token"]

    def test_login_succeeds_even_when_must_change(self, client, test_db):
        self._make_user_force_change(test_db)
        # Login itself is not gated - the gate fires on get_current_user.
        token = self._login(client, "rotateme", "OriginalPass123!")
        assert isinstance(token, str) and token

    def test_auth_me_allowed_when_must_change(self, client, test_db):
        self._make_user_force_change(test_db)
        token = self._login(client, "rotateme", "OriginalPass123!")

        r = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200
        body = r.json()
        assert body["username"] == "rotateme"
        assert body["must_change_password"] is True

    def test_other_endpoint_blocked_when_must_change(self, client, test_db):
        self._make_user_force_change(test_db)
        token = self._login(client, "rotateme", "OriginalPass123!")

        # Pick a known protected endpoint that exists in the router.
        # GET /switches is public (no auth required for reads), so use a
        # mutating endpoint instead.
        r = client.post(
            "/switches",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "name": "n",
                "ip_address": "1.2.3.4",
                "username": "u",
                "password": "p",
            },
        )
        assert r.status_code == 403
        assert "Password change required" in r.json()["detail"]

    def test_allowlist_constants(self):
        """Sanity check that the allowlist contains what the docstring says."""
        assert "/auth/me" in _MUST_CHANGE_PASSWORD_ALLOWLIST
        assert "/auth/change-password" in _MUST_CHANGE_PASSWORD_ALLOWLIST
        assert "/auth/login" in _MUST_CHANGE_PASSWORD_ALLOWLIST
        assert "/auth/login/json" in _MUST_CHANGE_PASSWORD_ALLOWLIST
