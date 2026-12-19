"""Tests for user profile endpoints.

Covers:
  - GET /me/profile returns the calling user's profile fields
  - PUT /me/profile updates fields, writes audit row, requires CSRF
  - PUT /me/profile validates length + URL scheme + phone charset
  - Admin CRUD (POST + PATCH /admin/users) round-trips the 5 new fields
"""

from __future__ import annotations

import pytest

from netmapper.database import AuditLog, User
from tests._session import as_cookie_session


@pytest.fixture
def _csrf_hdrs(client, auth_headers):
    csrf_cookie = client.cookies.get("csrf_token")
    if csrf_cookie:
        return {**auth_headers, "X-CSRF-Token": csrf_cookie}
    return auth_headers


@pytest.fixture
def _viewer_csrf_hdrs(client, viewer_headers):
    csrf_cookie = client.cookies.get("csrf_token")
    if csrf_cookie:
        return {**viewer_headers, "X-CSRF-Token": csrf_cookie}
    return viewer_headers


@pytest.mark.integration
class TestGetMyProfile:
    def test_returns_defaults_for_fresh_user(self, client, _csrf_hdrs):
        resp = client.get("/me/profile", headers=_csrf_hdrs)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["username"] == "test-admin"
        # All profile fields default to None for a fresh user.
        for f in ("first_name", "last_name", "avatar_url", "job_title", "phone"):
            assert body[f] is None

    def test_requires_auth(self, client):
        resp = client.get("/me/profile")
        assert resp.status_code in (401, 403)


@pytest.mark.integration
class TestUpdateMyProfile:
    def test_updates_all_fields(self, client, test_db, _csrf_hdrs):
        payload = {
            "first_name": "Jane",
            "last_name": "Doe",
            "avatar_url": "https://example.com/jane.png",
            "job_title": "Network Engineer",
            "phone": "+1-555-0123",
        }
        resp = client.put("/me/profile", json=payload, headers=_csrf_hdrs)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        for k, v in payload.items():
            assert body[k] == v

        # Persisted.
        u = test_db.query(User).filter(User.username == "test-admin").first()
        assert u.first_name == "Jane"
        assert u.job_title == "Network Engineer"

        # Audit row written.
        audit = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "user.profile_updated")
            .first()
        )
        assert audit is not None
        assert audit.context is not None
        assert set(audit.context["fields"]) == set(payload.keys())

    def test_partial_update_only_touches_provided_fields(
        self, client, test_db, _csrf_hdrs
    ):
        # Seed one field.
        client.put(
            "/me/profile",
            json={"first_name": "Jane", "last_name": "Doe"},
            headers=_csrf_hdrs,
        )
        # Now update only last_name.
        resp = client.put(
            "/me/profile", json={"last_name": "Smith"}, headers=_csrf_hdrs
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["first_name"] == "Jane"  # untouched
        assert body["last_name"] == "Smith"

    def test_empty_string_clears_field(self, client, _csrf_hdrs):
        client.put("/me/profile", json={"job_title": "SRE"}, headers=_csrf_hdrs)
        resp = client.put("/me/profile", json={"job_title": ""}, headers=_csrf_hdrs)
        assert resp.status_code == 200
        assert resp.json()["job_title"] is None

    def test_rejects_avatar_url_without_scheme(self, client, _csrf_hdrs):
        resp = client.put(
            "/me/profile",
            json={"avatar_url": "example.com/x.png"},
            headers=_csrf_hdrs,
        )
        assert resp.status_code == 422

    def test_rejects_overlong_first_name(self, client, _csrf_hdrs):
        resp = client.put(
            "/me/profile", json={"first_name": "x" * 65}, headers=_csrf_hdrs
        )
        assert resp.status_code == 422

    def test_rejects_phone_with_letters(self, client, _csrf_hdrs):
        resp = client.put("/me/profile", json={"phone": "555-CALL"}, headers=_csrf_hdrs)
        assert resp.status_code == 422

    def test_rejects_bad_email(self, client, _csrf_hdrs):
        resp = client.put(
            "/me/profile", json={"email": "not-an-email"}, headers=_csrf_hdrs
        )
        assert resp.status_code == 422

    def test_requires_auth(self, client):
        resp = client.put("/me/profile", json={"first_name": "X"})
        assert resp.status_code in (401, 403)

    def test_no_change_produces_no_audit_row(self, client, test_db, _csrf_hdrs):
        # No fields sent -> no changes -> no audit row.
        before = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "user.profile_updated")
            .count()
        )
        resp = client.put("/me/profile", json={}, headers=_csrf_hdrs)
        assert resp.status_code == 200
        after = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "user.profile_updated")
            .count()
        )
        assert after == before


@pytest.mark.integration
class TestAdminUserCRUDProfileFields:
    def test_create_user_persists_profile_fields(self, client, _csrf_hdrs, test_db):
        payload = {
            "username": "new-profile-user",
            "password": "AVeryStrongPa55word!",
            "email": "new@example.com",
            "role": "viewer",
            "first_name": "New",
            "last_name": "User",
            "job_title": "Analyst",
            "phone": "+1-555-9999",
        }
        resp = client.post(
            "/admin/users", json=payload, headers=as_cookie_session(_csrf_hdrs)
        )
        assert resp.status_code == 201, resp.text
        body = resp.json()
        assert body["first_name"] == "New"
        assert body["job_title"] == "Analyst"

        u = test_db.query(User).filter(User.username == "new-profile-user").first()
        assert u.first_name == "New"
        assert u.phone == "+1-555-9999"

    def test_patch_updates_profile_fields(self, client, _csrf_hdrs, viewer_user):
        resp = client.patch(
            f"/admin/users/{viewer_user.id}",
            json={"first_name": "Patched", "job_title": "Manager"},
            headers=as_cookie_session(_csrf_hdrs),
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["first_name"] == "Patched"
        assert body["job_title"] == "Manager"

    def test_admin_response_exposes_profile_fields(self, client, _csrf_hdrs):
        resp = client.get("/admin/users", headers=_csrf_hdrs)
        assert resp.status_code == 200, resp.text
        rows = resp.json()
        assert len(rows) >= 1
        for f in ("first_name", "last_name", "avatar_url", "job_title", "phone"):
            assert f in rows[0]


# =============================================================================
# Profile wishlist columns (migration 0046)
# =============================================================================


@pytest.mark.integration
class TestProfileWishlistFields:
    def test_get_returns_wishlist_fields(self, client, _csrf_hdrs):
        resp = client.get("/me/profile", headers=_csrf_hdrs)
        assert resp.status_code == 200
        body = resp.json()
        for f in (
            "department",
            "team",
            "location",
            "employee_id",
            "timezone",
            "locale",
            "theme",
            "display_name",
        ):
            assert f in body

    def test_display_name_defaults_to_username(self, client, _csrf_hdrs):
        resp = client.get("/me/profile", headers=_csrf_hdrs)
        assert resp.json()["display_name"] == "test-admin"

    def test_display_name_computed_from_first_last(self, client, _csrf_hdrs):
        client.put(
            "/me/profile",
            json={"first_name": "Ada", "last_name": "Lovelace"},
            headers=_csrf_hdrs,
        )
        resp = client.get("/me/profile", headers=_csrf_hdrs)
        assert resp.json()["display_name"] == "Ada Lovelace"

    def test_update_wishlist_fields(self, client, test_db, _csrf_hdrs):
        payload = {
            "department": "Network Ops",
            "team": "Core",
            "location": "London",
            "employee_id": "EMP-42",
            "timezone": "Europe/London",
            "locale": "en-GB",
            "theme": "dark",
        }
        resp = client.put("/me/profile", json=payload, headers=_csrf_hdrs)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        for k, v in payload.items():
            assert body[k] == v

        u = test_db.query(User).filter(User.username == "test-admin").first()
        assert u.department == "Network Ops"
        assert u.timezone == "Europe/London"
        assert u.locale == "en-GB"
        assert u.theme == "dark"

    def test_rejects_bad_timezone(self, client, _csrf_hdrs):
        resp = client.put(
            "/me/profile", json={"timezone": "Not/A/Real/Zone"}, headers=_csrf_hdrs
        )
        assert resp.status_code == 422

    def test_rejects_bad_locale(self, client, _csrf_hdrs):
        resp = client.put(
            "/me/profile", json={"locale": "gibberish123"}, headers=_csrf_hdrs
        )
        assert resp.status_code == 422

    def test_rejects_bad_theme(self, client, _csrf_hdrs):
        resp = client.put(
            "/me/profile", json={"theme": "solarized"}, headers=_csrf_hdrs
        )
        assert resp.status_code == 422

    def test_theme_case_insensitive(self, client, _csrf_hdrs):
        resp = client.put("/me/profile", json={"theme": "DARK"}, headers=_csrf_hdrs)
        assert resp.status_code == 200
        assert resp.json()["theme"] == "dark"

    def test_empty_string_clears_wishlist_field(self, client, _csrf_hdrs):
        client.put("/me/profile", json={"department": "Ops"}, headers=_csrf_hdrs)
        resp = client.put("/me/profile", json={"department": ""}, headers=_csrf_hdrs)
        assert resp.status_code == 200
        assert resp.json()["department"] is None

    def test_rejects_overlong_employee_id(self, client, _csrf_hdrs):
        resp = client.put(
            "/me/profile", json={"employee_id": "x" * 65}, headers=_csrf_hdrs
        )
        assert resp.status_code == 422
