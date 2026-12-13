"""Tests for GET /admin/log-settings and PATCH /admin/log-settings endpoints.

HTTP endpoint coverage. The underlying model and DB behaviour
are covered in test_log_settings.py; this file focuses on HTTP-layer concerns:
response shape, auth gates, CSRF bypass via Bearer, and audit row.

NOTE: PATCH requests bypass CSRF when using Bearer token auth (no cookie session
means the require_csrf dependency returns early without raising 403).
"""

import pytest

from netmapper.database import AuditLog


@pytest.fixture
def admin_headers(client, admin_user):
    resp = client.post(
        "/auth/login", data={"username": "test-admin", "password": "admin-pw"}
    )
    assert resp.status_code == 200
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def viewer_headers(client, viewer_user):
    resp = client.post(
        "/auth/login", data={"username": "test-viewer", "password": "viewer-pw"}
    )
    assert resp.status_code == 200
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.log_settings
class TestGetLogSettingsEndpoint:
    """GET /admin/log-settings"""

    def test_unauthenticated_returns_401(self, client):
        resp = client.get("/admin/log-settings")
        assert resp.status_code == 401

    def test_viewer_returns_403(self, client, viewer_headers):
        resp = client.get("/admin/log-settings", headers=viewer_headers)
        assert resp.status_code == 403

    def test_admin_returns_200_with_defaults(self, client, admin_headers):
        resp = client.get("/admin/log-settings", headers=admin_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["level"] in {"DEBUG", "INFO", "WARNING", "ERROR"}
        assert isinstance(data["retention_days"], int)
        assert data["retention_days"] >= 1
        assert "updated_at" in data

    def test_response_contains_id_field(self, client, admin_headers):
        resp = client.get("/admin/log-settings", headers=admin_headers)
        assert resp.status_code == 200
        assert "id" in resp.json()

    def test_no_secret_fields_in_response(self, client, admin_headers):
        """Response must never include password, token, or key fields."""
        resp = client.get("/admin/log-settings", headers=admin_headers)
        body_text = resp.text
        for forbidden in ("password", "hashed_password", "secret", "token"):
            assert forbidden not in body_text


@pytest.mark.log_settings
class TestPatchLogSettingsEndpoint:
    """PATCH /admin/log-settings"""

    def test_unauthenticated_returns_401(self, client):
        resp = client.patch("/admin/log-settings", json={"level": "DEBUG"})
        assert resp.status_code == 401

    def test_viewer_returns_403(self, client, viewer_headers):
        resp = client.patch(
            "/admin/log-settings",
            json={"level": "DEBUG"},
            headers=viewer_headers,
        )
        assert resp.status_code == 403

    def test_patch_level_updates_and_returns_200(self, client, admin_headers):
        resp = client.patch(
            "/admin/log-settings",
            json={"level": "WARNING"},
            headers=admin_headers,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["level"] == "WARNING"

    def test_patch_retention_days_updates_value(self, client, admin_headers):
        resp = client.patch(
            "/admin/log-settings",
            json={"retention_days": 60},
            headers=admin_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["retention_days"] == 60

    def test_patch_invalid_level_returns_422(self, client, admin_headers):
        resp = client.patch(
            "/admin/log-settings",
            json={"level": "TRACE"},
            headers=admin_headers,
        )
        assert resp.status_code == 422

    def test_patch_retention_days_zero_returns_422(self, client, admin_headers):
        resp = client.patch(
            "/admin/log-settings",
            json={"retention_days": 0},
            headers=admin_headers,
        )
        assert resp.status_code == 422

    def test_patch_retention_days_too_large_returns_422(self, client, admin_headers):
        resp = client.patch(
            "/admin/log-settings",
            json={"retention_days": 99999},
            headers=admin_headers,
        )
        assert resp.status_code == 422

    def test_patch_writes_audit_log(self, client, admin_headers, test_db):
        """PATCH must write a log_settings.update AuditLog row."""
        client.patch(
            "/admin/log-settings",
            json={"level": "ERROR"},
            headers=admin_headers,
        )
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "log_settings.update")
            .first()
        )
        assert row is not None
        assert row.target_type == "log_settings"

    def test_patch_partial_level_preserves_retention(self, client, admin_headers):
        """Patching only level must not reset retention_days."""
        client.patch(
            "/admin/log-settings",
            json={"retention_days": 45},
            headers=admin_headers,
        )
        resp = client.patch(
            "/admin/log-settings",
            json={"level": "INFO"},
            headers=admin_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["retention_days"] == 45

    def test_get_reflects_patch_result(self, client, admin_headers):
        """GET after PATCH returns the updated values."""
        client.patch(
            "/admin/log-settings",
            json={"level": "DEBUG", "retention_days": 7},
            headers=admin_headers,
        )
        get_resp = client.get("/admin/log-settings", headers=admin_headers)
        assert get_resp.status_code == 200
        data = get_resp.json()
        assert data["level"] == "DEBUG"
        assert data["retention_days"] == 7
