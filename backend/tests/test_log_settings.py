"""Tests for GET/PATCH /admin/log-settings.

Covers:
 - GET returns singleton row (auto-created if absent)
 - PATCH updates level and retention_days
 - PATCH with invalid level returns 422
 - PATCH with retention_days=0 returns 422 (ge=1 constraint)
 - Audit log written on successful PATCH
 - Viewer (non-admin) returns 403
 - Unauthenticated returns 401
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
class TestGetLogSettings:
    def test_unauthenticated_returns_401(self, client):
        resp = client.get("/admin/log-settings")
        assert resp.status_code == 401

    def test_viewer_returns_403(self, client, viewer_headers):
        resp = client.get("/admin/log-settings", headers=viewer_headers)
        assert resp.status_code == 403

    def test_admin_returns_defaults(self, client, admin_headers):
        resp = client.get("/admin/log-settings", headers=admin_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["level"] in ("DEBUG", "INFO", "WARNING", "ERROR")
        assert isinstance(data["retention_days"], int)
        assert data["retention_days"] >= 1
        assert "updated_at" in data


@pytest.mark.log_settings
class TestPatchLogSettings:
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

    def test_patch_level_valid(self, client, admin_headers):
        resp = client.patch(
            "/admin/log-settings",
            json={"level": "DEBUG"},
            headers=admin_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["level"] == "DEBUG"

    def test_patch_level_invalid_returns_422(self, client, admin_headers):
        resp = client.patch(
            "/admin/log-settings",
            json={"level": "VERBOSE"},
            headers=admin_headers,
        )
        assert resp.status_code == 422

    def test_patch_retention_days_valid(self, client, admin_headers):
        resp = client.patch(
            "/admin/log-settings",
            json={"retention_days": 90},
            headers=admin_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["retention_days"] == 90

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
        client.patch(
            "/admin/log-settings",
            json={"level": "WARNING"},
            headers=admin_headers,
        )
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "log_settings.update")
            .first()
        )
        assert row is not None
        assert row.target_type == "log_settings"

    def test_patch_partial_only_level(self, client, admin_headers):
        """Patching only level should not reset retention_days."""
        # First set a known retention value
        client.patch(
            "/admin/log-settings",
            json={"retention_days": 45},
            headers=admin_headers,
        )
        # Now patch only the level
        resp = client.patch(
            "/admin/log-settings",
            json={"level": "ERROR"},
            headers=admin_headers,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["level"] == "ERROR"
        assert data["retention_days"] == 45
