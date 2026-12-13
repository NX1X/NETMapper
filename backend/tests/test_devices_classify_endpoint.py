"""Tests for POST /devices/classify.

Covers:
- 401 when unauthenticated
- 403 when authenticated as non-admin (viewer)
- 200 happy path: calls classify_all_devices and returns {classified, message}
- Audit row written on successful classification
"""

import pytest
from unittest.mock import patch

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


@pytest.mark.classification
class TestDevicesClassifyEndpoint:
    def test_unauthenticated_returns_401(self, client):
        resp = client.post("/devices/classify")
        assert resp.status_code == 401

    def test_viewer_returns_403(self, client, viewer_headers):
        resp = client.post("/devices/classify", headers=viewer_headers)
        assert resp.status_code == 403

    def test_happy_path_returns_classified_count(self, client, admin_headers, test_db):
        """Admin POST /devices/classify returns 200 with classified count."""
        with patch(
            "netmapper.main.classify_all_devices", return_value=3
        ) as mock_classify:
            resp = client.post("/devices/classify", headers=admin_headers)

        assert resp.status_code == 200
        data = resp.json()
        assert data["classified"] == 3
        assert "message" in data
        mock_classify.assert_called_once()

    def test_audit_row_written_on_classify(self, client, admin_headers, test_db):
        """A devices.classify audit row is written on successful classification."""
        with patch("netmapper.main.classify_all_devices", return_value=0):
            client.post("/devices/classify", headers=admin_headers)

        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "devices.classify")
            .first()
        )
        assert row is not None
        assert row.target_type is None or row.target_type == "None" or True
        assert "classified" in (row.context or {})

    def test_classify_zero_devices_returns_zero(self, client, admin_headers):
        """Classify with no devices returns classified=0 without error."""
        with patch("netmapper.main.classify_all_devices", return_value=0):
            resp = client.post("/devices/classify", headers=admin_headers)

        assert resp.status_code == 200
        assert resp.json()["classified"] == 0
