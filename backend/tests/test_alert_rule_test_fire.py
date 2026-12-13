"""Tests for POST /alert-rules/{id}/test and PATCH /alert-rules/{id}."""

import pytest
from unittest.mock import AsyncMock, patch

from netmapper.database import AlertRule, AuditLog, NotificationChannel

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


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


@pytest.fixture
def channel(test_db):
    ch = NotificationChannel(
        name="Webhook Test",
        type="webhook",
        is_active=True,
        config={"url": "http://example.com/hook"},
    )
    test_db.add(ch)
    test_db.commit()
    test_db.refresh(ch)
    return ch


@pytest.fixture
def rule_with_channel(test_db, channel):
    r = AlertRule(
        name="Test Rule",
        alert_type="new_device",
        severity="info",
        is_active=True,
        notification_channel_ids=[channel.id],
    )
    test_db.add(r)
    test_db.commit()
    test_db.refresh(r)
    return r


@pytest.fixture
def rule_no_channels(test_db):
    r = AlertRule(
        name="Empty Rule",
        alert_type="device_offline",
        severity="warning",
        is_active=True,
        notification_channel_ids=[],
    )
    test_db.add(r)
    test_db.commit()
    test_db.refresh(r)
    return r


# ---------------------------------------------------------------------------
# POST /alert-rules/{id}/test
# ---------------------------------------------------------------------------


@pytest.mark.alerting
class TestAlertRuleTestFire:
    def test_unauthenticated_returns_401(self, client, rule_with_channel):
        resp = client.post(f"/alert-rules/{rule_with_channel.id}/test")
        assert resp.status_code == 401

    def test_rule_not_found_returns_404(self, client, admin_headers):
        resp = client.post("/alert-rules/999999/test", headers=admin_headers)
        assert resp.status_code == 404

    def test_rule_no_channels_returns_422(
        self, client, admin_headers, rule_no_channels
    ):
        resp = client.post(
            f"/alert-rules/{rule_no_channels.id}/test", headers=admin_headers
        )
        assert resp.status_code == 422
        assert "no notification channels" in resp.json()["detail"].lower()

    def test_fires_returns_fired_and_channels(
        self, client, admin_headers, rule_with_channel, channel, test_db
    ):
        with patch(
            "netmapper.notifications.NotificationService.send_notification",
            new_callable=AsyncMock,
            return_value=True,
        ):
            resp = client.post(
                f"/alert-rules/{rule_with_channel.id}/test", headers=admin_headers
            )
        assert resp.status_code == 200
        data = resp.json()
        assert data["fired"] is True
        assert len(data["channels"]) == 1
        assert data["channels"][0]["id"] == channel.id
        assert data["channels"][0]["name"] == channel.name
        assert data["channels"][0]["delivery_status"] == "delivered"

    def test_delivery_failed_reflects_in_response(
        self, client, admin_headers, rule_with_channel, test_db
    ):
        with patch(
            "netmapper.notifications.NotificationService.send_notification",
            new_callable=AsyncMock,
            return_value=False,
        ):
            resp = client.post(
                f"/alert-rules/{rule_with_channel.id}/test", headers=admin_headers
            )
        assert resp.status_code == 200
        data = resp.json()
        assert data["fired"] is False
        assert data["channels"][0]["delivery_status"] == "failed"

    def test_audit_log_written(self, client, admin_headers, rule_with_channel, test_db):
        with patch(
            "netmapper.notifications.NotificationService.send_notification",
            new_callable=AsyncMock,
            return_value=True,
        ):
            client.post(
                f"/alert-rules/{rule_with_channel.id}/test", headers=admin_headers
            )
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "alert_rule.test_fire")
            .first()
        )
        assert row is not None
        assert row.target_type == "alert_rule"

    def test_viewer_can_test_fire(
        self, client, viewer_headers, rule_with_channel, test_db
    ):
        """Any authenticated user can test-fire (same as test-channel endpoint)."""
        with patch(
            "netmapper.notifications.NotificationService.send_notification",
            new_callable=AsyncMock,
            return_value=True,
        ):
            resp = client.post(
                f"/alert-rules/{rule_with_channel.id}/test", headers=viewer_headers
            )
        assert resp.status_code == 200


# ---------------------------------------------------------------------------
# PATCH /alert-rules/{id}
# ---------------------------------------------------------------------------


@pytest.mark.alerting
class TestAlertRulePatch:
    def test_unauthenticated_returns_401(self, client, rule_with_channel):
        resp = client.patch(f"/alert-rules/{rule_with_channel.id}", json={})
        assert resp.status_code == 401

    def test_viewer_returns_403(self, client, viewer_headers, rule_with_channel):
        resp = client.patch(
            f"/alert-rules/{rule_with_channel.id}",
            json={"name": "changed"},
            headers=viewer_headers,
        )
        assert resp.status_code == 403

    def test_not_found_returns_404(self, client, admin_headers):
        resp = client.patch(
            "/alert-rules/999999",
            json={"name": "x"},
            headers=admin_headers,
        )
        assert resp.status_code == 404

    def test_patch_name(self, client, admin_headers, rule_with_channel):
        resp = client.patch(
            f"/alert-rules/{rule_with_channel.id}",
            json={"name": "Updated Rule"},
            headers=admin_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["name"] == "Updated Rule"

    def test_patch_severity_valid(self, client, admin_headers, rule_with_channel):
        resp = client.patch(
            f"/alert-rules/{rule_with_channel.id}",
            json={"severity": "critical"},
            headers=admin_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["severity"] == "critical"

    def test_patch_severity_invalid_returns_422(
        self, client, admin_headers, rule_with_channel
    ):
        resp = client.patch(
            f"/alert-rules/{rule_with_channel.id}",
            json={"severity": "super-critical"},
            headers=admin_headers,
        )
        assert resp.status_code == 422

    def test_patch_throttle_valid(self, client, admin_headers, rule_with_channel):
        resp = client.patch(
            f"/alert-rules/{rule_with_channel.id}",
            json={"throttle_per_minute": 5},
            headers=admin_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["throttle_per_minute"] == 5

    def test_patch_throttle_zero_returns_422(
        self, client, admin_headers, rule_with_channel
    ):
        resp = client.patch(
            f"/alert-rules/{rule_with_channel.id}",
            json={"throttle_per_minute": 0},
            headers=admin_headers,
        )
        assert resp.status_code == 422

    def test_patch_writes_audit_log(
        self, client, admin_headers, rule_with_channel, test_db
    ):
        client.patch(
            f"/alert-rules/{rule_with_channel.id}",
            json={"is_active": False},
            headers=admin_headers,
        )
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "alert_rule.patch")
            .first()
        )
        assert row is not None
