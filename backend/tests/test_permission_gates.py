"""
test_permission_gates.py - granular RBAC permission gate tests.

Verifies that every endpoint migrated from require_admin / no-auth to
require_permission(key) enforces the correct access contract:

  * Unauthenticated -> 401
  * Viewer (read-only permissions) -> 200 on read paths, 403 on write paths
  * Operator (OPERATOR_PERMISSIONS legacy fallback) -> 200 on permitted paths,
    403 on paths operator does NOT hold (notifications:manage, schedules:manage,
    alert_rules:write, alerts:write)
  * Admin (is_superuser=True) -> 200 on all paths (short-circuit in
    user_has_permission)

The operator_user and viewer_user fixtures create users with only a string
role (no role_id), so user_has_permission falls through to the legacy static
map in permissions.py.  That is the intended backwards-compat path for
pre-0031 installs.
"""

from __future__ import annotations

import pytest

# ---------------------------------------------------------------------------
# Minimal fixtures shared within this module
# ---------------------------------------------------------------------------


def _make_switch(db, ip="10.0.0.1"):
    """Insert a minimal switch and return it."""
    from netmapper.database import Switch

    sw = Switch(
        name="gw01",
        ip_address=ip,
        username="admin",
        password="testpass",
        device_type="hp_comware",
        port=22,
    )
    db.add(sw)
    db.commit()
    db.refresh(sw)
    return sw


def _make_alert_rule(db, channel_id):
    from netmapper.database import AlertRule

    rule = AlertRule(
        name="Perm Gate Rule",
        alert_type="new_device",
        severity="info",
        is_active=True,
        notification_channel_ids=[channel_id],
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return rule


def _make_channel(db):
    from netmapper.database import NotificationChannel

    ch = NotificationChannel(
        name="Perm Gate Channel",
        type="email",
        is_active=True,
        config={"to": "ops@example.com"},
    )
    db.add(ch)
    db.commit()
    db.refresh(ch)
    return ch


def _make_alert(db, rule_id):
    from netmapper.database import Alert

    alert = Alert(
        alert_rule_id=rule_id,
        alert_type="new_device",
        severity="info",
        title="Perm Gate Alert",
        message="generated for permission gate tests",
        is_acknowledged=False,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


# ---------------------------------------------------------------------------
# Devices
# ---------------------------------------------------------------------------


@pytest.mark.rbac
class TestDevicePermissionGates:
    """devices:read and devices:write permission gates."""

    def test_get_devices_unauthenticated_returns_401(self, client):
        assert client.get("/devices").status_code == 401

    def test_get_devices_viewer_allowed(self, client, viewer_headers):
        """viewer has devices:read -> 200."""
        assert client.get("/devices", headers=viewer_headers).status_code == 200

    def test_get_devices_operator_allowed(self, client, operator_headers):
        """operator has devices:read -> 200."""
        assert client.get("/devices", headers=operator_headers).status_code == 200

    def test_get_devices_admin_allowed(self, client, auth_headers):
        """admin short-circuits all permission checks -> 200."""
        assert client.get("/devices", headers=auth_headers).status_code == 200

    def test_get_device_by_id_unauthenticated_returns_401(self, client):
        assert client.get("/devices/9999").status_code == 401

    def test_get_device_by_id_viewer_allowed(self, client, viewer_headers):
        assert client.get("/devices/9999", headers=viewer_headers).status_code == 404

    def test_delete_device_unauthenticated_returns_401(self, client):
        assert client.delete("/devices/9999").status_code == 401

    def test_delete_device_viewer_forbidden(self, client, viewer_headers):
        """viewer lacks devices:write -> 403."""
        assert client.delete("/devices/9999", headers=viewer_headers).status_code == 403

    def test_delete_device_operator_allowed(self, client, operator_headers, test_db):
        """operator has devices:write -> 404 (resource not found, not 403)."""
        assert (
            client.delete("/devices/9999", headers=operator_headers).status_code == 404
        )


# ---------------------------------------------------------------------------
# Switches
# ---------------------------------------------------------------------------


@pytest.mark.rbac
class TestSwitchPermissionGates:
    """switches:read and switches:write permission gates."""

    def test_get_switches_unauthenticated_returns_401(self, client):
        assert client.get("/switches").status_code == 401

    def test_get_switches_viewer_allowed(self, client, viewer_headers):
        """viewer has switches:read -> 200."""
        assert client.get("/switches", headers=viewer_headers).status_code == 200

    def test_get_switches_operator_allowed(self, client, operator_headers):
        """operator has switches:read -> 200."""
        assert client.get("/switches", headers=operator_headers).status_code == 200

    def test_get_switches_admin_allowed(self, client, auth_headers):
        assert client.get("/switches", headers=auth_headers).status_code == 200

    def test_post_switch_unauthenticated_returns_401(self, client):
        assert client.post("/switches", json={}).status_code == 401

    def test_post_switch_viewer_forbidden(self, client, viewer_headers):
        """viewer lacks switches:write -> 403."""
        assert (
            client.post(
                "/switches",
                json={
                    "name": "sw",
                    "ip_address": "1.2.3.4",
                    "username": "u",
                    "password": "p",
                    "device_type": "hp_comware",
                },
                headers=viewer_headers,
            ).status_code
            == 403
        )

    def test_post_switch_operator_allowed(self, client, operator_headers):
        """operator has switches:write -> creates switch (200)."""
        resp = client.post(
            "/switches",
            json={
                "name": "op-switch",
                "ip_address": "10.10.10.10",
                "username": "admin",
                "password": "secret",
                "device_type": "hp_comware",
                "port": 22,
            },
            headers=operator_headers,
        )
        assert resp.status_code == 200

    def test_delete_switch_unauthenticated_returns_401(self, client):
        assert client.delete("/switches/9999").status_code == 401

    def test_delete_switch_viewer_forbidden(self, client, viewer_headers):
        assert (
            client.delete("/switches/9999", headers=viewer_headers).status_code == 403
        )

    def test_delete_switch_operator_allowed(self, client, operator_headers, test_db):
        """operator has switches:write -> 404 (not 403)."""
        assert (
            client.delete("/switches/9999", headers=operator_headers).status_code == 404
        )


# ---------------------------------------------------------------------------
# Scan trigger
# ---------------------------------------------------------------------------


@pytest.mark.rbac
class TestScanPermissionGates:
    """scan:trigger permission gate."""

    def test_post_scan_unauthenticated_returns_401(self, client):
        assert client.post("/scan", json={}).status_code == 401

    def test_post_scan_viewer_forbidden(self, client, viewer_headers):
        """viewer lacks scan:trigger -> 403."""
        assert client.post("/scan", json={}, headers=viewer_headers).status_code == 403

    def test_post_scan_operator_allowed(self, client, operator_headers, test_db):
        """operator has scan:trigger -> 422 (no switches exist = validation or 409/202, not 403)."""
        resp = client.post("/scan", json={}, headers=operator_headers)
        # No switches -> may return 422 or 400 or 409, but NOT 401/403.
        assert resp.status_code not in (401, 403)


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------


@pytest.mark.rbac
class TestAlertPermissionGates:
    """alerts:read, alerts:acknowledge, alerts:write permission gates."""

    def test_get_alerts_unauthenticated_returns_401(self, client):
        assert client.get("/alerts").status_code == 401

    def test_get_alerts_viewer_allowed(self, client, viewer_headers):
        """viewer has alerts:read -> 200."""
        assert client.get("/alerts", headers=viewer_headers).status_code == 200

    def test_get_alerts_operator_allowed(self, client, operator_headers):
        """operator has alerts:read -> 200."""
        assert client.get("/alerts", headers=operator_headers).status_code == 200

    def test_acknowledge_alert_unauthenticated_returns_401(self, client):
        assert client.post("/alerts/9999/acknowledge").status_code == 401

    def test_acknowledge_alert_viewer_forbidden(self, client, viewer_headers):
        """viewer lacks alerts:acknowledge -> 403."""
        assert (
            client.post("/alerts/9999/acknowledge", headers=viewer_headers).status_code
            == 403
        )

    def test_acknowledge_alert_operator_allowed(
        self, client, operator_headers, test_db
    ):
        """operator has alerts:acknowledge -> 404 (not 403)."""
        assert (
            client.post(
                "/alerts/9999/acknowledge", headers=operator_headers
            ).status_code
            == 404
        )

    def test_delete_alert_unauthenticated_returns_401(self, client):
        assert client.delete("/alerts/9999").status_code == 401

    def test_delete_alert_viewer_forbidden(self, client, viewer_headers):
        """viewer lacks alerts:write -> 403."""
        assert client.delete("/alerts/9999", headers=viewer_headers).status_code == 403

    def test_delete_alert_operator_forbidden(self, client, operator_headers):
        """operator lacks alerts:write -> 403."""
        assert (
            client.delete("/alerts/9999", headers=operator_headers).status_code == 403
        )

    def test_delete_alert_admin_allowed(self, client, auth_headers, test_db):
        """admin short-circuit -> 404 (not 403)."""
        assert client.delete("/alerts/9999", headers=auth_headers).status_code == 404


# ---------------------------------------------------------------------------
# Notification channels
# ---------------------------------------------------------------------------


@pytest.mark.rbac
class TestNotificationChannelPermissionGates:
    """notifications:read and notifications:manage permission gates."""

    def test_get_channels_unauthenticated_returns_401(self, client):
        assert client.get("/notification-channels").status_code == 401

    def test_get_channels_viewer_allowed(self, client, viewer_headers):
        """viewer has notifications:read -> 200."""
        assert (
            client.get("/notification-channels", headers=viewer_headers).status_code
            == 200
        )

    def test_get_channels_operator_allowed(self, client, operator_headers):
        """operator has notifications:read -> 200."""
        assert (
            client.get("/notification-channels", headers=operator_headers).status_code
            == 200
        )

    def test_post_channel_unauthenticated_returns_401(self, client):
        assert client.post("/notification-channels", json={}).status_code == 401

    def test_post_channel_viewer_forbidden(self, client, viewer_headers):
        """viewer lacks notifications:manage -> 403."""
        assert (
            client.post(
                "/notification-channels",
                json={"name": "x", "type": "email", "config": {}},
                headers=viewer_headers,
            ).status_code
            == 403
        )

    def test_post_channel_operator_forbidden(self, client, operator_headers):
        """operator lacks notifications:manage -> 403."""
        assert (
            client.post(
                "/notification-channels",
                json={"name": "x", "type": "email", "config": {}},
                headers=operator_headers,
            ).status_code
            == 403
        )

    def test_delete_channel_viewer_forbidden(self, client, viewer_headers):
        assert (
            client.delete(
                "/notification-channels/9999", headers=viewer_headers
            ).status_code
            == 403
        )

    def test_delete_channel_operator_forbidden(self, client, operator_headers):
        assert (
            client.delete(
                "/notification-channels/9999", headers=operator_headers
            ).status_code
            == 403
        )

    def test_delete_channel_admin_allowed(self, client, auth_headers):
        """admin short-circuit -> 404 (not 403)."""
        assert (
            client.delete(
                "/notification-channels/9999", headers=auth_headers
            ).status_code
            == 404
        )


# ---------------------------------------------------------------------------
# Alert rules
# ---------------------------------------------------------------------------


@pytest.mark.rbac
class TestAlertRulePermissionGates:
    """alert_rules:read and alert_rules:write permission gates."""

    def test_get_alert_rules_unauthenticated_returns_401(self, client):
        assert client.get("/alert-rules").status_code == 401

    def test_get_alert_rules_viewer_allowed(self, client, viewer_headers):
        """viewer has alert_rules:read -> 200."""
        assert client.get("/alert-rules", headers=viewer_headers).status_code == 200

    def test_get_alert_rules_operator_allowed(self, client, operator_headers):
        """operator has alert_rules:read -> 200."""
        assert client.get("/alert-rules", headers=operator_headers).status_code == 200

    def test_post_alert_rule_unauthenticated_returns_401(self, client):
        assert client.post("/alert-rules", json={}).status_code == 401

    def test_post_alert_rule_viewer_forbidden(self, client, viewer_headers):
        """viewer lacks alert_rules:write -> 403."""
        assert (
            client.post("/alert-rules", json={}, headers=viewer_headers).status_code
            == 403
        )

    def test_post_alert_rule_operator_forbidden(self, client, operator_headers):
        """operator lacks alert_rules:write -> 403."""
        assert (
            client.post("/alert-rules", json={}, headers=operator_headers).status_code
            == 403
        )

    def test_delete_alert_rule_viewer_forbidden(self, client, viewer_headers):
        assert (
            client.delete("/alert-rules/9999", headers=viewer_headers).status_code
            == 403
        )

    def test_delete_alert_rule_operator_forbidden(self, client, operator_headers):
        assert (
            client.delete("/alert-rules/9999", headers=operator_headers).status_code
            == 403
        )

    def test_delete_alert_rule_admin_allowed(self, client, auth_headers):
        """admin short-circuit -> 404 (not 403)."""
        assert (
            client.delete("/alert-rules/9999", headers=auth_headers).status_code == 404
        )


# ---------------------------------------------------------------------------
# Scan schedules
# ---------------------------------------------------------------------------


@pytest.mark.rbac
class TestScanSchedulePermissionGates:
    """schedules:read and schedules:manage permission gates."""

    def test_get_schedules_unauthenticated_returns_401(self, client):
        assert client.get("/scan-schedules").status_code == 401

    def test_get_schedules_viewer_allowed(self, client, viewer_headers):
        """viewer has schedules:read -> 200."""
        assert client.get("/scan-schedules", headers=viewer_headers).status_code == 200

    def test_get_schedules_operator_allowed(self, client, operator_headers):
        """operator has schedules:read -> 200."""
        assert (
            client.get("/scan-schedules", headers=operator_headers).status_code == 200
        )

    def test_post_schedule_unauthenticated_returns_401(self, client):
        assert client.post("/scan-schedules", json={}).status_code == 401

    def test_post_schedule_viewer_forbidden(self, client, viewer_headers, test_db):
        """viewer lacks schedules:manage -> 403."""
        sw = _make_switch(test_db)
        assert (
            client.post(
                "/scan-schedules",
                json={"switch_id": sw.id, "interval_seconds": 300},
                headers=viewer_headers,
            ).status_code
            == 403
        )

    def test_post_schedule_operator_forbidden(self, client, operator_headers, test_db):
        """operator lacks schedules:manage -> 403."""
        sw = _make_switch(test_db)
        assert (
            client.post(
                "/scan-schedules",
                json={"switch_id": sw.id, "interval_seconds": 300},
                headers=operator_headers,
            ).status_code
            == 403
        )

    def test_post_schedule_admin_allowed(self, client, auth_headers, test_db):
        """admin short-circuit -> 200 (schedule created)."""
        sw = _make_switch(test_db)
        resp = client.post(
            "/scan-schedules",
            json={"switch_id": sw.id, "interval_seconds": 300},
            headers=auth_headers,
        )
        assert resp.status_code == 200

    def test_delete_schedule_viewer_forbidden(self, client, viewer_headers):
        assert (
            client.delete("/scan-schedules/9999", headers=viewer_headers).status_code
            == 403
        )

    def test_delete_schedule_operator_forbidden(self, client, operator_headers):
        assert (
            client.delete("/scan-schedules/9999", headers=operator_headers).status_code
            == 403
        )


# ---------------------------------------------------------------------------
# GET /auth/me lists the role's permissions (the SPA hides Tools without
# tools:run)
# ---------------------------------------------------------------------------


class TestMePermissions:
    def test_viewer_has_no_tools_run(self, client, viewer_headers):
        perms = client.get("/auth/me", headers=viewer_headers).json()["permissions"]
        assert "devices:read" in perms
        assert "tools:run" not in perms

    def test_operator_has_tools_run(self, client, operator_headers):
        perms = client.get("/auth/me", headers=operator_headers).json()["permissions"]
        assert "tools:run" in perms
        assert "users:manage" not in perms

    def test_admin_has_every_permission(self, client, auth_headers):
        from netmapper.permissions import ALL_PERMISSION_KEYS

        perms = client.get("/auth/me", headers=auth_headers).json()["permissions"]
        assert perms == ALL_PERMISSION_KEYS
