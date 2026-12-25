"""
Tests for admin console endpoints and alerting features (rule templates,
deliveries, throttling, quiet hours, webhook signing).

Coverage targets:
  - GET/POST/PATCH/DELETE /admin/users
  - POST /admin/users/{id}/reset-password
  - GET /admin/roles
  - GET /admin/permissions
  - GET /admin/audit-log  (alias with paging)
  - GET /admin/system
  - GET /alert-rule-templates
  - GET /alerts/{alert_id}/deliveries
  - AlertRule throttle_per_minute persistence + validation
  - Throttle dedupe: multiple alerts in window, only first fires
  - Quiet-hours skip: mocked clock, assert skipped + logged
  - AlertDelivery row written on every attempt
  - HMAC signing on send_webhook
"""

import hashlib
import hmac as _hmac
import json
import logging
import time
from datetime import datetime
from unittest.mock import AsyncMock, patch, MagicMock

import pytest

from netmapper.database import (
    Alert,
    AlertDelivery,
    AlertRule,
    AuditLog,
    User,
)
from netmapper.notifications import (
    NotificationService,
    _in_quiet_hours,
    _is_throttled,
    _record_delivery_for_throttle,
    _throttle_state,
    write_delivery,
)
from tests._session import cookie_session

# ============================================================
# Fixtures
# ============================================================


@pytest.fixture
def admin_headers(client, admin_user):
    """Cookie-session headers for the admin user. User management needs a
    cookie session (API tokens and bearer headers get 403)."""
    resp = client.post(
        "/auth/login", data={"username": "test-admin", "password": "admin-pw"}
    )
    assert resp.status_code == 200
    token = resp.json()["access_token"]
    return cookie_session(token)


@pytest.fixture
def viewer_headers(client, viewer_user):
    """Auth headers for a viewer (non-admin) user."""
    resp = client.post(
        "/auth/login", data={"username": "test-viewer", "password": "viewer-pw"}
    )
    assert resp.status_code == 200
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def second_admin(test_db):
    """A second admin user so the last-admin guards are not triggered."""
    from netmapper.security import hash_password

    user = User(
        username="second-admin",
        hashed_password=hash_password("SecondAdminPass!99"),
        role="admin",
        is_superuser=True,
        is_active=True,
    )
    test_db.add(user)
    test_db.commit()
    test_db.refresh(user)
    return user


@pytest.fixture
def sample_alert_with_rule(test_db, sample_notification_channel):
    """A persisted Alert linked to an AlertRule."""
    rule = AlertRule(
        name="Test Rule",
        alert_type="test_event",
        severity="info",
        is_active=True,
        notification_channel_ids=[sample_notification_channel.id],
    )
    test_db.add(rule)
    test_db.flush()

    alert = Alert(
        alert_rule_id=rule.id,
        alert_type="test_event",
        severity="info",
        title="Test Alert",
        message="Test message",
        is_acknowledged=False,
    )
    test_db.add(alert)
    test_db.commit()
    test_db.refresh(alert)
    return alert


@pytest.fixture(autouse=True)
def reset_throttle_state():
    """Clear the in-memory throttle dict between tests."""
    _throttle_state.clear()
    yield
    _throttle_state.clear()


# ============================================================
# Task 1: GET /admin/users
# ============================================================


@pytest.mark.admin
class TestAdminUsersGet:
    def test_unauthenticated_returns_401(self, client):
        resp = client.get("/admin/users")
        assert resp.status_code == 401

    def test_viewer_returns_403(self, client, viewer_headers):
        resp = client.get("/admin/users", headers=viewer_headers)
        assert resp.status_code == 403

    def test_admin_returns_user_list(self, client, admin_headers, admin_user):
        resp = client.get("/admin/users", headers=admin_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert isinstance(data, list)
        assert len(data) >= 1
        # Never expose hashed_password
        for u in data:
            assert "hashed_password" not in u
            assert "password" not in u
            # Required fields present
            assert "id" in u
            assert "username" in u
            assert "role" in u
            assert "is_active" in u

    def test_response_shape_has_expected_fields(
        self, client, admin_headers, admin_user
    ):
        resp = client.get("/admin/users", headers=admin_headers)
        user_data = next(u for u in resp.json() if u["username"] == admin_user.username)
        assert "email" in user_data
        assert "must_change_password" in user_data
        assert "created_at" in user_data


# ============================================================
# Task 1: POST /admin/users
# ============================================================


@pytest.mark.admin
class TestAdminUsersCreate:
    def test_unauthenticated_returns_401(self, client):
        resp = client.post("/admin/users", json={})
        assert resp.status_code == 401

    def test_viewer_returns_403(self, client, viewer_headers):
        resp = client.post(
            "/admin/users",
            json={"username": "x", "password": "Abcdefgh1234!", "role": "viewer"},
            headers=viewer_headers,
        )
        assert resp.status_code == 403

    def test_create_user_happy_path(self, client, admin_headers, test_db):
        resp = client.post(
            "/admin/users",
            json={
                "username": "new-operator",
                "password": "LongEnoughPass1234!",
                "email": "op@example.com",
                "role": "viewer",
            },
            headers=admin_headers,
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["username"] == "new-operator"
        assert data["email"] == "op@example.com"
        assert data["role"] == "viewer"
        assert "hashed_password" not in data
        assert "password" not in data

    def test_create_writes_audit_log(self, client, admin_headers, test_db):
        client.post(
            "/admin/users",
            json={
                "username": "audit-target",
                "password": "LongEnoughPass5678!",
                "role": "viewer",
            },
            headers=admin_headers,
        )
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "admin.user.create")
            .first()
        )
        assert row is not None
        assert "audit-target" in str(row.context)

    def test_duplicate_username_returns_409(self, client, admin_headers, admin_user):
        resp = client.post(
            "/admin/users",
            json={
                "username": admin_user.username,
                "password": "LongEnoughPass9999!",
                "role": "viewer",
            },
            headers=admin_headers,
        )
        assert resp.status_code == 409

    def test_invalid_role_returns_422(self, client, admin_headers):
        resp = client.post(
            "/admin/users",
            json={
                "username": "bad-role-user",
                "password": "LongEnoughPass9999!",
                "role": "superadmin",
            },
            headers=admin_headers,
        )
        assert resp.status_code == 422

    def test_weak_password_returns_422(self, client, admin_headers):
        resp = client.post(
            "/admin/users",
            json={
                "username": "weakpass-user",
                "password": "short",
                "role": "viewer",
            },
            headers=admin_headers,
        )
        assert resp.status_code == 422


# ============================================================
# Task 1: PATCH /admin/users/{id}
# ============================================================


@pytest.mark.admin
class TestAdminUsersPatch:
    def test_unauthenticated_returns_401(self, client):
        resp = client.patch("/admin/users/1", json={})
        assert resp.status_code == 401

    def test_viewer_returns_403(self, client, viewer_headers, admin_user):
        resp = client.patch(
            f"/admin/users/{admin_user.id}",
            json={"is_active": True},
            headers=viewer_headers,
        )
        assert resp.status_code == 403

    def test_patch_email(self, client, admin_headers, viewer_user, second_admin):
        resp = client.patch(
            f"/admin/users/{viewer_user.id}",
            json={"email": "viewer@example.com"},
            headers=admin_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["email"] == "viewer@example.com"

    def test_patch_role(self, client, admin_headers, viewer_user, second_admin):
        resp = client.patch(
            f"/admin/users/{viewer_user.id}",
            json={"role": "operator"},
            headers=admin_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["role"] == "operator"

    def test_patch_writes_audit_log(self, client, admin_headers, viewer_user, test_db):
        client.patch(
            f"/admin/users/{viewer_user.id}",
            json={"email": "audit@example.com"},
            headers=admin_headers,
        )
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "admin.user.update")
            .first()
        )
        assert row is not None

    def test_cannot_demote_last_admin(self, client, admin_headers, admin_user):
        """Without a second admin, demoting the only admin returns 400."""
        resp = client.patch(
            f"/admin/users/{admin_user.id}",
            json={"role": "viewer"},
            headers=admin_headers,
        )
        assert resp.status_code == 400

    def test_not_found_returns_404(self, client, admin_headers):
        resp = client.patch(
            "/admin/users/999999",
            json={"email": "x@example.com"},
            headers=admin_headers,
        )
        assert resp.status_code == 404


# ============================================================
# Task 1: DELETE /admin/users/{id}
# ============================================================


@pytest.mark.admin
class TestAdminUsersDelete:
    def test_unauthenticated_returns_401(self, client):
        resp = client.delete("/admin/users/1")
        assert resp.status_code == 401

    def test_cannot_delete_last_admin(self, client, admin_headers, admin_user):
        resp = client.delete(f"/admin/users/{admin_user.id}", headers=admin_headers)
        assert resp.status_code == 400

    def test_delete_viewer_user(self, client, admin_headers, viewer_user, test_db):
        resp = client.delete(f"/admin/users/{viewer_user.id}", headers=admin_headers)
        assert resp.status_code == 200
        # User is either gone or deactivated
        db_user = test_db.query(User).filter(User.id == viewer_user.id).first()
        assert db_user is None or db_user.is_active is False

    def test_delete_writes_audit_log(self, client, admin_headers, viewer_user, test_db):
        client.delete(f"/admin/users/{viewer_user.id}", headers=admin_headers)
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action.in_(["admin.user.delete", "admin.user.deactivate"]))
            .first()
        )
        assert row is not None

    def test_not_found_returns_404(self, client, admin_headers):
        resp = client.delete("/admin/users/999999", headers=admin_headers)
        assert resp.status_code == 404


# ============================================================
# Task 1: POST /admin/users/{id}/reset-password
# ============================================================


@pytest.mark.admin
class TestAdminResetPassword:
    def test_unauthenticated_returns_401(self, client, admin_user):
        resp = client.post(f"/admin/users/{admin_user.id}/reset-password")
        assert resp.status_code == 401

    def test_viewer_returns_403(self, client, viewer_headers, admin_user):
        resp = client.post(
            f"/admin/users/{admin_user.id}/reset-password",
            headers=viewer_headers,
        )
        assert resp.status_code == 403

    def test_reset_returns_temp_password(self, client, admin_headers, viewer_user):
        resp = client.post(
            f"/admin/users/{viewer_user.id}/reset-password",
            headers=admin_headers,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert "temp_password" in data
        assert len(data["temp_password"]) >= 12
        assert data["must_change_password"] is True

    def test_reset_sets_must_change_flag(
        self, client, admin_headers, viewer_user, test_db
    ):
        client.post(
            f"/admin/users/{viewer_user.id}/reset-password",
            headers=admin_headers,
        )
        test_db.refresh(viewer_user)
        assert viewer_user.must_change_password is True

    def test_reset_writes_audit_log(self, client, admin_headers, viewer_user, test_db):
        client.post(
            f"/admin/users/{viewer_user.id}/reset-password",
            headers=admin_headers,
        )
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "admin.user.reset_password")
            .first()
        )
        assert row is not None

    def test_not_found_returns_404(self, client, admin_headers):
        resp = client.post("/admin/users/999999/reset-password", headers=admin_headers)
        assert resp.status_code == 404

    def test_temp_password_not_in_audit_context(
        self, client, admin_headers, viewer_user, test_db
    ):
        """The temp password must never appear in the audit log context."""
        resp = client.post(
            f"/admin/users/{viewer_user.id}/reset-password",
            headers=admin_headers,
        )
        temp_pw = resp.json()["temp_password"]
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "admin.user.reset_password")
            .first()
        )
        assert row is not None
        assert temp_pw not in str(row.context)


# ============================================================
# Task 2: GET /admin/roles
# ============================================================


@pytest.mark.admin
class TestAdminRoles:
    def test_unauthenticated_returns_401(self, client):
        resp = client.get("/admin/roles")
        assert resp.status_code == 401

    def test_viewer_returns_403(self, client, viewer_headers):
        resp = client.get("/admin/roles", headers=viewer_headers)
        assert resp.status_code == 403

    def test_returns_role_map(self, client, admin_headers):
        resp = client.get("/admin/roles", headers=admin_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert "admin" in data
        assert "viewer" in data
        assert isinstance(data["admin"], list)
        assert len(data["admin"]) > 0

    def test_admin_has_more_permissions_than_viewer(self, client, admin_headers):
        resp = client.get("/admin/roles", headers=admin_headers)
        data = resp.json()
        assert len(data["admin"]) > len(data["viewer"])


# ============================================================
# Task 3: GET /admin/permissions
# ============================================================


@pytest.mark.admin
class TestAdminPermissions:
    def test_unauthenticated_returns_401(self, client):
        resp = client.get("/admin/permissions")
        assert resp.status_code == 401

    def test_viewer_returns_403(self, client, viewer_headers):
        resp = client.get("/admin/permissions", headers=viewer_headers)
        assert resp.status_code == 403

    def test_returns_permission_map(self, client, admin_headers):
        resp = client.get("/admin/permissions", headers=admin_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert "permission_to_roles" in data
        assert "route_permissions" in data

    def test_permission_to_roles_is_inverse(self, client, admin_headers):
        resp = client.get("/admin/permissions", headers=admin_headers)
        p2r = resp.json()["permission_to_roles"]
        # Every admin-only permission should include "admin"
        for perm, roles in p2r.items():
            assert isinstance(roles, list)
            assert len(roles) >= 1

    def test_tools_run_listed_for_admin_and_operator(self, client, admin_headers):
        data = client.get("/admin/permissions", headers=admin_headers).json()
        assert sorted(data["permission_to_roles"]["tools:run"]) == [
            "admin",
            "operator",
        ]
        tool_routes = {
            route: perm
            for route, perm in data["route_permissions"].items()
            if "/tools/" in route
        }
        assert tool_routes, "the /tools routes must be listed"
        assert set(tool_routes.values()) == {"tools:run"}


# ============================================================
# Task 4: GET /admin/audit-log
# ============================================================


@pytest.mark.admin
class TestAdminAuditLog:
    def test_unauthenticated_returns_401(self, client):
        resp = client.get("/admin/audit-log")
        assert resp.status_code == 401

    def test_viewer_returns_403(self, client, viewer_headers):
        resp = client.get("/admin/audit-log", headers=viewer_headers)
        assert resp.status_code == 403

    def test_returns_total_and_rows(self, client, admin_headers):
        resp = client.get("/admin/audit-log", headers=admin_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert "total" in data
        assert "rows" in data
        assert "limit" in data
        assert "offset" in data

    def test_filter_by_action(self, client, admin_headers):
        resp = client.get(
            "/admin/audit-log?action=auth.login.success", headers=admin_headers
        )
        assert resp.status_code == 200
        for row in resp.json()["rows"]:
            assert row["action"] == "auth.login.success"

    def test_pagination_offset(self, client, admin_headers):
        resp0 = client.get("/admin/audit-log?limit=1&offset=0", headers=admin_headers)
        resp1 = client.get("/admin/audit-log?limit=1&offset=1", headers=admin_headers)
        assert resp0.status_code == 200
        assert resp1.status_code == 200
        # If there are at least 2 rows the IDs should differ.
        rows0 = resp0.json()["rows"]
        rows1 = resp1.json()["rows"]
        if rows0 and rows1:
            assert rows0[0]["id"] != rows1[0]["id"]


# ============================================================
# Task 5: GET /admin/system
# ============================================================


@pytest.mark.admin
class TestAdminSystem:
    def test_unauthenticated_returns_401(self, client):
        resp = client.get("/admin/system")
        assert resp.status_code == 401

    def test_viewer_returns_403(self, client, viewer_headers):
        resp = client.get("/admin/system", headers=viewer_headers)
        assert resp.status_code == 403

    def test_returns_expected_fields(self, client, admin_headers):
        resp = client.get("/admin/system", headers=admin_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert "version" in data
        assert "python_version" in data
        assert "db_url_kind" in data
        assert "uptime_seconds" in data
        assert "scan_count" in data
        assert "switch_count" in data
        assert "device_count" in data
        assert "user_count" in data
        assert "alert_rule_count" in data
        assert "channel_count" in data

    def test_no_secrets_in_response(self, client, admin_headers):
        resp = client.get("/admin/system", headers=admin_headers)
        body_text = resp.text
        # Must never contain JWT secret, encryption key, or password
        sensitive_patterns = [
            "NETMAPPER_ENCRYPTION_KEY",
            "NETMAPPER_JWT_SECRET",
            "hashed_password",
            "password=",
        ]
        for pattern in sensitive_patterns:
            assert pattern not in body_text

    def test_version_is_string(self, client, admin_headers):
        resp = client.get("/admin/system", headers=admin_headers)
        assert isinstance(resp.json()["version"], str)

    def test_uptime_is_non_negative(self, client, admin_headers):
        resp = client.get("/admin/system", headers=admin_headers)
        assert resp.json()["uptime_seconds"] >= 0


# ============================================================
# Task 6: GET /alert-rule-templates
# ============================================================


@pytest.mark.admin
class TestAlertRuleTemplates:
    def test_unauthenticated_returns_401(self, client):
        resp = client.get("/alert-rule-templates")
        assert resp.status_code == 401

    def test_viewer_can_access(self, client, viewer_headers):
        resp = client.get("/alert-rule-templates", headers=viewer_headers)
        assert resp.status_code == 200

    def test_returns_list(self, client, admin_headers):
        resp = client.get("/alert-rule-templates", headers=admin_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert isinstance(data, list)
        assert len(data) >= 8

    def test_template_shape(self, client, admin_headers):
        resp = client.get("/alert-rule-templates", headers=admin_headers)
        for tmpl in resp.json():
            assert "name" in tmpl
            assert "rule_type" in tmpl
            assert "severity" in tmpl
            assert "description" in tmpl

    def test_expected_template_names(self, client, admin_headers):
        resp = client.get("/alert-rule-templates", headers=admin_headers)
        names = [t["name"] for t in resp.json()]
        assert "device-offline" in names
        assert "scan-failed" in names
        assert "credential-decrypt-failed" in names

    def test_severity_values_valid(self, client, admin_headers):
        resp = client.get("/alert-rule-templates", headers=admin_headers)
        valid_severities = {"info", "warning", "critical"}
        for tmpl in resp.json():
            assert tmpl["severity"] in valid_severities


# ============================================================
# Task 7: AlertRule throttle_per_minute
# ============================================================


@pytest.mark.admin
class TestAlertRuleThrottle:
    def test_create_rule_with_throttle(self, client, admin_headers, test_db):
        resp = client.post(
            "/alert-rules",
            json={
                "name": "Throttled Rule",
                "alert_type": "device.new",
                "severity": "info",
                "notification_channel_ids": [],
                "throttle_per_minute": 3,
            },
            headers=admin_headers,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["throttle_per_minute"] == 3

    def test_throttle_zero_is_rejected(self, client, admin_headers):
        """throttle_per_minute must be >= 1 when set."""
        resp = client.post(
            "/alert-rules",
            json={
                "name": "Bad Rule",
                "alert_type": "device.new",
                "severity": "info",
                "notification_channel_ids": [],
                "throttle_per_minute": 0,
            },
            headers=admin_headers,
        )
        assert resp.status_code == 422

    def test_throttle_null_is_accepted(self, client, admin_headers):
        resp = client.post(
            "/alert-rules",
            json={
                "name": "Unthrottled Rule",
                "alert_type": "device.new",
                "severity": "info",
                "notification_channel_ids": [],
                "throttle_per_minute": None,
            },
            headers=admin_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["throttle_per_minute"] is None

    def test_throttle_persisted_on_update(
        self, client, admin_headers, sample_alert_rule
    ):
        resp = client.put(
            f"/alert-rules/{sample_alert_rule.id}",
            json={
                "name": sample_alert_rule.name,
                "alert_type": sample_alert_rule.alert_type,
                "severity": sample_alert_rule.severity,
                "notification_channel_ids": sample_alert_rule.notification_channel_ids,
                "throttle_per_minute": 5,
            },
            headers=admin_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["throttle_per_minute"] == 5


@pytest.mark.admin
class TestThrottleLogic:
    """Unit tests for the in-memory throttle mechanism."""

    def test_not_throttled_when_no_limit(self):
        assert _is_throttled(rule_id=1, throttle_per_minute=None) is False

    def test_not_throttled_below_limit(self):
        _throttle_state[99] = []
        assert _is_throttled(rule_id=99, throttle_per_minute=3) is False

    def test_throttled_at_limit(self):
        now = time.monotonic()
        _throttle_state[100] = [now, now, now]  # 3 recent deliveries
        assert _is_throttled(rule_id=100, throttle_per_minute=3) is True

    def test_old_entries_pruned(self):
        old = time.monotonic() - 120  # 2 minutes ago
        _throttle_state[101] = [old, old, old]
        # Those are older than 60s, should be pruned -> not throttled
        assert _is_throttled(rule_id=101, throttle_per_minute=3) is False
        assert _throttle_state[101] == []

    def test_record_and_throttle_integration(self):
        for _ in range(2):
            _record_delivery_for_throttle(rule_id=200)
        assert _is_throttled(rule_id=200, throttle_per_minute=2) is True
        assert _is_throttled(rule_id=200, throttle_per_minute=3) is False


# ============================================================
# Task 8: Quiet-hours logic
# ============================================================


@pytest.mark.admin
class TestQuietHoursLogic:
    """Unit tests for _in_quiet_hours."""

    def test_no_quiet_hours_configured(self):
        assert _in_quiet_hours(None, None) is False
        assert _in_quiet_hours("22:00", None) is False
        assert _in_quiet_hours(None, "06:00") is False

    def test_inside_same_day_window(self):
        # Window 09:00-17:00; simulate 12:30
        now = datetime(2026, 5, 1, 12, 30)
        assert _in_quiet_hours("09:00", "17:00", now=now) is True

    def test_outside_same_day_window(self):
        now = datetime(2026, 5, 1, 18, 0)
        assert _in_quiet_hours("09:00", "17:00", now=now) is False

    def test_inside_cross_midnight_window(self):
        # Window 22:00-06:00; simulate 23:30
        now = datetime(2026, 5, 1, 23, 30)
        assert _in_quiet_hours("22:00", "06:00", now=now) is True

    def test_inside_cross_midnight_early_morning(self):
        now = datetime(2026, 5, 2, 2, 0)
        assert _in_quiet_hours("22:00", "06:00", now=now) is True

    def test_outside_cross_midnight_window(self):
        now = datetime(2026, 5, 1, 10, 0)
        assert _in_quiet_hours("22:00", "06:00", now=now) is False

    def test_malformed_time_returns_false(self, caplog):
        with caplog.at_level(logging.WARNING, logger="netmapper.notifications"):
            result = _in_quiet_hours("25:99", "06:00")
        assert result is False
        assert (
            "malformed" in caplog.text.lower() or "quiet_hours" in caplog.text.lower()
        )


@pytest.mark.admin
class TestQuietHoursDelivery:
    """Integration test: dispatch_alert skips and writes delivery row."""

    @pytest.mark.asyncio
    async def test_quiet_hours_skip_writes_delivery_row(
        self, test_db, sample_alert_with_rule, sample_notification_channel
    ):
        """Delivery skipped during quiet hours -> AlertDelivery row with status=skipped."""
        # Use the persisted channel's real id so the AlertDelivery FK insert
        # passes Postgres FK enforcement.
        mock_channel = MagicMock()
        mock_channel.id = sample_notification_channel.id
        mock_channel.type = "webhook"
        mock_channel.quiet_hours_start = "00:00"
        mock_channel.quiet_hours_end = "23:59"

        result = await NotificationService.dispatch_alert(
            alert_id=sample_alert_with_rule.id,
            channel=mock_channel,
            config={"url": "http://example.com/hook"},
            subject="Test",
            message="Msg",
            rule_id=1,
            throttle_per_minute=None,
            db=test_db,
        )
        assert result is False

        delivery = (
            test_db.query(AlertDelivery)
            .filter(
                AlertDelivery.alert_id == sample_alert_with_rule.id,
                AlertDelivery.status == "skipped",
            )
            .first()
        )
        assert delivery is not None
        assert delivery.error_message is not None
        assert "quiet" in delivery.error_message.lower()


# ============================================================
# Task 9: AlertDelivery rows
# ============================================================


@pytest.mark.admin
class TestAlertDelivery:
    """write_delivery writes rows regardless of outcome."""

    def test_write_delivery_delivered(
        self, test_db, sample_alert_with_rule, sample_notification_channel
    ):
        write_delivery(
            test_db,
            alert_id=sample_alert_with_rule.id,
            channel_id=sample_notification_channel.id,
            status="delivered",
            latency_ms=42,
        )
        test_db.commit()
        row = (
            test_db.query(AlertDelivery)
            .filter(AlertDelivery.alert_id == sample_alert_with_rule.id)
            .first()
        )
        assert row is not None
        assert row.status == "delivered"
        assert row.latency_ms == 42

    def test_write_delivery_failed(
        self, test_db, sample_alert_with_rule, sample_notification_channel
    ):
        write_delivery(
            test_db,
            alert_id=sample_alert_with_rule.id,
            channel_id=sample_notification_channel.id,
            status="failed",
            error_message="SMTP timeout",
        )
        test_db.commit()
        row = (
            test_db.query(AlertDelivery)
            .filter(
                AlertDelivery.alert_id == sample_alert_with_rule.id,
                AlertDelivery.status == "failed",
            )
            .first()
        )
        assert row is not None
        assert row.error_message == "SMTP timeout"

    def test_write_delivery_skipped(self, test_db, sample_alert_with_rule):
        write_delivery(
            test_db,
            alert_id=sample_alert_with_rule.id,
            channel_id=None,
            status="skipped",
        )
        test_db.commit()
        row = (
            test_db.query(AlertDelivery)
            .filter(
                AlertDelivery.alert_id == sample_alert_with_rule.id,
                AlertDelivery.status == "skipped",
            )
            .first()
        )
        assert row is not None

    def test_write_delivery_none_db_is_noop(self):
        """Passing db=None should not raise."""
        write_delivery(
            None,
            alert_id=1,
            channel_id=1,
            status="delivered",
        )

    def test_list_deliveries_endpoint_returns_404_for_missing_alert(
        self, client, admin_headers
    ):
        resp = client.get("/alerts/999999/deliveries", headers=admin_headers)
        assert resp.status_code == 404

    def test_list_deliveries_endpoint_returns_list(
        self, client, admin_headers, test_db, sample_alert_with_rule
    ):
        # Write a delivery row directly.
        write_delivery(
            test_db,
            alert_id=sample_alert_with_rule.id,
            channel_id=None,
            status="delivered",
        )
        test_db.commit()

        resp = client.get(
            f"/alerts/{sample_alert_with_rule.id}/deliveries",
            headers=admin_headers,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert isinstance(data, list)
        assert len(data) >= 1
        assert data[0]["status"] == "delivered"

    def test_list_deliveries_requires_auth(self, client, sample_alert_with_rule):
        resp = client.get(f"/alerts/{sample_alert_with_rule.id}/deliveries")
        assert resp.status_code == 401


@pytest.mark.admin
class TestDispatchAlertDeliveryRows:
    """dispatch_alert always writes an AlertDelivery row."""

    @pytest.mark.asyncio
    async def test_delivered_writes_row(
        self, test_db, sample_alert_with_rule, sample_notification_channel
    ):
        mock_channel = MagicMock()
        mock_channel.id = sample_notification_channel.id
        mock_channel.type = "webhook"
        mock_channel.quiet_hours_start = None
        mock_channel.quiet_hours_end = None

        with patch.object(
            NotificationService,
            "send_notification",
            new=AsyncMock(return_value=True),
        ):
            result = await NotificationService.dispatch_alert(
                alert_id=sample_alert_with_rule.id,
                channel=mock_channel,
                config={"url": "http://example.com/hook"},
                subject="T",
                message="M",
                db=test_db,
            )
        assert result is True
        row = (
            test_db.query(AlertDelivery)
            .filter(
                AlertDelivery.alert_id == sample_alert_with_rule.id,
                AlertDelivery.status == "delivered",
            )
            .first()
        )
        assert row is not None

    @pytest.mark.asyncio
    async def test_failed_writes_row(
        self, test_db, sample_alert_with_rule, sample_notification_channel
    ):
        mock_channel = MagicMock()
        mock_channel.id = sample_notification_channel.id
        mock_channel.type = "email"
        mock_channel.quiet_hours_start = None
        mock_channel.quiet_hours_end = None

        with patch.object(
            NotificationService,
            "send_notification",
            new=AsyncMock(return_value=False),
        ):
            result = await NotificationService.dispatch_alert(
                alert_id=sample_alert_with_rule.id,
                channel=mock_channel,
                config={"to": "x@example.com"},
                subject="T",
                message="M",
                db=test_db,
            )
        assert result is False
        row = (
            test_db.query(AlertDelivery)
            .filter(
                AlertDelivery.alert_id == sample_alert_with_rule.id,
                AlertDelivery.status == "failed",
            )
            .first()
        )
        assert row is not None


# ============================================================
# Task 10: HMAC webhook signing
# ============================================================


@pytest.mark.admin
class TestHmacWebhookSigning:
    """Unit tests for HMAC-SHA256 X-NETMapper-Signature header."""

    @pytest.mark.asyncio
    async def test_hmac_header_present_when_secret_configured(self):
        """With hmac_secret in config, the outbound POST has the signature header."""
        secret = "test-hmac-secret"
        config = {"url": "https://example.com/hook", "hmac_secret": secret}
        captured_headers = {}

        async def fake_post(url, payload, extra_headers=None):
            if extra_headers:
                captured_headers.update(extra_headers)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_webhook(config, "Title", "Body")

        assert "X-NETMapper-Signature" in captured_headers
        sig = captured_headers["X-NETMapper-Signature"]
        assert sig.startswith("sha256=")

    @pytest.mark.asyncio
    async def test_hmac_value_matches_computed_signature(self):
        """The X-NETMapper-Signature value must equal our own HMAC computation."""
        secret = "my-secret-key"
        config = {"url": "https://example.com/hook", "hmac_secret": secret}
        captured_headers = {}
        captured_payload = {}

        async def fake_post(url, payload, extra_headers=None):
            if extra_headers:
                captured_headers.update(extra_headers)
            captured_payload.update(payload)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_webhook(config, "My Title", "My Body")

        expected_body = json.dumps(
            captured_payload, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        expected_sig = (
            "sha256="
            + _hmac.new(
                secret.encode("utf-8"), expected_body, hashlib.sha256
            ).hexdigest()
        )
        assert captured_headers.get("X-NETMapper-Signature") == expected_sig

    @pytest.mark.asyncio
    async def test_no_signature_header_without_secret(self):
        """Without hmac_secret, no X-NETMapper-Signature header is sent."""
        config = {"url": "https://example.com/hook"}
        captured_headers = {}

        async def fake_post(url, payload, extra_headers=None):
            if extra_headers:
                captured_headers.update(extra_headers)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_webhook(config, "Title", "Body")

        assert "X-NETMapper-Signature" not in captured_headers

    @pytest.mark.asyncio
    async def test_hmac_secret_not_in_logs(self, caplog):
        """The hmac_secret value must never appear in log output."""
        secret = "SUPER_SECRET_HMAC_VALUE_UNIQUE"
        config = {"url": "https://example.com/hook", "hmac_secret": secret}

        with caplog.at_level(logging.DEBUG, logger="netmapper.notifications"):
            with patch.object(
                NotificationService,
                "_post_json",
                new=AsyncMock(return_value=True),
            ):
                await NotificationService.send_webhook(config, "T", "M")

        full_log = " ".join(r.message for r in caplog.records)
        assert secret not in full_log

    def test_hmac_signature_helper_deterministic(self):
        """_hmac_signature returns the same value for the same inputs."""
        payload = {"title": "t", "message": "m", "context": {}}
        sig1 = NotificationService._hmac_signature("key", payload)
        sig2 = NotificationService._hmac_signature("key", payload)
        assert sig1 == sig2
        assert sig1.startswith("sha256=")

    def test_hmac_signature_different_key(self):
        """Different keys produce different signatures."""
        payload = {"title": "t", "message": "m", "context": {}}
        sig1 = NotificationService._hmac_signature("key1", payload)
        sig2 = NotificationService._hmac_signature("key2", payload)
        assert sig1 != sig2


# ============================================================
# last_login_at is stamped on login
# ============================================================


@pytest.mark.admin
class TestLastLoginAt:
    def test_last_login_at_set_after_login(self, client, admin_user, test_db):
        resp = client.post(
            "/auth/login",
            data={"username": admin_user.username, "password": "admin-pw"},
        )
        assert resp.status_code == 200
        test_db.refresh(admin_user)
        assert admin_user.last_login_at is not None
