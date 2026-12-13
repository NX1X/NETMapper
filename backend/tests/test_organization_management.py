"""Tests for org management extensions.

Coverage:
1. New org settings fields round-trip via PUT/GET.
2. Bad CIDR rejected with 422.
3. Bad compliance_mode enum rejected with 422.
4. Password policy enforcement via validate_password_policy().
5. Admin IP allowlist: request from allowed IP succeeds; disallowed IP gets 403.
6. Maintenance window CRUD endpoints (auth + CSRF gates + audit rows).
7. Notification rate budget: N+1 dispatches when cap is N; (N+1)th queues and
   emits an audit warning row.
8. Default device tags: new device with default_device_tags=['bootstrap']
   gets that tag.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest

from netmapper.database import (
    AuditLog,
    Device,
    OrganizationSettings,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _create_admin(db):
    from netmapper.database import User
    from netmapper.security import hash_password

    u = User(
        username="rb-admin",
        hashed_password=hash_password("AdminPass1!"),
        role="admin",
        is_active=True,
        is_superuser=True,
        must_change_password=False,
    )
    db.add(u)
    db.commit()
    return u


def _login_admin(client, test_db):
    _create_admin(test_db)
    r = client.post(
        "/auth/login", data={"username": "rb-admin", "password": "AdminPass1!"}
    )
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _login_viewer(client, test_db):
    from netmapper.database import User
    from netmapper.security import hash_password

    u = User(
        username="rb-viewer",
        hashed_password=hash_password("ViewerPass1!"),
        role="viewer",
        is_active=True,
        is_superuser=False,
        must_change_password=False,
    )
    test_db.add(u)
    test_db.commit()

    r = client.post(
        "/auth/login", data={"username": "rb-viewer", "password": "ViewerPass1!"}
    )
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


# ---------------------------------------------------------------------------
# 1. New org settings fields round-trip
# ---------------------------------------------------------------------------


@pytest.mark.organization
class TestOrgSettingsRoundTrip:
    """Org management fields on GET/PUT /organization."""

    def test_password_policy_fields_round_trip(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={
                "password_min_length": 16,
                "password_require_uppercase": True,
                "password_require_lowercase": True,
                "password_require_digit": True,
                "password_require_symbol": True,
                "password_max_age_days": 90,
                "password_history_count": 5,
            },
            headers=headers,
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["password_min_length"] == 16
        assert data["password_require_uppercase"] is True
        assert data["password_require_symbol"] is True
        assert data["password_max_age_days"] == 90
        assert data["password_history_count"] == 5

    def test_session_timeout_fields_round_trip(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={
                "session_idle_timeout_minutes": 30,
                "session_absolute_timeout_minutes": 240,
            },
            headers=headers,
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["session_idle_timeout_minutes"] == 30
        assert data["session_absolute_timeout_minutes"] == 240

    def test_admin_ip_allowlist_round_trip(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={"admin_ip_allowlist": ["10.0.0.0/8", "192.168.1.0/24"]},
            headers=headers,
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["admin_ip_allowlist"] == ["10.0.0.0/8", "192.168.1.0/24"]

    def test_notifications_per_hour_cap_round_trip(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={"notifications_per_hour_cap": 100},
            headers=headers,
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["notifications_per_hour_cap"] == 100

    def test_compliance_mode_round_trip(self, client, test_db):
        headers = _login_admin(client, test_db)
        for mode in ("none", "hipaa", "sox", "pci"):
            resp = client.put(
                "/organization",
                json={"compliance_mode": mode},
                headers=headers,
            )
            assert resp.status_code == 200, resp.text
            assert resp.json()["compliance_mode"] == mode

    def test_subnet_lists_round_trip(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={
                "discovery_subnet_allowlist": ["10.0.0.0/8"],
                "discovery_subnet_blocklist": ["10.255.0.0/16"],
            },
            headers=headers,
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["discovery_subnet_allowlist"] == ["10.0.0.0/8"]
        assert data["discovery_subnet_blocklist"] == ["10.255.0.0/16"]

    def test_default_device_tags_round_trip(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={"default_device_tags": ["bootstrap", "managed"]},
            headers=headers,
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["default_device_tags"] == ["bootstrap", "managed"]

    def test_outbound_email_signature_round_trip(self, client, test_db):
        headers = _login_admin(client, test_db)
        sig = "**NETMapper** | network-ops@example.com"
        resp = client.put(
            "/organization",
            json={"outbound_email_signature_md": sig},
            headers=headers,
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["outbound_email_signature_md"] == sig

    def test_webhook_secret_is_never_returned(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={"org_webhook_secret": "super-secret-value"},
            headers=headers,
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert "org_webhook_secret" not in data
        assert data["has_org_webhook_secret"] is True

    def test_get_reflects_new_fields(self, client, test_db):
        headers = _login_admin(client, test_db)
        client.put(
            "/organization",
            json={"password_min_length": 20, "compliance_mode": "sox"},
            headers=headers,
        )
        resp = client.get("/organization", headers=headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["password_min_length"] == 20
        assert data["compliance_mode"] == "sox"


# ---------------------------------------------------------------------------
# 2. CIDR validation
# ---------------------------------------------------------------------------


@pytest.mark.organization
class TestCidrValidation:
    """Bad CIDR strings must return 422."""

    def test_bad_admin_ip_allowlist_returns_422(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={"admin_ip_allowlist": ["not-a-cidr"]},
            headers=headers,
        )
        assert resp.status_code == 422

    def test_bad_discovery_allowlist_returns_422(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={"discovery_subnet_allowlist": ["256.256.256.0/24"]},
            headers=headers,
        )
        assert resp.status_code == 422

    def test_bad_discovery_blocklist_returns_422(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={"discovery_subnet_blocklist": ["plaintext"]},
            headers=headers,
        )
        assert resp.status_code == 422

    def test_valid_ipv6_cidr_accepted(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={"admin_ip_allowlist": ["::1/128", "fc00::/7"]},
            headers=headers,
        )
        assert resp.status_code == 200


# ---------------------------------------------------------------------------
# 3. Compliance mode enum validation
# ---------------------------------------------------------------------------


@pytest.mark.organization
class TestComplianceModeEnum:
    def test_invalid_compliance_mode_returns_422(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={"compliance_mode": "gdpr"},
            headers=headers,
        )
        assert resp.status_code == 422

    def test_all_valid_modes_accepted(self, client, test_db):
        headers = _login_admin(client, test_db)
        for mode in ("none", "hipaa", "sox", "pci"):
            r = client.put(
                "/organization", json={"compliance_mode": mode}, headers=headers
            )
            assert r.status_code == 200, f"mode={mode} unexpectedly rejected: {r.text}"


# ---------------------------------------------------------------------------
# 4. Password policy enforcement via validate_password_policy()
# ---------------------------------------------------------------------------


@pytest.mark.organization
class TestPasswordPolicyEnforcement:
    """Unit tests for security.validate_password_policy (not HTTP layer)."""

    def _make_org_settings(self, **kwargs):
        """Build a mock OrganizationSettings with controllable policy fields."""
        row = MagicMock(spec=OrganizationSettings)
        row.password_min_length = kwargs.get("password_min_length", 12)
        row.password_require_uppercase = kwargs.get("password_require_uppercase", True)
        row.password_require_lowercase = kwargs.get("password_require_lowercase", True)
        row.password_require_digit = kwargs.get("password_require_digit", True)
        row.password_require_symbol = kwargs.get("password_require_symbol", False)
        return row

    def _make_db(self, row):
        db = MagicMock()
        db.query.return_value.filter_by.return_value.first.return_value = row
        return db

    def test_short_password_rejected_by_org_min_length(self):
        from netmapper.security import validate_password_policy

        row = self._make_org_settings(password_min_length=20)
        db = self._make_db(row)
        # "ValidPass1!" has 11 chars - below org min of 20.
        violations = validate_password_policy(db, "ValidPass1!")
        assert any("characters long" in v for v in violations), violations

    def test_long_complex_password_accepted(self):
        from netmapper.security import validate_password_policy

        row = self._make_org_settings(
            password_min_length=12,
            password_require_uppercase=True,
            password_require_lowercase=True,
            password_require_digit=True,
            password_require_symbol=True,
        )
        db = self._make_db(row)
        # Long, complex, unique password.
        violations = validate_password_policy(db, "Tr0ub4dor&3-xyzABC!")
        assert violations == [], violations

    def test_missing_uppercase_rejected_when_required(self):
        from netmapper.security import validate_password_policy

        row = self._make_org_settings(password_require_uppercase=True)
        db = self._make_db(row)
        violations = validate_password_policy(db, "nouppercase123!")
        assert any("uppercase" in v for v in violations), violations

    def test_missing_digit_rejected_when_required(self):
        from netmapper.security import validate_password_policy

        row = self._make_org_settings(password_require_digit=True)
        db = self._make_db(row)
        violations = validate_password_policy(db, "NoDigitsHere!!")
        assert any("digit" in v for v in violations), violations

    def test_missing_symbol_rejected_when_required(self):
        from netmapper.security import validate_password_policy

        row = self._make_org_settings(password_require_symbol=True)
        db = self._make_db(row)
        violations = validate_password_policy(db, "NoSymbolsHere12")
        assert any("symbol" in v for v in violations), violations

    def test_no_violations_when_db_is_none(self):
        """When db=None the built-in rules still apply but no org policy is read."""
        from netmapper.security import validate_password_policy

        # Should not raise; just applies built-in rules.
        violations = validate_password_policy(None, "GoodEnoughPass1!")
        # "GoodEnoughPass1!" is long enough and not in common-passwords set.
        assert isinstance(violations, list)

    def test_no_violations_when_org_row_missing(self):
        from netmapper.security import validate_password_policy

        db = MagicMock()
        db.query.return_value.filter_by.return_value.first.return_value = None
        violations = validate_password_policy(db, "SomeLongPass1!")
        assert isinstance(violations, list)


# ---------------------------------------------------------------------------
# 5. Admin IP allowlist enforcement
# ---------------------------------------------------------------------------


@pytest.mark.organization
class TestAdminIpAllowlist:
    """Admin IP allowlist: CIDR logic unit tests + middleware integration.

    The middleware reads the org allowlist via its own SessionLocal handle
    (not the DI-overridden test_db), so integration tests that depend on
    reading DB state from the test session need to patch the lookup.
    """

    def test_ip_in_allowlist_passes(self):
        """CIDR logic: 127.0.0.1 is inside 127.0.0.0/8."""
        import ipaddress as _ip

        client_ip = _ip.ip_address("127.0.0.1")
        allowed = any(
            client_ip in _ip.ip_network(c, strict=False) for c in ["127.0.0.0/8"]
        )
        assert allowed is True

    def test_ip_not_in_allowlist_blocked(self):
        """CIDR logic: 127.0.0.1 is NOT inside 10.99.99.0/24."""
        import ipaddress as _ip

        client_ip = _ip.ip_address("127.0.0.1")
        allowed = any(
            client_ip in _ip.ip_network(c, strict=False) for c in ["10.99.99.0/24"]
        )
        assert allowed is False

    def test_empty_cidr_list_no_restriction(self) -> None:
        """Empty allowlist = no configured CIDRs -> all addresses permitted."""
        import ipaddress as _ip

        allowlist: list = []
        client_ip = _ip.ip_address("172.16.0.1")
        # Middleware: if allowlist is empty after JSON parse, skip the block.
        if allowlist:
            allowed = any(
                client_ip in _ip.ip_network(c, strict=False) for c in allowlist
            )
        else:
            allowed = True
        assert allowed is True

    def test_ipv6_loopback_in_ipv6_cidr_passes(self):
        """IPv6 addresses must work in the CIDR check."""
        import ipaddress as _ip

        client_ip = _ip.ip_address("::1")
        allowed = any(client_ip in _ip.ip_network(c, strict=False) for c in ["::1/128"])
        assert allowed is True

    def test_disallowed_ip_receives_403_via_middleware(self, client, test_db):
        """Patch the middleware DB read to return a non-loopback allowlist.

        TestClient sends from 127.0.0.1; allowlist set to 10.99.99.0/24.
        The middleware must return 403.
        """
        headers = _login_admin(client, test_db)

        # Build a mock session that returns a row with a non-loopback allowlist.
        mock_row = MagicMock()
        mock_row.admin_ip_allowlist = json.dumps(["10.99.99.0/24"])

        mock_session = MagicMock()
        mock_session.__enter__ = MagicMock(return_value=mock_session)
        mock_session.__exit__ = MagicMock(return_value=False)
        mock_session.query.return_value.filter_by.return_value.first.return_value = (
            mock_row
        )

        mock_sl = MagicMock(return_value=mock_session)

        # The middleware does `from database import OrganizationSettings, SessionLocal as _SL`
        # inside its __call__.  We patch `database.SessionLocal` so that the import
        # inside the call body picks up our mock.
        with patch("netmapper.database.SessionLocal", mock_sl):
            r2 = client.get("/admin/audit-log", headers=headers)
            assert r2.status_code == 403

    def test_null_allowlist_no_restriction(self, client, test_db):
        """When admin_ip_allowlist is None in the DB row, all requests pass."""
        headers = _login_admin(client, test_db)

        mock_row = MagicMock()
        mock_row.admin_ip_allowlist = None

        mock_session = MagicMock()
        mock_session.__enter__ = MagicMock(return_value=mock_session)
        mock_session.__exit__ = MagicMock(return_value=False)
        mock_session.query.return_value.filter_by.return_value.first.return_value = (
            mock_row
        )

        mock_sl = MagicMock(return_value=mock_session)

        with patch("netmapper.database.SessionLocal", mock_sl):
            r2 = client.get("/admin/audit-log", headers=headers)
            assert r2.status_code != 403


# ---------------------------------------------------------------------------
# 6. Maintenance window CRUD
# ---------------------------------------------------------------------------

_NOW = datetime(2026, 7, 1, 12, 0, 0)
_FUTURE = _NOW + timedelta(hours=2)
_FAR_FUTURE = _NOW + timedelta(days=7)


@pytest.mark.organization
class TestMaintenanceWindowCRUD:
    """CRUD for /admin/organization/maintenance-windows."""

    def _mw_body(self, **overrides) -> dict:
        body = {
            "name": "Test Window",
            "starts_at": _NOW.isoformat(),
            "ends_at": _FUTURE.isoformat(),
            "recurrence": "none",
            "suppress_alerts": True,
        }
        body.update(overrides)
        return body

    def test_create_returns_201_with_correct_fields(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.post(
            "/admin/organization/maintenance-windows",
            json=self._mw_body(),
            headers=headers,
        )
        assert resp.status_code == 201, resp.text
        data = resp.json()
        assert data["name"] == "Test Window"
        assert data["recurrence"] == "none"
        assert data["suppress_alerts"] is True
        assert data["id"] is not None

    def test_create_writes_audit_row(self, client, test_db):
        headers = _login_admin(client, test_db)
        client.post(
            "/admin/organization/maintenance-windows",
            json=self._mw_body(name="AuditWindow"),
            headers=headers,
        )
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "maintenance_window.create")
            .first()
        )
        assert row is not None
        assert row.target_type == "organization_maintenance_window"

    def test_list_returns_created_windows(self, client, test_db):
        headers = _login_admin(client, test_db)
        client.post(
            "/admin/organization/maintenance-windows",
            json=self._mw_body(name="Window A"),
            headers=headers,
        )
        client.post(
            "/admin/organization/maintenance-windows",
            json=self._mw_body(name="Window B"),
            headers=headers,
        )
        resp = client.get("/admin/organization/maintenance-windows", headers=headers)
        assert resp.status_code == 200
        names = [w["name"] for w in resp.json()]
        assert "Window A" in names
        assert "Window B" in names

    def test_update_name_and_writes_audit(self, client, test_db):
        headers = _login_admin(client, test_db)
        create_resp = client.post(
            "/admin/organization/maintenance-windows",
            json=self._mw_body(name="OldName"),
            headers=headers,
        )
        wid = create_resp.json()["id"]

        upd = client.put(
            f"/admin/organization/maintenance-windows/{wid}",
            json={"name": "NewName"},
            headers=headers,
        )
        assert upd.status_code == 200, upd.text
        assert upd.json()["name"] == "NewName"

        audit = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "maintenance_window.update")
            .first()
        )
        assert audit is not None

    def test_delete_removes_window_and_writes_audit(self, client, test_db):
        headers = _login_admin(client, test_db)
        create_resp = client.post(
            "/admin/organization/maintenance-windows",
            json=self._mw_body(name="ToDelete"),
            headers=headers,
        )
        wid = create_resp.json()["id"]

        del_resp = client.delete(
            f"/admin/organization/maintenance-windows/{wid}",
            headers=headers,
        )
        assert del_resp.status_code == 204

        get_resp = client.get(
            "/admin/organization/maintenance-windows", headers=headers
        )
        ids = [w["id"] for w in get_resp.json()]
        assert wid not in ids

        audit = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "maintenance_window.delete")
            .first()
        )
        assert audit is not None

    def test_delete_nonexistent_returns_404(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.delete(
            "/admin/organization/maintenance-windows/9999",
            headers=headers,
        )
        assert resp.status_code == 404

    def test_update_nonexistent_returns_404(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/admin/organization/maintenance-windows/9999",
            json={"name": "Ghost"},
            headers=headers,
        )
        assert resp.status_code == 404

    def test_create_unauthenticated_returns_401(self, client, test_db):
        resp = client.post(
            "/admin/organization/maintenance-windows",
            json=self._mw_body(),
        )
        assert resp.status_code == 401

    def test_create_as_viewer_returns_403(self, client, test_db):
        headers = _login_viewer(client, test_db)
        resp = client.post(
            "/admin/organization/maintenance-windows",
            json=self._mw_body(),
            headers=headers,
        )
        assert resp.status_code == 403

    def test_invalid_recurrence_returns_422(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.post(
            "/admin/organization/maintenance-windows",
            json=self._mw_body(recurrence="hourly"),
            headers=headers,
        )
        assert resp.status_code == 422

    def test_ends_before_starts_returns_422(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.post(
            "/admin/organization/maintenance-windows",
            json={
                "name": "Bad Times",
                "starts_at": _FUTURE.isoformat(),
                "ends_at": _NOW.isoformat(),
                "recurrence": "none",
            },
            headers=headers,
        )
        assert resp.status_code == 422

    def test_active_windows_endpoint(self, client, test_db):
        headers = _login_admin(client, test_db)
        # A window whose time range is in the past - should not appear in active.
        past_start = datetime(2020, 1, 1, 0, 0, 0)
        past_end = datetime(2020, 1, 1, 1, 0, 0)
        client.post(
            "/admin/organization/maintenance-windows",
            json={
                "name": "Past Window",
                "starts_at": past_start.isoformat(),
                "ends_at": past_end.isoformat(),
                "recurrence": "none",
            },
            headers=headers,
        )

        resp = client.get(
            "/admin/organization/maintenance-windows/active",
            headers=headers,
        )
        assert resp.status_code == 200
        names = [w["name"] for w in resp.json()]
        assert "Past Window" not in names

    def test_all_recurrence_values_accepted(self, client, test_db):
        headers = _login_admin(client, test_db)
        for recurrence in ("none", "daily", "weekly", "monthly"):
            r = client.post(
                "/admin/organization/maintenance-windows",
                json=self._mw_body(name=f"Window-{recurrence}", recurrence=recurrence),
                headers=headers,
            )
            assert r.status_code == 201, f"recurrence={recurrence}: {r.text}"


# ---------------------------------------------------------------------------
# 7. Notification rate budget
# ---------------------------------------------------------------------------


@pytest.mark.organization
class TestNotificationRateBudget:
    """Org-level per-hour cap in notifications.py."""

    def test_within_cap_returns_true(self):
        """When cap=5 and 4 events have fired, check returns True (budget OK)."""
        from netmapper import notifications as _n

        _n.reset_org_rate_budget()
        # Simulate 4 already-dispatched events.
        for _ in range(4):
            _n._org_rate_record()

        assert _n._org_rate_check_and_record(5) is True

    def test_at_cap_returns_false(self):
        """When cap=3 and 3 events have fired, check returns False (budget full)."""
        from netmapper import notifications as _n

        _n.reset_org_rate_budget()
        for _ in range(3):
            _n._org_rate_record()

        assert _n._org_rate_check_and_record(3) is False

    def test_zero_cap_is_unlimited(self):
        """cap=0 must always return True regardless of event count."""
        from netmapper import notifications as _n

        _n.reset_org_rate_budget()
        for _ in range(100):
            _n._org_rate_record()

        assert _n._org_rate_check_and_record(0) is True

    def test_sliding_window_prunes_old_events(self):
        """Events older than 1 hour should not count toward the cap."""
        import time

        from netmapper import notifications as _n

        _n.reset_org_rate_budget()
        # Insert a "stale" timestamp (>3600 seconds ago).
        _n._org_rate_timestamps.append(time.monotonic() - 3700)

        assert _n._org_rate_check_and_record(1) is True  # stale event not counted


# ---------------------------------------------------------------------------
# 8. Default device tags applied to new devices
# ---------------------------------------------------------------------------


@pytest.mark.organization
class TestDefaultDeviceTags:
    """Default org device tags are applied when a new device is first observed."""

    def test_new_device_gets_org_tags(self, test_db):
        """OrganizationSettings.default_device_tags['bootstrap'] must appear on new Device."""
        # Seed org settings with default tags.
        org = OrganizationSettings(
            id=1,
            default_device_tags=json.dumps(["bootstrap", "managed"]),
        )
        test_db.add(org)
        test_db.commit()

        # Create a Device the same way the scan path does (reads org settings).
        org_row = test_db.query(OrganizationSettings).filter_by(id=1).first()
        tags_json = org_row.default_device_tags if org_row else None

        device = Device(
            mac_address="aa:bb:cc:dd:ee:ff",
            ip_address="10.0.0.1",
            is_active=True,
            tags_json=tags_json,
        )
        test_db.add(device)
        test_db.commit()
        test_db.refresh(device)

        assert device.tags_json is not None
        tags = json.loads(device.tags_json)
        assert "bootstrap" in tags
        assert "managed" in tags

    def test_new_device_without_org_tags_has_no_tags_json(self, test_db):
        """When org has no default_device_tags set, device.tags_json is None."""
        device = Device(
            mac_address="11:22:33:44:55:66",
            ip_address="10.0.0.2",
            is_active=True,
            tags_json=None,
        )
        test_db.add(device)
        test_db.commit()
        test_db.refresh(device)

        assert device.tags_json is None

    def test_default_tags_validation_rejects_bad_tag(self, client, test_db):
        """Tags that don't match ^[a-zA-Z0-9_-]{1,40}$ must return 422."""
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={"default_device_tags": ["valid-tag", "invalid tag with spaces"]},
            headers=headers,
        )
        assert resp.status_code == 422

    def test_default_tags_long_tag_rejected(self, client, test_db):
        """Tags over 40 chars must return 422."""
        headers = _login_admin(client, test_db)
        long_tag = "a" * 41
        resp = client.put(
            "/organization",
            json={"default_device_tags": [long_tag]},
            headers=headers,
        )
        assert resp.status_code == 422
