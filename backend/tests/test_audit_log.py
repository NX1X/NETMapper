"""Tests for the persistent AuditLog.

Covers:
* An AuditLog row is written for every protected mutation (switch CRUD,
  scan trigger, device delete, notification-channel CRUD, alert-rule CRUD,
  alert acknowledge/delete).
* Sensitive keys (password / token / api_key / webhook_url / secret) are
  redacted in the persisted ``context`` JSON.
* A failed login writes ``auth.login.failure`` with a NULL ``actor_id``
  but a populated ``actor_username`` (forensics for brute-force).
* AuditLog rolls back when the wrapping transaction rolls back (we force a
  constraint violation on a switch insert and assert no audit row remains).
* ``GET /audit-log`` requires admin, supports filters, and returns
  newest-first.

These tests use the existing ``client`` / ``test_db`` / ``auth_headers``
fixtures from conftest.py - no new fixtures introduced.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from netmapper.audit import write_audit, _redact_context
from netmapper.database import AuditLog, Switch

# ============================================
# Unit tests on the redactor + write_audit itself
# ============================================


@pytest.mark.unit
class TestRedactContext:
    """``_redact_context`` masks the documented sensitive-key family."""

    def test_none_stays_none(self):
        assert _redact_context(None) is None

    def test_empty_stays_empty(self):
        assert _redact_context({}) == {}

    @pytest.mark.parametrize(
        "key",
        [
            "password",
            "PASSWORD",
            "smtp_password",
            "token",
            "API_TOKEN",
            "api_key",
            "Webhook_URL",
            "secret",
            "client_secret",
        ],
    )
    def test_sensitive_keys_masked(self, key):
        out = _redact_context({key: "real-value", "name": "ok"})
        assert out[key] == "***REDACTED***"
        assert out["name"] == "ok"

    def test_non_mapping_input_returns_none(self):
        # Coerce-failure path: the helper must NOT raise.
        assert _redact_context(["not", "a", "mapping"]) is None  # type: ignore[arg-type]


@pytest.mark.unit
class TestWriteAuditDoesNotCommit:
    """``write_audit`` adds to the caller's session but does NOT commit."""

    def test_audit_row_visible_pre_commit_then_rolled_back(self, test_db):
        write_audit(
            test_db,
            actor=None,
            actor_username="someone",
            action="test.event",
        )
        # Row is in the unit-of-work but not committed.
        assert test_db.query(AuditLog).count() == 1
        # Rolling back must remove it - this is the binding rule.
        test_db.rollback()
        assert test_db.query(AuditLog).count() == 0

    def test_write_audit_never_raises_on_bad_context(self, test_db):
        # An un-iterable context that's not a Mapping must not raise.
        # _redact_context returns None and write_audit still writes the row.
        result = write_audit(
            test_db,
            actor=None,
            actor_username="x",
            action="test.bad_context",
            context=12345,  # type: ignore[arg-type]
        )
        # Either the row landed with context=None OR write_audit returned
        # None - both are acceptable "did not raise" outcomes.
        assert result is None or result.context is None


# ============================================
# Mutating-endpoint instrumentation
# ============================================


def _last_audit(db, action: str):
    return (
        db.query(AuditLog)
        .filter(AuditLog.action == action)
        .order_by(AuditLog.id.desc())
        .first()
    )


@pytest.mark.integration
class TestSwitchEndpointsWriteAudit:
    def test_create_switch_writes_audit(self, client, test_db, auth_headers):
        payload = {
            "name": "Test Switch",
            "ip_address": "10.0.0.1",
            "username": "admin",
            "password": "very-secret-pw",
            "device_type": "hp_comware",
            "port": 22,
        }
        resp = client.post("/switches", json=payload, headers=auth_headers)
        assert resp.status_code == 200

        test_db.expire_all()
        row = _last_audit(test_db, "switch.create")
        assert row is not None
        assert row.actor_username == "test-admin"
        assert row.actor_id is not None
        assert row.target_type == "switch"
        assert row.target_id is not None
        # Critical: password MUST NOT be in the persisted context. The
        # endpoint does not pass it; the redactor would mask it if it did.
        ctx = row.context or {}
        assert "password" not in ctx
        # The descriptive fields ARE present.
        assert ctx.get("name") == "Test Switch"
        assert ctx.get("ip_address") == "10.0.0.1"

    def test_update_switch_writes_audit(self, client, test_db, auth_headers):
        # First create
        client.post(
            "/switches",
            json={
                "name": "S1",
                "ip_address": "10.0.0.2",
                "username": "admin",
                "password": "pw",
                "device_type": "hp_comware",
            },
            headers=auth_headers,
        )
        test_db.expire_all()
        switch_id = (
            test_db.query(Switch).filter(Switch.ip_address == "10.0.0.2").one().id
        )

        resp = client.put(
            f"/switches/{switch_id}",
            json={
                "name": "S1-renamed",
                "ip_address": "10.0.0.2",
                "username": "admin",
                "password": "newpw",
                "device_type": "hp_comware",
            },
            headers=auth_headers,
        )
        assert resp.status_code == 200

        test_db.expire_all()
        row = _last_audit(test_db, "switch.update")
        assert row is not None
        assert row.target_id == str(switch_id)
        assert (row.context or {}).get("name") == "S1-renamed"

    def test_delete_switch_writes_audit(self, client, test_db, auth_headers):
        client.post(
            "/switches",
            json={
                "name": "S2",
                "ip_address": "10.0.0.3",
                "username": "admin",
                "password": "pw",
                "device_type": "hp_comware",
            },
            headers=auth_headers,
        )
        test_db.expire_all()
        switch_id = (
            test_db.query(Switch).filter(Switch.ip_address == "10.0.0.3").one().id
        )

        resp = client.delete(f"/switches/{switch_id}", headers=auth_headers)
        assert resp.status_code == 200

        test_db.expire_all()
        row = _last_audit(test_db, "switch.delete")
        assert row is not None
        assert row.target_id == str(switch_id)


@pytest.mark.integration
class TestScanEndpointWritesAudit:
    def test_scan_no_switches_writes_audit(self, client, test_db, auth_headers):
        """The scan.trigger audit row is written immediately by the async POST /scan.

        The endpoint now writes the audit row before dispatching the background
        task, so it is always present even when the test session cannot see the
        background task's writes. We patch main.SessionLocal so the background
        task also writes to the test DB, allowing the final context (with
        switch_count) to be validated.
        """
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            resp = client.post("/scan", headers=auth_headers)
        assert resp.status_code == 202  # async scan returns 202

        test_db.expire_all()
        row = _last_audit(test_db, "scan.trigger")
        assert row is not None
        assert (row.context or {}).get("trigger") == "manual"
        # The background task's final audit row (scan.complete, so the scan
        # counts once against the hourly limit) includes switch_count=0.
        done = _last_audit(test_db, "scan.complete")
        assert done is not None
        assert (done.context or {}).get("switch_count") == 0

    @patch("netmapper.main.ScannerFactory")
    def test_scan_with_switches_writes_audit(
        self, mock_scanner_class, client, test_db, auth_headers
    ):
        mock_scanner = mock_scanner_class.create.return_value
        mock_scanner.get_device_info.return_value = {}
        mock_scanner.get_lldp_neighbors.return_value = []
        mock_scanner.scan.return_value = []

        switch = Switch(
            name="S",
            ip_address="10.0.0.4",
            username="admin",
            password="pw",
            device_type="hp_comware",
        )
        test_db.add(switch)
        test_db.commit()

        with patch("netmapper.main.SessionLocal", return_value=test_db):
            resp = client.post("/scan", headers=auth_headers)
        assert resp.status_code == 202  # async scan returns 202

        test_db.expire_all()
        row = _last_audit(test_db, "scan.trigger")
        assert row is not None
        assert (row.context or {}).get("trigger") == "manual"
        done = _last_audit(test_db, "scan.complete")
        assert done is not None
        ctx = done.context or {}
        assert ctx.get("trigger") == "manual"
        assert ctx.get("switch_count") == 1
        assert ctx.get("scan_id") == (row.context or {}).get("scan_id")


@pytest.mark.integration
class TestNotificationChannelAuditRedaction:
    def test_create_channel_redacts_secrets(self, client, test_db, auth_headers):
        """The whole config dict is passed to the audit context; secret-shaped
        keys MUST be masked in the persisted row (audit redaction)."""
        resp = client.post(
            "/notification-channels",
            json={
                "name": "Slack",
                "type": "slack",
                "is_active": True,
                "config": {
                    "webhook_url": "https://hooks.slack.com/services/T/B/XXX",
                    "channel": "#alerts",
                    "token": "xoxb-secret-token",
                },
            },
            headers=auth_headers,
        )
        assert resp.status_code == 200

        test_db.expire_all()
        row = _last_audit(test_db, "notification_channel.create")
        assert row is not None
        ctx = row.context or {}
        cfg = ctx.get("config") or {}
        assert cfg.get("webhook_url") == "***REDACTED***"
        assert cfg.get("token") == "***REDACTED***"
        # Non-sensitive keys remain.
        assert cfg.get("channel") == "#alerts"

    def test_update_and_delete_channel_write_audit(
        self, client, test_db, auth_headers, sample_notification_channel
    ):
        resp = client.put(
            f"/notification-channels/{sample_notification_channel.id}",
            json={
                "name": "Renamed",
                "type": "email",
                "is_active": False,
                "config": {"to": "x@y", "password": "smtp-pw"},
            },
            headers=auth_headers,
        )
        assert resp.status_code == 200
        test_db.expire_all()
        up = _last_audit(test_db, "notification_channel.update")
        assert up is not None
        cfg = (up.context or {}).get("config") or {}
        assert cfg.get("password") == "***REDACTED***"

        resp = client.delete(
            f"/notification-channels/{sample_notification_channel.id}",
            headers=auth_headers,
        )
        assert resp.status_code == 200
        test_db.expire_all()
        delrow = _last_audit(test_db, "notification_channel.delete")
        assert delrow is not None
        assert delrow.target_id == str(sample_notification_channel.id)


@pytest.mark.integration
class TestAlertRuleAndAlertAudit:
    def test_alert_rule_crud_audited(
        self, client, test_db, auth_headers, sample_notification_channel
    ):
        # create
        resp = client.post(
            "/alert-rules",
            json={
                "name": "R1",
                "alert_type": "new_device",
                "severity": "info",
                "is_active": True,
                "notification_channel_ids": [sample_notification_channel.id],
            },
            headers=auth_headers,
        )
        assert resp.status_code == 200
        rule_id = resp.json()["id"]

        test_db.expire_all()
        c = _last_audit(test_db, "alert_rule.create")
        assert c is not None and c.target_id == str(rule_id)

        # update
        resp = client.put(
            f"/alert-rules/{rule_id}",
            json={
                "name": "R1-u",
                "alert_type": "new_device",
                "severity": "warning",
                "is_active": False,
                "notification_channel_ids": [sample_notification_channel.id],
            },
            headers=auth_headers,
        )
        assert resp.status_code == 200
        test_db.expire_all()
        u = _last_audit(test_db, "alert_rule.update")
        assert u is not None and u.target_id == str(rule_id)

        # delete
        resp = client.delete(f"/alert-rules/{rule_id}", headers=auth_headers)
        assert resp.status_code == 200
        test_db.expire_all()
        d = _last_audit(test_db, "alert_rule.delete")
        assert d is not None and d.target_id == str(rule_id)

    def test_alert_acknowledge_and_delete_audited(
        self, client, test_db, auth_headers, sample_alert
    ):
        resp = client.post(
            f"/alerts/{sample_alert.id}/acknowledge", headers=auth_headers
        )
        assert resp.status_code == 200
        test_db.expire_all()
        a = _last_audit(test_db, "alert.acknowledge")
        assert a is not None and a.target_id == str(sample_alert.id)

        resp = client.delete(f"/alerts/{sample_alert.id}", headers=auth_headers)
        assert resp.status_code == 200
        test_db.expire_all()
        d = _last_audit(test_db, "alert.delete")
        assert d is not None and d.target_id == str(sample_alert.id)


@pytest.mark.integration
class TestDeviceDeleteAudit:
    def test_device_delete_audited(self, client, test_db, auth_headers, sample_device):
        resp = client.delete(f"/devices/{sample_device.id}", headers=auth_headers)
        assert resp.status_code == 200
        test_db.expire_all()
        d = _last_audit(test_db, "device.delete")
        assert d is not None
        assert d.target_id == str(sample_device.id)
        assert (d.context or {}).get("mac_address") == sample_device.mac_address


# ============================================
# Auth login.success / login.failure audit
# ============================================


@pytest.mark.integration
class TestAuthAudit:
    def test_login_success_writes_audit(self, client, test_db, admin_user):
        from netmapper.auth import reset_login_rate_limiter

        reset_login_rate_limiter()
        resp = client.post(
            "/auth/login",
            data={"username": "test-admin", "password": "admin-pw"},
        )
        assert resp.status_code == 200
        test_db.expire_all()
        row = _last_audit(test_db, "auth.login.success")
        assert row is not None
        assert row.actor_username == "test-admin"
        assert row.actor_id == admin_user.id

    def test_failed_login_writes_audit_with_null_actor_id(self, client, test_db):
        from netmapper.auth import reset_login_rate_limiter

        reset_login_rate_limiter()
        resp = client.post(
            "/auth/login",
            data={"username": "no-such-user", "password": "whatever"},
        )
        assert resp.status_code == 401
        test_db.expire_all()
        row = _last_audit(test_db, "auth.login.failure")
        assert row is not None
        # Unknown user: a placeholder, never the typed text (people paste
        # passwords into the username field).
        assert row.actor_username == "<unknown user>"
        # actor_id is NULL - we deliberately do not bind even if a row matches.
        assert row.actor_id is None


# ============================================
# Transactional rollback safety
# ============================================


@pytest.mark.integration
class TestAuditRollsBackWithTransaction:
    """If the wrapping transaction rolls back, the AuditLog row goes with it.

    We force a constraint violation by trying to insert a Switch with a
    duplicate ip_address, in the same transaction as a manual
    ``write_audit`` call. After the rollback, neither the switch row NOR
    the audit row may survive.
    """

    def test_audit_rolls_back_on_constraint_violation(self, test_db):
        # First switch lands fine.
        test_db.add(
            Switch(
                name="S1",
                ip_address="10.99.99.1",
                username="u",
                password="p",
                device_type="hp_comware",
            )
        )
        test_db.commit()

        before = test_db.query(AuditLog).count()

        # Sequence: write_audit first (clean state, row visible in UoW),
        # then add the duplicate switch + commit. The commit's flush
        # raises IntegrityError; we rollback; the audit row MUST be gone.
        write_audit(
            test_db,
            actor_username="someone",
            action="switch.create",
            target_type="switch",
            target_id=999,
        )
        # Inside the unit-of-work the audit row is visible already.
        assert test_db.query(AuditLog).count() == before + 1

        # Now queue the duplicate switch and try to commit. Commit will
        # raise on the unique constraint - the audit row, written in the
        # SAME session, must NOT survive the rollback.
        test_db.add(
            Switch(
                name="S1-dup",
                ip_address="10.99.99.1",
                username="u",
                password="p",
                device_type="hp_comware",
            )
        )
        with pytest.raises(Exception):
            test_db.commit()
        test_db.rollback()

        assert test_db.query(AuditLog).count() == before


# ============================================
# GET /audit-log read endpoint
# ============================================


@pytest.mark.integration
class TestAuditLogReadEndpoint:
    def test_requires_admin(self, client, viewer_headers):
        resp = client.get("/audit-log", headers=viewer_headers)
        assert resp.status_code == 403

    def test_requires_auth(self, client):
        resp = client.get("/audit-log")
        assert resp.status_code == 401

    def test_returns_newest_first_and_filters(self, client, test_db, auth_headers):
        # Seed three rows directly to keep the test independent of any other
        # endpoint instrumentation. occurred_at is monotonically increasing.
        now = datetime.now(timezone.utc)
        rows = [
            AuditLog(
                actor_username="alice",
                action="switch.create",
                target_type="switch",
                target_id="1",
                occurred_at=now - timedelta(minutes=3),
            ),
            AuditLog(
                actor_username="bob",
                action="alert.delete",
                target_type="alert",
                target_id="2",
                occurred_at=now - timedelta(minutes=2),
            ),
            AuditLog(
                actor_username="alice",
                action="switch.delete",
                target_type="switch",
                target_id="1",
                occurred_at=now - timedelta(minutes=1),
            ),
        ]
        for r in rows:
            test_db.add(r)
        test_db.commit()

        # No filters: newest-first.
        resp = client.get("/audit-log", headers=auth_headers)
        assert resp.status_code == 200
        body = resp.json()
        # The conftest auth_headers fixture itself triggers an
        # auth.login.success audit row, so we just check ordering of OUR
        # seeded rows by scanning the list.
        actions_in_order = [r["action"] for r in body]
        # Newest of OUR rows is switch.delete by alice.
        assert "switch.delete" in actions_in_order
        idx_sd = actions_in_order.index("switch.delete")
        idx_ad = actions_in_order.index("alert.delete")
        idx_sc = actions_in_order.index("switch.create")
        assert idx_sd < idx_ad < idx_sc  # newest first

        # Filter by actor_username
        resp = client.get("/audit-log?actor_username=alice", headers=auth_headers)
        assert resp.status_code == 200
        alice = resp.json()
        assert all(r["actor_username"] == "alice" for r in alice)
        assert any(r["action"] == "switch.create" for r in alice)
        assert any(r["action"] == "switch.delete" for r in alice)

        # Filter by action
        resp = client.get("/audit-log?action=alert.delete", headers=auth_headers)
        assert resp.status_code == 200
        only_alert_delete = resp.json()
        assert all(r["action"] == "alert.delete" for r in only_alert_delete)

        # Filter by target_type + target_id
        resp = client.get(
            "/audit-log?target_type=switch&target_id=1", headers=auth_headers
        )
        assert resp.status_code == 200
        switch_one = resp.json()
        assert all(
            r["target_type"] == "switch" and r["target_id"] == "1" for r in switch_one
        )

    def test_limit_capped(self, client, auth_headers):
        # limit=1001 must be a 422 - FastAPI's Query(le=1000) gate.
        resp = client.get("/audit-log?limit=1001", headers=auth_headers)
        assert resp.status_code == 422
