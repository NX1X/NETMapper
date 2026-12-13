"""Alert-rule dry-run and webhook secret revocation tests.

Covers:
  - GET /alert-rules/{id}/dry-run predicts per-channel outcomes
    without sending anything. Suppression reasons compose:
    rule_inactive, channel_inactive, throttled, quiet_hours,
    rate_capped. Read-only - reads but never writes throttle /
    rate state. Returns 404 for an unknown rule.
  - POST /admin/organization/webhook-secret/revoke-previous.

These tests use the shared client / test_db / auth_headers fixtures from
conftest.py and add a small alert-rule + channel factory inline.
"""

from __future__ import annotations


import pytest

from netmapper.database import (
    AlertRule,
    AuditLog,
    NotificationChannel,
    OrganizationSettings,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_channel(
    test_db,
    *,
    name: str,
    is_active: bool = True,
    quiet_start: str | None = None,
    quiet_end: str | None = None,
) -> NotificationChannel:
    ch = NotificationChannel(
        name=name,
        type="email",
        is_active=is_active,
        config={"to": f"{name}@example.com"},
        quiet_hours_start=quiet_start,
        quiet_hours_end=quiet_end,
    )
    test_db.add(ch)
    test_db.commit()
    test_db.refresh(ch)
    return ch


def _make_rule(
    test_db,
    *,
    name: str,
    channel_ids: list[int],
    is_active: bool = True,
    throttle: int | None = None,
) -> AlertRule:
    rule = AlertRule(
        name=name,
        alert_type="device_offline",
        severity="warning",
        is_active=is_active,
        notification_channel_ids=channel_ids,
        conditions={},
        throttle_per_minute=throttle,
    )
    test_db.add(rule)
    test_db.commit()
    test_db.refresh(rule)
    return rule


# ---------------------------------------------------------------------------
# Alert-rule dry-run
# ---------------------------------------------------------------------------


@pytest.mark.alerting
class TestAlertRuleDryRun:
    """POST-without-side-effects predictive endpoint for notification rules."""

    def test_returns_404_for_unknown_rule(self, client, auth_headers):
        resp = client.post("/alert-rules/999999/dry-run", headers=auth_headers)
        assert resp.status_code == 404

    def test_all_active_no_constraints_would_fire(self, client, test_db, auth_headers):
        ch = _make_channel(test_db, name="ch-a")
        rule = _make_rule(test_db, name="rule-a", channel_ids=[ch.id])

        resp = client.post(f"/alert-rules/{rule.id}/dry-run", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["rule_id"] == rule.id
        assert body["rule_active"] is True
        assert body["would_fire_count"] == 1
        assert body["suppressed_count"] == 0
        ch_verdict = body["channels"][0]
        assert ch_verdict["would_fire"] is True
        assert ch_verdict["suppressed_by"] == []
        assert ch_verdict["channel_name"] == "ch-a"

    def test_inactive_channel_is_suppressed(self, client, test_db, auth_headers):
        ch = _make_channel(test_db, name="ch-off", is_active=False)
        rule = _make_rule(test_db, name="rule-b", channel_ids=[ch.id])

        resp = client.post(f"/alert-rules/{rule.id}/dry-run", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["would_fire_count"] == 0
        assert body["suppressed_count"] == 1
        assert "channel_inactive" in body["channels"][0]["suppressed_by"]

    def test_inactive_rule_suppresses_every_channel(
        self, client, test_db, auth_headers
    ):
        ch1 = _make_channel(test_db, name="ch-1")
        ch2 = _make_channel(test_db, name="ch-2")
        rule = _make_rule(
            test_db, name="rule-off", channel_ids=[ch1.id, ch2.id], is_active=False
        )

        resp = client.post(f"/alert-rules/{rule.id}/dry-run", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["rule_active"] is False
        assert body["would_fire_count"] == 0
        assert body["suppressed_count"] == 2
        for ch_verdict in body["channels"]:
            assert "rule_inactive" in ch_verdict["suppressed_by"]

    def test_missing_channel_id_is_reported_as_missing(
        self, client, test_db, auth_headers
    ):
        # Channel id 9999 does not exist; the rule references it anyway.
        rule = _make_rule(test_db, name="rule-missing", channel_ids=[9999])

        resp = client.post(f"/alert-rules/{rule.id}/dry-run", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["would_fire_count"] == 0
        ch_verdict = body["channels"][0]
        assert ch_verdict["channel_id"] == 9999
        assert ch_verdict["channel_name"] is None
        assert "channel_missing" in ch_verdict["suppressed_by"]

    def test_dry_run_does_not_consume_throttle_budget(
        self, client, test_db, auth_headers
    ):
        # Make a rule with throttle=1 (one delivery per minute). The dry-run
        # must not record a delivery, so two consecutive dry-runs both report
        # would_fire=True.
        from netmapper.notifications import _throttle_state

        ch = _make_channel(test_db, name="ch-throttle")
        rule = _make_rule(
            test_db, name="rule-throttle", channel_ids=[ch.id], throttle=1
        )

        # Clear shared throttle state for isolation.
        _throttle_state.clear()

        r1 = client.post(f"/alert-rules/{rule.id}/dry-run", headers=auth_headers)
        r2 = client.post(f"/alert-rules/{rule.id}/dry-run", headers=auth_headers)
        assert r1.status_code == 200 and r2.status_code == 200
        assert r1.json()["would_fire_count"] == 1
        assert r2.json()["would_fire_count"] == 1


# ---------------------------------------------------------------------------
# Webhook signing secret: revoke the previous secret
# ---------------------------------------------------------------------------


@pytest.mark.notification_channels
class TestWebhookSecretRevokePrevious:
    """POST /admin/organization/webhook-secret/revoke-previous."""

    def test_admin_only(self, client, viewer_headers):
        resp = client.post(
            "/admin/organization/webhook-secret/revoke-previous",
            headers=viewer_headers,
        )
        assert resp.status_code == 403, resp.text

    def test_clears_previous_secret_when_set(self, client, test_db, auth_headers):
        row = test_db.query(OrganizationSettings).filter_by(id=1).first()
        if row is None:
            row = OrganizationSettings(id=1, name="Test Org")
            test_db.add(row)
        row.org_webhook_secret_prev = "old-secret-value"
        test_db.commit()

        resp = client.post(
            "/admin/organization/webhook-secret/revoke-previous",
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text

        # Confirm the column was cleared on the live row.
        test_db.expire_all()
        row2 = test_db.query(OrganizationSettings).filter_by(id=1).first()
        assert row2.org_webhook_secret_prev is None

    def test_idempotent_when_no_previous_set(self, client, test_db, auth_headers):
        # No previous secret configured at all. Call should still return 200.
        resp = client.post(
            "/admin/organization/webhook-secret/revoke-previous",
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text

        # Audit row written records had_previous_secret=False.
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "organization.webhook_secret_prev_revoked")
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert row is not None
        assert (row.context or {}).get("prior_value_was_set") is False
