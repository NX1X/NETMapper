"""PagerDuty auto-resolve on alert acknowledgement.

When POST /alerts/{id}/acknowledge is called:
  - If there are active PagerDuty channels, send_pagerduty is called with
    event_action="resolve" for each.
  - If there are no PagerDuty channels, the ack still succeeds.
  - If PagerDuty returns an error, the ack endpoint still returns 200.

The dedup_key used in the resolve event must match the format used in the
original trigger: "<rule_id>:<target_id>" with 0 for missing values.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from netmapper.database import Alert, NotificationChannel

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
def _csrf(client, admin_headers):
    """Merge the CSRF cookie value into admin_headers."""
    csrf_cookie = client.cookies.get("csrf_token")
    if csrf_cookie:
        return {**admin_headers, "X-CSRF-Token": csrf_cookie}
    return admin_headers


@pytest.fixture
def unacked_alert(test_db):
    """A persisted unacknowledged Alert with no rule FK."""
    alert = Alert(
        alert_type="new_device",
        severity="high",
        title="Unacked Alert",
        message="Device appeared",
        is_acknowledged=False,
    )
    test_db.add(alert)
    test_db.commit()
    test_db.refresh(alert)
    return alert


@pytest.fixture
def pd_channel(test_db):
    """An active PagerDuty notification channel."""
    ch = NotificationChannel(
        name="PD On-Call",
        type="pagerduty",
        is_active=True,
        config={"routing_key": "abc123def456abc123def456abc12345"},
    )
    test_db.add(ch)
    test_db.commit()
    test_db.refresh(ch)
    return ch


@pytest.fixture
def inactive_pd_channel(test_db):
    """An inactive PagerDuty notification channel (should not be called)."""
    ch = NotificationChannel(
        name="PD Inactive",
        type="pagerduty",
        is_active=False,
        config={"routing_key": "zzz000zzz000zzz000zzz000zzz00000"},
    )
    test_db.add(ch)
    test_db.commit()
    test_db.refresh(ch)
    return ch


# ---------------------------------------------------------------------------
# Test 1: ack with a PagerDuty channel calls send_pagerduty(resolve)
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.alerting
class TestPagerDutyResolveOnAck:
    def test_ack_with_pd_channel_calls_resolve(
        self, client, test_db, unacked_alert, pd_channel, admin_headers
    ):
        """Acking an alert triggers send_pagerduty with event_action=resolve."""
        csrf_cookie = client.cookies.get("csrf_token")
        hdrs = {**admin_headers}
        if csrf_cookie:
            hdrs["X-CSRF-Token"] = csrf_cookie

        with patch(
            "netmapper.notifications.NotificationService.send_pagerduty",
            new=AsyncMock(return_value=True),
        ) as mock_pd:
            resp = client.post(f"/alerts/{unacked_alert.id}/acknowledge", headers=hdrs)

        assert resp.status_code == 200, resp.text
        # send_pagerduty must have been called at least once with resolve.
        assert mock_pd.called, "send_pagerduty should have been called"
        call_kwargs = mock_pd.call_args.kwargs
        assert (
            call_kwargs.get("event_action") == "resolve"
        ), f"expected event_action='resolve', got {call_kwargs.get('event_action')!r}"

    def test_ack_with_no_pd_channels_succeeds(
        self, client, test_db, unacked_alert, admin_headers
    ):
        """Acking an alert with no PagerDuty channels does not fail."""
        # Ensure no PD channels exist (fixture has none).
        csrf_cookie = client.cookies.get("csrf_token")
        hdrs = {**admin_headers}
        if csrf_cookie:
            hdrs["X-CSRF-Token"] = csrf_cookie

        resp = client.post(f"/alerts/{unacked_alert.id}/acknowledge", headers=hdrs)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert "acknowledged" in data.get("message", "").lower()

    def test_ack_pd_resolve_failure_does_not_500(
        self, client, test_db, unacked_alert, pd_channel, admin_headers
    ):
        """A PagerDuty 500 during resolve must not cause the ack to return 500."""
        csrf_cookie = client.cookies.get("csrf_token")
        hdrs = {**admin_headers}
        if csrf_cookie:
            hdrs["X-CSRF-Token"] = csrf_cookie

        with patch(
            "netmapper.notifications.NotificationService.send_pagerduty",
            new=AsyncMock(side_effect=RuntimeError("PD down")),
        ):
            resp = client.post(f"/alerts/{unacked_alert.id}/acknowledge", headers=hdrs)

        # Must still succeed - PagerDuty failure is non-fatal.
        assert (
            resp.status_code == 200
        ), f"Expected 200 even on PD failure, got {resp.status_code}: {resp.text}"
