"""Anomaly results -> alert dispatch bridge.

When POST /admin/anomaly/scan creates Alert rows for detected anomalies,
those alerts must be dispatched to all active notification channels via the
same dispatch_alert path used by the normal alert-rule engine.

Tests:
  1. Scan with a finding dispatches to every active channel.
  2. Scan with no findings dispatches nothing.
  3. Multiple detectors firing dispatches each alert separately.
  4. Dispatch failure on one channel does not block dispatch to others.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

import pytest

from netmapper.database import Device, NotificationChannel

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
def _hdrs(client, admin_headers):
    """admin_headers merged with CSRF cookie."""
    csrf_cookie = client.cookies.get("csrf_token")
    if csrf_cookie:
        return {**admin_headers, "X-CSRF-Token": csrf_cookie}
    return dict(admin_headers)


@pytest.fixture
def webhook_channel(test_db):
    """An active webhook notification channel."""
    ch = NotificationChannel(
        name="Webhook A",
        type="webhook",
        is_active=True,
        config={"url": "https://hooks.example.com/netmapper"},
    )
    test_db.add(ch)
    test_db.commit()
    test_db.refresh(ch)
    return ch


@pytest.fixture
def second_channel(test_db):
    """A second active channel (slack) for multi-channel tests."""
    ch = NotificationChannel(
        name="Slack B",
        type="slack",
        is_active=True,
        config={"webhook_url": "https://hooks.slack.com/services/T/B/X"},
    )
    test_db.add(ch)
    test_db.commit()
    test_db.refresh(ch)
    return ch


def _seed_spike(test_db):
    """Seed a device-count-spike scenario (5 old + 5 new = 100% growth)."""
    now = datetime.now(timezone.utc)
    window_start = now - timedelta(hours=25)
    for i in range(5):
        d = Device(
            mac_address=f"aa:aa:aa:00:00:{i:02x}",
            first_seen=window_start - timedelta(hours=1),
        )
        test_db.add(d)
    for j in range(5):
        d = Device(
            mac_address=f"bb:bb:bb:00:00:{j:02x}",
            first_seen=now - timedelta(minutes=30),
        )
        test_db.add(d)
    test_db.commit()


# ---------------------------------------------------------------------------
# Test 1: scan with a finding dispatches to every active channel
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.alerting
class TestAnomalyDispatchOnFinding:
    def test_finding_triggers_dispatch_to_active_channels(
        self, client, test_db, webhook_channel, _hdrs
    ):
        """A spike finding dispatches to the one active channel."""
        _seed_spike(test_db)

        with patch(
            "netmapper.notifications.NotificationService.dispatch_alert",
            new=AsyncMock(return_value=True),
        ) as mock_dispatch:
            resp = client.post("/admin/anomaly/scan", json={}, headers=_hdrs)

        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["findings_count"] >= 1

        # dispatch_alert must have been called at least once.
        assert (
            mock_dispatch.called
        ), "dispatch_alert should have been called for each finding x channel"

    def test_no_findings_no_dispatch(self, client, test_db, webhook_channel, _hdrs):
        """Empty DB (no findings) should not call dispatch_alert at all."""
        # No seeded devices -> no spike -> no findings.
        with patch(
            "netmapper.notifications.NotificationService.dispatch_alert",
            new=AsyncMock(return_value=True),
        ) as mock_dispatch:
            resp = client.post("/admin/anomaly/scan", json={}, headers=_hdrs)

        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["findings_count"] == 0
        assert (
            not mock_dispatch.called
        ), "dispatch_alert should NOT be called when there are no findings"


# ---------------------------------------------------------------------------
# Test 2: multiple detectors dispatch each alert separately
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.alerting
class TestAnomalyMultipleDetectors:
    def test_multiple_findings_dispatch_each_separately(
        self, client, test_db, webhook_channel, second_channel, _hdrs
    ):
        """Two findings and two active channels -> four dispatch calls."""
        _seed_spike(test_db)

        # Add a restricted-VLAN OUI finding by seeding a novel OUI in VLAN 99.
        now = datetime.now(timezone.utc)
        # Existing OUI in VLAN 99 (baseline).
        test_db.add(
            Device(
                mac_address="cc:cc:cc:00:00:01",
                vlan="99",
                first_seen=now - timedelta(hours=5),
            )
        )
        # Novel OUI in VLAN 99 (new arrival).
        test_db.add(
            Device(
                mac_address="dd:dd:dd:00:00:01",
                vlan="99",
                first_seen=now - timedelta(minutes=5),
            )
        )
        test_db.commit()

        with patch(
            "netmapper.notifications.NotificationService.dispatch_alert",
            new=AsyncMock(return_value=True),
        ) as mock_dispatch:
            resp = client.post(
                "/admin/anomaly/scan",
                json={"restricted_vlans": ["99"]},
                headers=_hdrs,
            )

        assert resp.status_code == 200, resp.text
        data = resp.json()
        # Expect at least 2 findings (spike + OUI).
        assert data["findings_count"] >= 2

        # Each finding x each channel = at least findings_count * 2 calls.
        expected_min = data["findings_count"] * 2
        assert mock_dispatch.call_count >= expected_min, (
            f"Expected at least {expected_min} dispatch calls "
            f"(findings={data['findings_count']} x channels=2), "
            f"got {mock_dispatch.call_count}"
        )


# ---------------------------------------------------------------------------
# Test 3: dispatch failure on one channel does not block others
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.alerting
class TestAnomalyDispatchFailureIsolation:
    def test_one_channel_failure_does_not_block_others(
        self, client, test_db, webhook_channel, second_channel, _hdrs
    ):
        """If dispatch_alert raises for one channel, the next channel still runs."""
        _seed_spike(test_db)

        call_count = {"n": 0}

        async def _failing_first(*args, **kwargs):
            call_count["n"] += 1
            if call_count["n"] == 1:
                raise RuntimeError("channel 1 down")
            return True

        with patch(
            "netmapper.notifications.NotificationService.dispatch_alert",
            new=AsyncMock(side_effect=_failing_first),
        ):
            resp = client.post("/admin/anomaly/scan", json={}, headers=_hdrs)

        # Endpoint must still return 200 even though one channel errored.
        assert resp.status_code == 200, (
            f"Expected 200 even with one failed channel, "
            f"got {resp.status_code}: {resp.text}"
        )
        data = resp.json()
        assert data["findings_count"] >= 1

        # Both channels should have been attempted (call_count >= 2).
        assert call_count["n"] >= 2, (
            f"Expected at least 2 dispatch attempts (one per channel), "
            f"got {call_count['n']}"
        )
