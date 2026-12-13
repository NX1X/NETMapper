"""Tests for backend/anomaly.py.

Covers each detector with seeded data:
* device_count_spike - returns finding when growth > threshold.
* new_mac_oui_in_restricted_vlan - flags novel OUIs.
* consecutive_missed_scans - flags switches with N consecutive failures.
* POST /admin/anomaly/scan endpoint - creates Alert rows.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from netmapper.anomaly import (
    consecutive_missed_scans,
    device_count_spike,
    new_mac_oui_in_restricted_vlan,
)
from netmapper.database import Alert, Device, ScanHistory, Switch

# ---------------------------------------------------------------------------
# device_count_spike
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestDeviceCountSpike:
    def test_no_findings_when_baseline_zero(self, test_db):
        # No devices at all -> no baseline -> no finding.
        result = device_count_spike(test_db, threshold_pct=20, window_hours=24)
        assert result == []

    def test_no_findings_below_threshold(self, test_db):
        now = datetime.now(timezone.utc)
        window_start = now - timedelta(hours=24)

        # 10 baseline devices (before window).
        for i in range(10):
            d = Device(
                mac_address=f"aa:bb:cc:dd:ee:{i:02x}",
                first_seen=window_start - timedelta(hours=1),
            )
            test_db.add(d)
        # 1 new device (inside window) -> 10% growth, below 20% threshold.
        new_d = Device(
            mac_address="ff:ff:ff:ff:ff:01",
            first_seen=now - timedelta(hours=1),
        )
        test_db.add(new_d)
        test_db.commit()

        result = device_count_spike(test_db, threshold_pct=20, window_hours=24)
        assert result == []

    def test_finding_above_threshold(self, test_db):
        now = datetime.now(timezone.utc)
        window_start = now - timedelta(hours=24)

        # 5 baseline devices.
        for i in range(5):
            d = Device(
                mac_address=f"bb:bb:bb:bb:bb:{i:02x}",
                first_seen=window_start - timedelta(hours=2),
            )
            test_db.add(d)
        # 2 new devices (40% growth > 20% threshold).
        for j in range(2):
            d = Device(
                mac_address=f"cc:cc:cc:cc:cc:{j:02x}",
                first_seen=now - timedelta(hours=1),
            )
            test_db.add(d)
        test_db.commit()

        result = device_count_spike(test_db, threshold_pct=20, window_hours=24)
        assert len(result) == 1
        f = result[0]
        assert f["rule_name"] == "device_count_spike"
        assert f["severity"] == "warning"
        assert f["context"]["growth_pct"] > 20.0


# ---------------------------------------------------------------------------
# new_mac_oui_in_restricted_vlan
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestNewMacOuiInRestrictedVlan:
    def test_empty_restricted_vlans_returns_nothing(self, test_db):
        result = new_mac_oui_in_restricted_vlan(test_db, restricted_vlans=[])
        assert result == []

    def test_no_devices_returns_nothing(self, test_db):
        result = new_mac_oui_in_restricted_vlan(test_db, restricted_vlans=["10"])
        assert result == []

    def test_known_oui_no_finding(self, test_db):
        now = datetime.now(timezone.utc)
        # Two devices with same OUI in VLAN 10, first_seen different.
        d1 = Device(
            mac_address="aa:bb:cc:00:00:01",
            vlan="10",
            first_seen=now - timedelta(hours=5),
        )
        d2 = Device(
            mac_address="aa:bb:cc:00:00:02",
            vlan="10",
            first_seen=now - timedelta(minutes=5),
        )
        test_db.add_all([d1, d2])
        test_db.commit()

        result = new_mac_oui_in_restricted_vlan(test_db, restricted_vlans=["10"])
        # OUI "AABBCC" was present before the most-recent scan time -> no finding.
        assert result == []

    def test_new_oui_generates_finding(self, test_db):
        now = datetime.now(timezone.utc)
        # One existing device with OUI AABBCC.
        d_old = Device(
            mac_address="aa:bb:cc:00:00:01",
            vlan="20",
            first_seen=now - timedelta(hours=5),
        )
        # New device with entirely different OUI DD:EE:FF.
        d_new = Device(
            mac_address="dd:ee:ff:00:00:01",
            vlan="20",
            first_seen=now - timedelta(minutes=1),
        )
        test_db.add_all([d_old, d_new])
        test_db.commit()

        result = new_mac_oui_in_restricted_vlan(test_db, restricted_vlans=["20"])
        assert len(result) >= 1
        rule_names = {f["rule_name"] for f in result}
        assert "new_mac_oui_in_restricted_vlan" in rule_names


# ---------------------------------------------------------------------------
# consecutive_missed_scans
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestConsecutiveMissedScans:
    def _make_switch(self, db):
        sw = Switch(
            name="TestSW",
            ip_address="10.10.10.10",
            username="admin",
            password="pass",
            device_type="hp_comware",
        )
        db.add(sw)
        db.commit()
        db.refresh(sw)
        return sw

    def test_no_scans_returns_nothing(self, test_db):
        sw = self._make_switch(test_db)
        result = consecutive_missed_scans(test_db, sw, n=2)
        assert result == []

    def test_one_failure_no_finding(self, test_db):
        sw = self._make_switch(test_db)
        now = datetime.now(timezone.utc)
        h = ScanHistory(
            scan_id=1001,
            started_at=now - timedelta(minutes=10),
            status="failure",
            trigger="manual",
            switch_count=1,
        )
        test_db.add(h)
        test_db.commit()

        result = consecutive_missed_scans(test_db, sw, n=2)
        # Only 1 failure, need 2.
        assert result == []

    def test_two_failures_generates_finding(self, test_db):
        sw = self._make_switch(test_db)
        now = datetime.now(timezone.utc)
        for i in range(3):
            h = ScanHistory(
                scan_id=2000 + i,
                started_at=now - timedelta(minutes=10 * (3 - i)),
                status="failure",
                trigger="manual",
                switch_count=1,
            )
            test_db.add(h)
        test_db.commit()

        result = consecutive_missed_scans(test_db, sw, n=2)
        assert len(result) == 1
        f = result[0]
        assert f["rule_name"] == "consecutive_missed_scans"
        assert f["severity"] == "critical"
        assert f["target_id"] == str(sw.id)

    def test_success_between_failures_no_finding(self, test_db):
        sw = self._make_switch(test_db)
        now = datetime.now(timezone.utc)
        statuses = ["failure", "success", "failure"]
        for i, status in enumerate(statuses):
            h = ScanHistory(
                scan_id=3000 + i,
                started_at=now - timedelta(minutes=10 * (3 - i)),
                status=status,
                trigger="manual",
                switch_count=1,
            )
            test_db.add(h)
        test_db.commit()

        result = consecutive_missed_scans(test_db, sw, n=2)
        # Recent scans include a success -> not all failures.
        assert result == []


# ---------------------------------------------------------------------------
# POST /admin/anomaly/scan endpoint
# ---------------------------------------------------------------------------


@pytest.fixture
def _csrf_hdrs(client, auth_headers):
    csrf_cookie = client.cookies.get("csrf_token")
    if csrf_cookie:
        return {**auth_headers, "X-CSRF-Token": csrf_cookie}
    return auth_headers


@pytest.mark.integration
class TestAnomalyScanEndpoint:
    def test_empty_db_returns_zero_findings(self, client, auth_headers, test_db):
        csrf_cookie = client.cookies.get("csrf_token")
        hdrs = {**auth_headers}
        if csrf_cookie:
            hdrs["X-CSRF-Token"] = csrf_cookie

        resp = client.post("/admin/anomaly/scan", json={}, headers=hdrs)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert "findings_count" in data
        assert "alerts_created" in data
        assert data["findings_count"] == 0

    def test_requires_admin(self, client, viewer_headers):
        csrf_cookie = client.cookies.get("csrf_token")
        hdrs = {**viewer_headers}
        if csrf_cookie:
            hdrs["X-CSRF-Token"] = csrf_cookie
        resp = client.post("/admin/anomaly/scan", json={}, headers=hdrs)
        assert resp.status_code in (401, 403)

    def test_creates_alert_on_finding(self, client, test_db, auth_headers):
        """Seed a spike scenario and verify an Alert row is created."""
        now = datetime.now(timezone.utc)
        window_start = now - timedelta(hours=25)

        # 5 old devices.
        for i in range(5):
            d = Device(
                mac_address=f"ee:ee:ee:ee:ee:{i:02x}",
                first_seen=window_start - timedelta(hours=1),
            )
            test_db.add(d)
        # 5 new devices (100% growth -> well above 20% default).
        for j in range(5):
            d = Device(
                mac_address=f"ff:ff:ff:ff:ff:{j:02x}",
                first_seen=now - timedelta(minutes=30),
            )
            test_db.add(d)
        test_db.commit()

        csrf_cookie = client.cookies.get("csrf_token")
        hdrs = {**auth_headers}
        if csrf_cookie:
            hdrs["X-CSRF-Token"] = csrf_cookie

        resp = client.post("/admin/anomaly/scan", json={}, headers=hdrs)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["findings_count"] >= 1
        assert data["alerts_created"] == data["findings_count"]

        # Verify Alert rows were created.
        alerts = (
            test_db.query(Alert).filter(Alert.alert_type == "device_count_spike").all()
        )
        assert len(alerts) >= 1
