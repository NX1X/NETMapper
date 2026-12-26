"""Partial scans (``switch_ids`` scope) must not treat other switches as gone.

Covers:
* The offline pass of a scoped scan judges only devices on the scanned
  switches. Devices on switches outside the scope stay online, and legacy
  devices with no switch are left alone.
* ``device.offline`` alert rules fire only for devices in the scope.
* The same through ``POST /scan`` with ``switch_ids`` (background path).
* ``consecutive_missed_scans`` counts only scans whose scope covered the
  switch.
* ``GET /scans/{a}/diff/{b}`` does not list devices on switches outside the
  other scan's scope as added or removed.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from netmapper.anomaly import consecutive_missed_scans
from netmapper.database import (
    Alert,
    AlertRule,
    Device,
    DeviceObservation,
    ScanHistory,
    Switch,
)

MAC_A = "aa:00:00:00:00:01"  # on SW1
MAC_B = "aa:00:00:00:00:02"  # on SW2
MAC_LEGACY = "aa:00:00:00:00:03"  # no switch


@pytest.fixture(autouse=True)
def dispatch_mock():
    mock = AsyncMock(return_value=True)
    with patch("netmapper.notifications.NotificationService.dispatch_alert", new=mock):
        yield mock


@pytest.fixture(autouse=True)
def vendor_lookup():
    with patch("netmapper.main.get_vendor_from_mac", return_value="Acme Networks"):
        yield


def _switch(db, name, ip) -> int:
    sw = Switch(
        name=name,
        ip_address=ip,
        username="admin",
        password="pw",
        device_type="hp_comware",
        is_active=True,
    )
    db.add(sw)
    db.commit()
    return sw.id


def _dev(mac, port="Gi1/0/1"):
    return {
        "mac_address": mac,
        "ip_address": None,
        "port": port,
        "vlan": 10,
        "hostname": f"host-{mac[-2:]}",
    }


def _factory(plan: Dict[str, object]):
    def _create(**kwargs):
        scanner = MagicMock()
        scanner.get_device_info.return_value = {}
        scanner._last_neighbors = []
        result = plan.get(kwargs["host"], [])
        if isinstance(result, BaseException):
            scanner.scan.side_effect = result
        else:
            scanner.scan.return_value = list(result)
            scanner._last_arp_count = len(result)
        return scanner

    return _create


def _scan(db, plan: Dict[str, object], switch_ids: Optional[List[int]] = None):
    from netmapper import main

    with patch("netmapper.main.ScannerFactory") as factory:
        factory.create.side_effect = _factory(plan)
        main._run_scan(db, actor=None, trigger="scheduled", switch_ids=switch_ids)
    db.expire_all()


def _device(db, mac) -> Device:
    db.expire_all()
    return db.query(Device).filter(Device.mac_address == mac).one()


def _offline_macs(db) -> List[str]:
    db.expire_all()
    return sorted(
        o.mac_address
        for o in db.query(DeviceObservation)
        .filter(DeviceObservation.event_type == "offline")
        .all()
    )


def _rule(db, alert_type) -> int:
    rule = AlertRule(
        name=f"rule {alert_type}",
        alert_type=alert_type,
        severity="warning",
        is_active=True,
        notification_channel_ids=[],
    )
    db.add(rule)
    db.commit()
    return rule.id


def _two_switches_seeded(db):
    """SW1 with MAC_A, SW2 with MAC_B, after one full scan."""
    sw1 = _switch(db, "SW1", "10.0.0.1")
    sw2 = _switch(db, "SW2", "10.0.0.2")
    _scan(db, {"10.0.0.1": [_dev(MAC_A)], "10.0.0.2": [_dev(MAC_B)]})
    assert _device(db, MAC_A).is_active
    assert _device(db, MAC_B).is_active
    return sw1, sw2


# ============================================
# Offline pass and device.offline rules
# ============================================


class TestPartialScanOfflinePass:
    def test_out_of_scope_devices_stay_online(self, test_db):
        sw1, _sw2 = _two_switches_seeded(test_db)

        # Scan only SW1, which still sees MAC_A. SW2 was not scanned.
        _scan(test_db, {"10.0.0.1": [_dev(MAC_A)]}, switch_ids=[sw1])

        assert _device(test_db, MAC_B).is_active is True
        assert _offline_macs(test_db) == []

    def test_in_scope_device_can_go_offline(self, test_db):
        sw1, _sw2 = _two_switches_seeded(test_db)

        # SW1 no longer sees MAC_A: only MAC_A goes offline.
        _scan(test_db, {"10.0.0.1": []}, switch_ids=[sw1])

        assert _device(test_db, MAC_A).is_active is False
        assert _device(test_db, MAC_B).is_active is True
        assert _offline_macs(test_db) == [MAC_A]

    def test_legacy_device_without_switch_left_alone(self, test_db):
        sw1, _sw2 = _two_switches_seeded(test_db)
        test_db.add(Device(mac_address=MAC_LEGACY, is_active=True, switch_id=None))
        test_db.commit()

        _scan(test_db, {"10.0.0.1": [_dev(MAC_A)]}, switch_ids=[sw1])

        assert _device(test_db, MAC_LEGACY).is_active is True
        assert _offline_macs(test_db) == []

    def test_full_scan_still_judges_legacy_device(self, test_db):
        _two_switches_seeded(test_db)
        test_db.add(Device(mac_address=MAC_LEGACY, is_active=True, switch_id=None))
        test_db.commit()

        _scan(test_db, {"10.0.0.1": [_dev(MAC_A)], "10.0.0.2": [_dev(MAC_B)]})

        assert _device(test_db, MAC_LEGACY).is_active is False
        assert _offline_macs(test_db) == [MAC_LEGACY]

    def test_device_offline_rule_fires_only_in_scope(self, test_db):
        sw1, _sw2 = _two_switches_seeded(test_db)
        rid = _rule(test_db, "device.offline")

        # Out-of-scope devices produce no alert.
        _scan(test_db, {"10.0.0.1": [_dev(MAC_A)]}, switch_ids=[sw1])
        test_db.expire_all()
        assert test_db.query(Alert).filter(Alert.alert_rule_id == rid).count() == 0

        # The in-scope device that is gone produces one alert.
        _scan(test_db, {"10.0.0.1": []}, switch_ids=[sw1])
        test_db.expire_all()
        alerts = test_db.query(Alert).filter(Alert.alert_rule_id == rid).all()
        assert len(alerts) == 1
        assert alerts[0].context["mac_address"] == MAC_A

    def test_scoped_post_scan_keeps_other_switches_online(
        self, client, test_db, auth_headers
    ):
        sw1, _sw2 = _two_switches_seeded(test_db)
        rid = _rule(test_db, "device.offline")

        with (
            patch("netmapper.main.SessionLocal", return_value=test_db),
            patch("netmapper.main.ScannerFactory") as factory,
        ):
            factory.create.side_effect = _factory({"10.0.0.1": [_dev(MAC_A)]})
            resp = client.post(
                "/scan", headers=auth_headers, json={"switch_ids": [sw1]}
            )

        assert resp.status_code == 202, resp.text
        scan_id = resp.json()["scan_id"]
        test_db.expire_all()
        history = test_db.query(ScanHistory).filter_by(scan_id=scan_id).one()
        assert history.status == "success"
        assert history.switch_ids == [sw1]
        assert history.switch_count == 1
        assert _device(test_db, MAC_B).is_active is True
        assert _offline_macs(test_db) == []
        assert test_db.query(Alert).filter(Alert.alert_rule_id == rid).count() == 0


# ============================================
# consecutive_missed_scans
# ============================================


class TestConsecutiveMissedScansScope:
    def _history(self, db, scan_id, minutes_ago, status, switch_ids=None):
        db.add(
            ScanHistory(
                scan_id=scan_id,
                started_at=datetime.now(timezone.utc) - timedelta(minutes=minutes_ago),
                status=status,
                trigger="manual",
                switch_count=len(switch_ids) if switch_ids else 2,
                switch_ids=switch_ids,
            )
        )
        db.commit()

    def test_failed_scans_of_other_switch_do_not_flag(self, test_db):
        sw1 = _switch(test_db, "SW1", "10.0.0.1")
        sw2 = _switch(test_db, "SW2", "10.0.0.2")
        self._history(test_db, 1, 30, "success")
        self._history(test_db, 2, 20, "failure", [sw2])
        self._history(test_db, 3, 10, "failure", [sw2])

        sw1_row = test_db.get(Switch, sw1)
        sw2_row = test_db.get(Switch, sw2)
        assert consecutive_missed_scans(test_db, sw1_row, n=2) == []
        found = consecutive_missed_scans(test_db, sw2_row, n=2)
        assert len(found) == 1
        assert found[0]["target_id"] == str(sw2)

    def test_success_of_other_switch_does_not_hide_failures(self, test_db):
        sw1 = _switch(test_db, "SW1", "10.0.0.1")
        sw2 = _switch(test_db, "SW2", "10.0.0.2")
        self._history(test_db, 1, 30, "failure")
        self._history(test_db, 2, 20, "failure", [sw1])
        # A newer successful scan of SW2 only says nothing about SW1.
        self._history(test_db, 3, 10, "success", [sw2])

        sw1_row = test_db.get(Switch, sw1)
        assert len(consecutive_missed_scans(test_db, sw1_row, n=2)) == 1


# ============================================
# Scan diff
# ============================================


class TestScanDiffScope:
    def _setup(self, db):
        sw1 = _switch(db, "SW1", "10.0.0.1")
        sw2 = _switch(db, "SW2", "10.0.0.2")
        devs = {}
        for mac, sid in ((MAC_A, sw1), (MAC_B, sw2)):
            d = Device(mac_address=mac, is_active=True, switch_id=sid, port="Gi1")
            db.add(d)
            devs[mac] = d
        db.commit()
        return sw1, sw2, devs

    def _history(self, db, scan_id, switch_ids):
        db.add(
            ScanHistory(
                scan_id=scan_id,
                started_at=datetime.now(timezone.utc),
                status="success",
                trigger="manual",
                switch_count=len(switch_ids) if switch_ids else 2,
                switches_done=len(switch_ids) if switch_ids else 2,
                switch_ids=switch_ids,
            )
        )
        db.commit()

    def _obs(self, db, scan_id, device, switch_id):
        db.add(
            DeviceObservation(
                scan_id=scan_id,
                device_id=device.id,
                mac_address=device.mac_address,
                switch_id=switch_id,
                port="Gi1",
                event_type="new",
                observed_at=datetime.now(timezone.utc),
            )
        )
        db.commit()

    def test_partial_scan_b_does_not_remove_other_switches(
        self, client, test_db, auth_headers
    ):
        sw1, sw2, devs = self._setup(test_db)
        self._history(test_db, 5001, None)
        self._history(test_db, 5002, [sw1])
        self._obs(test_db, 5001, devs[MAC_A], sw1)
        self._obs(test_db, 5001, devs[MAC_B], sw2)

        resp = client.get("/scans/5001/diff/5002", headers=auth_headers)

        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert [e["mac_address"] for e in data["removed"]] == [MAC_A]
        assert data["out_of_scope_count"] == 1
        assert data["scan_a"]["switch_ids"] is None
        assert data["scan_b"]["switch_ids"] == [sw1]

    def test_partial_scan_a_does_not_add_other_switches(
        self, client, test_db, auth_headers
    ):
        sw1, sw2, devs = self._setup(test_db)
        self._history(test_db, 6001, [sw1])
        self._history(test_db, 6002, None)
        self._obs(test_db, 6002, devs[MAC_A], sw1)
        self._obs(test_db, 6002, devs[MAC_B], sw2)

        resp = client.get("/scans/6001/diff/6002", headers=auth_headers)

        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert [e["mac_address"] for e in data["added"]] == [MAC_A]
        assert data["removed"] == []
        assert data["out_of_scope_count"] == 1

    def test_full_scans_unchanged(self, client, test_db, auth_headers):
        sw1, sw2, devs = self._setup(test_db)
        self._history(test_db, 7001, None)
        self._history(test_db, 7002, None)
        self._obs(test_db, 7001, devs[MAC_B], sw2)

        resp = client.get("/scans/7001/diff/7002", headers=auth_headers)

        data = resp.json()
        assert [e["mac_address"] for e in data["removed"]] == [MAC_B]
        assert data["out_of_scope_count"] == 0
