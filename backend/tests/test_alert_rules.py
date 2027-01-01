"""Tests for the alert rule evaluator (``netmapper.alert_rules``).

Covers:
* Type mapping: canonical types, aliases, unsupported types.
* Each supported type fires from a real ``_run_scan`` with a mocked scanner.
* Conditions: vlans, switch_ids, vendor null, unknown keys ignored.
* The cap per rule per run, with one summary alert.
* No device.new alerts on the first successful scan.
* minutes_offline: time based, once per offline period.
* scan.failed, switch.unreachable and credential.decrypt_failed dedupe.
* An evaluator error never fails the scan.
* Dispatch goes only to the rule's active channels, with rule_id.
* API: supported flag, 422 on unknown types, GET /alert-rule-types.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from netmapper import alert_rules
from netmapper.crypto import DecryptionError
from netmapper.database import (
    Alert,
    AlertRule,
    Device,
    NotificationChannel,
    ScanHistory,
    Switch,
)
from netmapper.scanners.base_scanner import ScannerError

# ============================================
# Helpers
# ============================================


@pytest.fixture(autouse=True)
def dispatch_mock():
    """Replace the real channel send; record each dispatch_alert call."""
    mock = AsyncMock(return_value=True)
    with patch("netmapper.notifications.NotificationService.dispatch_alert", new=mock):
        yield mock


VENDORS: Dict[str, str] = {}


@pytest.fixture(autouse=True)
def vendor_lookup():
    VENDORS.clear()
    with patch(
        "netmapper.main.get_vendor_from_mac",
        side_effect=lambda mac: VENDORS.get(mac, "Acme Networks"),
    ):
        yield


def _switch(db, name="SW1", ip="10.0.0.1") -> int:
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


def _channel(db, name="Ops", active=True) -> int:
    ch = NotificationChannel(
        name=name,
        type="webhook",
        is_active=active,
        config={"url": "https://hooks.example.com/x"},
    )
    db.add(ch)
    db.commit()
    return ch.id


def _rule(db, alert_type, conditions=None, channels=None, severity="warning"):
    rule = AlertRule(
        name=f"rule {alert_type}",
        alert_type=alert_type,
        severity=severity,
        is_active=True,
        notification_channel_ids=channels or [],
        conditions=conditions,
    )
    db.add(rule)
    db.commit()
    return rule.id


def _dev(mac, port="Gi1/0/1", vlan=10, ip=None, hostname=None):
    return {
        "mac_address": mac,
        "ip_address": ip,
        "port": port,
        "vlan": vlan,
        "hostname": hostname or f"host-{mac[-2:]}",
    }


def _scan(
    db,
    plan: Dict[str, object],
    arp: Optional[Dict[str, object]] = None,
    switch_ids: Optional[List[int]] = None,
):
    """Run one scan. ``plan`` maps switch IP to a device list or an exception.

    ``arp`` maps switch IP to the ARP entry count the scanner reports; the
    default is the number of devices.
    """
    from netmapper import main

    def _create(**kwargs):
        scanner = MagicMock()
        scanner.get_device_info.return_value = {}
        scanner._last_neighbors = []
        result = plan.get(kwargs["host"], [])
        if isinstance(result, BaseException):
            scanner.scan.side_effect = result
        else:
            scanner.scan.return_value = list(result)
            scanner._last_arp_count = (arp or {}).get(kwargs["host"], len(result))
        return scanner

    with patch("netmapper.main.ScannerFactory") as factory:
        factory.create.side_effect = _create
        main._run_scan(db, actor=None, trigger="scheduled", switch_ids=switch_ids)
    db.expire_all()


def _alerts(db, rule_id=None) -> List[Alert]:
    db.expire_all()
    q = db.query(Alert).order_by(Alert.id)
    if rule_id is not None:
        q = q.filter(Alert.alert_rule_id == rule_id)
    return q.all()


def _seed(db, devices=None, ip="10.0.0.1"):
    """A first successful scan, so later scans are not "first"."""
    _scan(db, {ip: devices or []})


# ============================================
# Type mapping
# ============================================


class TestTypeMapping:
    @pytest.mark.parametrize(
        "raw,canonical",
        [
            ("new_device", "device.new"),
            ("device.new", "device.new"),
            ("Device-New", "device.new"),
            ("device_offline", "device.offline"),
            ("device.offline", "device.offline"),
            ("device.online", "device.online"),
            ("device.moved", "device.moved"),
            ("mac_moved", "device.moved"),
            ("device.moved_port", "device.moved_port"),
            ("device.ip_changed", "device.ip_changed"),
            ("ip_changed", "device.ip_changed"),
            ("scan.failed", "scan.failed"),
            ("switch.unreachable", "switch.unreachable"),
            ("credential.decrypt_failed", "credential.decrypt_failed"),
        ],
    )
    def test_aliases(self, raw, canonical):
        assert alert_rules.canonical_type(raw) == canonical
        assert alert_rules.is_supported(raw)

    @pytest.mark.parametrize("raw", ["arp.shrink", "test", "", None, "anomaly"])
    def test_unsupported(self, raw):
        assert alert_rules.canonical_type(raw) is None
        assert not alert_rules.is_supported(raw)

    def test_supported_types_listing(self):
        types = {t["type"]: t for t in alert_rules.supported_types()}
        assert set(types) == set(alert_rules.SUPPORTED_ALERT_TYPES)
        assert "new_device" in types["device.new"]["aliases"]
        assert "minutes_offline" in types["device.offline"]["conditions"]

    def test_unreachable_error_detection(self):
        assert alert_rules.is_unreachable_error("Could not connect to 10.0.0.1")
        assert alert_rules.is_unreachable_error("SSH timed out")
        assert not alert_rules.is_unreachable_error("Could not connect", "host_key")
        assert not alert_rules.is_unreachable_error("Unsupported device type")
        assert not alert_rules.is_unreachable_error(None)


# ============================================
# Device events from a real scan
# ============================================


@pytest.mark.integration
class TestDeviceRules:
    def test_new_device_skipped_on_first_scan(self, test_db):
        _switch(test_db)
        rid = _rule(test_db, "new_device")
        _scan(test_db, {"10.0.0.1": [_dev("aa:00:00:00:00:01")]})
        assert _alerts(test_db, rid) == []

    def test_scoped_first_scan_then_full_scan_does_not_flood(self, test_db):
        a = _switch(test_db, "SW-A", "10.0.0.1")
        _switch(test_db, "SW-B", "10.0.0.2")
        rid = _rule(test_db, "device.new")
        on_a = [_dev("aa:00:00:00:00:01")]
        on_b = [_dev(f"bb:00:00:00:00:{i:02x}") for i in range(1, 6)]

        # First scan ever covers SW-A only.
        _scan(test_db, {"10.0.0.1": on_a}, switch_ids=[a])
        assert _alerts(test_db, rid) == []

        # The first full scan is SW-B's baseline: its devices do not fire.
        _scan(test_db, {"10.0.0.1": on_a, "10.0.0.2": on_b})
        assert _alerts(test_db, rid) == []

        # Later, a really new device on SW-B fires.
        _scan(
            test_db,
            {"10.0.0.1": on_a, "10.0.0.2": on_b + [_dev("bb:00:00:00:00:99")]},
        )
        alerts = _alerts(test_db, rid)
        assert [x.context["mac_address"] for x in alerts] == ["bb:00:00:00:00:99"]

    def test_switch_added_later_is_baselined_on_its_first_scan(self, test_db):
        _switch(test_db, "SW-A", "10.0.0.1")
        _seed(test_db, [_dev("aa:00:00:00:00:01")])
        rid = _rule(test_db, "device.new")

        _switch(test_db, "SW-B", "10.0.0.2")
        on_b = [_dev(f"bb:00:00:00:00:{i:02x}") for i in range(1, 4)]
        _scan(
            test_db,
            {
                "10.0.0.1": [_dev("aa:00:00:00:00:01"), _dev("aa:00:00:00:00:02")],
                "10.0.0.2": on_b,
            },
        )
        # Only the new device on the baselined SW-A fires.
        alerts = _alerts(test_db, rid)
        assert [x.context["mac_address"] for x in alerts] == ["aa:00:00:00:00:02"]

    def test_switch_that_failed_after_its_baseline_still_fires(self, test_db):
        _switch(test_db, "SW-A", "10.0.0.1")
        _switch(test_db, "SW-B", "10.0.0.2")
        rid = _rule(test_db, "device.new")
        on_b = [_dev("bb:00:00:00:00:01")]
        _scan(test_db, {"10.0.0.1": [], "10.0.0.2": on_b})
        _scan(test_db, {"10.0.0.2": ScannerError("Could not connect")})
        assert _alerts(test_db, rid) == []

        # SW-B's last scan failed, but it had a baseline scan before.
        _scan(test_db, {"10.0.0.2": on_b + [_dev("bb:00:00:00:00:02")]})
        alerts = _alerts(test_db, rid)
        assert [x.context["mac_address"] for x in alerts] == ["bb:00:00:00:00:02"]

    def test_new_device_fires_and_dispatches_to_rule_channels(
        self, test_db, dispatch_mock
    ):
        _switch(test_db)
        _seed(test_db)
        ch_on = _channel(test_db, "on")
        ch_off = _channel(test_db, "off", active=False)
        ch_other = _channel(test_db, "other")
        rid = _rule(
            test_db, "device.new", channels=[ch_on, ch_off], severity="critical"
        )
        _rule(test_db, "device.online", channels=[ch_other])

        _scan(test_db, {"10.0.0.1": [_dev("aa:00:00:00:00:01", ip="10.1.1.5")]})

        alerts = _alerts(test_db, rid)
        assert len(alerts) == 1
        a = alerts[0]
        dev = test_db.query(Device).one()
        assert a.device_id == dev.id
        assert a.alert_type == "device.new"
        assert a.severity == "critical"
        assert "aa:00:00:00:00:01" in a.message
        assert a.context["why"]["source"] == "alert_rule"
        assert a.context["why"]["rule"]["id"] == rid
        assert a.context["why"]["summary"]

        assert dispatch_mock.await_count == 1
        kwargs = dispatch_mock.await_args.kwargs
        assert kwargs["channel"].id == ch_on
        assert kwargs["rule_id"] == rid
        assert kwargs["alert_id"] == a.id

    def test_vendor_null_means_unknown_vendor_only(self, test_db):
        _switch(test_db)
        _seed(test_db)
        VENDORS["aa:00:00:00:00:02"] = "Unknown"
        rid = _rule(test_db, "device.new", conditions={"vendor": None})
        _scan(
            test_db,
            {"10.0.0.1": [_dev("aa:00:00:00:00:01"), _dev("aa:00:00:00:00:02")]},
        )
        alerts = _alerts(test_db, rid)
        assert [a.context["mac_address"] for a in alerts] == ["aa:00:00:00:00:02"]

    def test_vlan_and_switch_filters(self, test_db):
        s1 = _switch(test_db, "SW1", "10.0.0.1")
        _switch(test_db, "SW2", "10.0.0.2")
        _seed(test_db)
        r_vlan = _rule(test_db, "device.new", conditions={"vlans": [20]})
        r_sw = _rule(test_db, "device.new", conditions={"switch_ids": [s1]})
        _scan(
            test_db,
            {
                "10.0.0.1": [_dev("aa:00:00:00:00:01", vlan=10)],
                "10.0.0.2": [_dev("aa:00:00:00:00:02", vlan=20)],
            },
        )
        assert [a.context["mac_address"] for a in _alerts(test_db, r_vlan)] == [
            "aa:00:00:00:00:02"
        ]
        assert [a.context["mac_address"] for a in _alerts(test_db, r_sw)] == [
            "aa:00:00:00:00:01"
        ]

    def test_unknown_condition_key_is_ignored(self, test_db):
        _switch(test_db)
        _seed(test_db)
        rid = _rule(test_db, "device.new", conditions={"colour": "blue"})
        _scan(test_db, {"10.0.0.1": [_dev("aa:00:00:00:00:01")]})
        assert len(_alerts(test_db, rid)) == 1

    def test_offline_and_online(self, test_db):
        _switch(test_db)
        _seed(test_db, [_dev("aa:00:00:00:00:01")])
        r_off = _rule(test_db, "device_offline")
        r_on = _rule(test_db, "device.online")

        _scan(test_db, {"10.0.0.1": []})
        off = _alerts(test_db, r_off)
        assert len(off) == 1 and off[0].alert_type == "device.offline"
        assert off[0].context["switch_id"] is not None  # last known switch

        _scan(test_db, {"10.0.0.1": [_dev("aa:00:00:00:00:01")]})
        assert len(_alerts(test_db, r_on)) == 1
        assert len(_alerts(test_db, r_off)) == 1

    def test_moved_switch_versus_moved_port(self, test_db):
        _switch(test_db, "SW1", "10.0.0.1")
        _switch(test_db, "SW2", "10.0.0.2")
        _seed(
            test_db,
            [
                _dev("aa:00:00:00:00:01", port="p1"),
                _dev("aa:00:00:00:00:02", port="p2"),
            ],
        )
        r_sw = _rule(test_db, "device.moved")
        r_port = _rule(test_db, "device.moved_port")

        _scan(
            test_db,
            {
                "10.0.0.1": [_dev("aa:00:00:00:00:01", port="p9")],
                "10.0.0.2": [_dev("aa:00:00:00:00:02", port="p2")],
            },
        )
        port_alerts = _alerts(test_db, r_port)
        sw_alerts = _alerts(test_db, r_sw)
        assert [a.context["mac_address"] for a in port_alerts] == ["aa:00:00:00:00:01"]
        assert port_alerts[0].context["previous"]["port"] == "p1"
        assert [a.context["mac_address"] for a in sw_alerts] == ["aa:00:00:00:00:02"]
        assert "SW1" in sw_alerts[0].message and "SW2" in sw_alerts[0].message

    def test_ip_changed(self, test_db):
        _switch(test_db)
        _seed(test_db, [_dev("aa:00:00:00:00:01", ip="10.1.1.1")])
        rid = _rule(test_db, "device.ip_changed")
        _scan(test_db, {"10.0.0.1": [_dev("aa:00:00:00:00:01", ip="10.1.1.2")]})
        alerts = _alerts(test_db, rid)
        assert len(alerts) == 1
        assert "10.1.1.1" in alerts[0].message and "10.1.1.2" in alerts[0].message

    def test_cap_with_summary(self, test_db, dispatch_mock):
        _switch(test_db)
        _seed(test_db)
        ch = _channel(test_db)
        rid = _rule(test_db, "device.new", channels=[ch])
        devices = [_dev(f"aa:00:00:00:01:{i:02x}") for i in range(60)]
        _scan(test_db, {"10.0.0.1": devices})
        alerts = _alerts(test_db, rid)
        cap = alert_rules.MAX_ALERTS_PER_RULE_PER_RUN
        assert len(alerts) == cap + 1
        summary = alerts[-1]
        assert summary.device_id is None
        assert summary.context["not_shown"] == 60 - cap
        assert "10 more" in summary.title
        assert dispatch_mock.await_count == cap + 1

    def test_unsupported_rule_is_ignored(self, test_db):
        _switch(test_db)
        _seed(test_db)
        rid = _rule(test_db, "legacy_thing", conditions={"growth_pct": 10})
        _scan(test_db, {"10.0.0.1": [_dev("aa:00:00:00:00:01")]})
        assert _alerts(test_db, rid) == []
        last = test_db.query(ScanHistory).order_by(ScanHistory.id.desc()).first()
        assert last.status == "success"

    def test_inactive_rule_does_not_fire(self, test_db):
        _switch(test_db)
        _seed(test_db)
        rid = _rule(test_db, "device.new")
        test_db.get(AlertRule, rid).is_active = False
        test_db.commit()
        _scan(test_db, {"10.0.0.1": [_dev("aa:00:00:00:00:01")]})
        assert _alerts(test_db, rid) == []


# ============================================
# Errors never fail the scan
# ============================================


@pytest.mark.integration
class TestEvaluatorErrors:
    def test_evaluator_error_does_not_fail_scan(self, test_db):
        _switch(test_db)
        _seed(test_db)
        _rule(test_db, "device.new")
        with patch(
            "netmapper.alert_rules._scan_events", side_effect=RuntimeError("boom")
        ):
            _scan(test_db, {"10.0.0.1": [_dev("aa:00:00:00:00:01")]})
        last = test_db.query(ScanHistory).order_by(ScanHistory.id.desc()).first()
        assert last.status == "success"
        assert test_db.query(Device).count() == 1
        assert _alerts(test_db) == []

    def test_run_after_scan_error_is_swallowed(self, test_db):
        _switch(test_db)
        with patch(
            "netmapper.alert_rules.evaluate_scan", side_effect=RuntimeError("boom")
        ):
            _scan(test_db, {"10.0.0.1": [_dev("aa:00:00:00:00:01")]})
        assert test_db.query(ScanHistory).one().status == "success"


# ============================================
# Scan and switch failures
# ============================================


@pytest.mark.integration
class TestFailureRules:
    def test_scan_failed_dedupes_until_acknowledged(self, test_db):
        _switch(test_db)
        rid = _rule(test_db, "scan.failed")
        _scan(test_db, {"10.0.0.1": ScannerError("Could not connect to 10.0.0.1")})
        alerts = _alerts(test_db, rid)
        assert len(alerts) == 1 and alerts[0].title == "Scan failed"

        _scan(test_db, {"10.0.0.1": ScannerError("Could not connect to 10.0.0.1")})
        assert len(_alerts(test_db, rid)) == 1

        alerts[0].is_acknowledged = True
        test_db.commit()
        _scan(test_db, {"10.0.0.1": ScannerError("Could not connect to 10.0.0.1")})
        assert len(_alerts(test_db, rid)) == 2

    def test_partial_failure_needs_include_partial(self, test_db):
        _switch(test_db, "SW1", "10.0.0.1")
        _switch(test_db, "SW2", "10.0.0.2")
        r_plain = _rule(test_db, "scan.failed")
        r_partial = _rule(test_db, "scan.failed", conditions={"include_partial": True})
        _scan(test_db, {"10.0.0.1": ScannerError("boom"), "10.0.0.2": []})
        assert _alerts(test_db, r_plain) == []
        assert len(_alerts(test_db, r_partial)) == 1

    def test_switch_unreachable_fires_on_transition(self, test_db):
        sid = _switch(test_db)
        rid = _rule(test_db, "switch.unreachable")
        _scan(test_db, {"10.0.0.1": ScannerError("Could not connect to 10.0.0.1")})
        alerts = _alerts(test_db, rid)
        assert len(alerts) == 1
        assert alerts[0].context["switch_id"] == sid
        assert "SW1" in alerts[0].title

        # Still down: no second alert.
        _scan(test_db, {"10.0.0.1": ScannerError("Could not connect to 10.0.0.1")})
        assert len(_alerts(test_db, rid)) == 1

        # Back up, then down again: a new alert.
        _scan(test_db, {"10.0.0.1": []})
        _scan(test_db, {"10.0.0.1": ScannerError("SSH session timed out")})
        assert len(_alerts(test_db, rid)) == 2

    def test_switch_unreachable_ignores_other_errors(self, test_db):
        _switch(test_db)
        rid = _rule(test_db, "switch.unreachable")
        _scan(test_db, {"10.0.0.1": ScannerError("Scan failed: parse error")})
        assert _alerts(test_db, rid) == []

    def test_switch_unreachable_switch_filter(self, test_db):
        _switch(test_db, "SW1", "10.0.0.1")
        s2 = _switch(test_db, "SW2", "10.0.0.2")
        rid = _rule(test_db, "switch.unreachable", conditions={"switch_ids": [s2]})
        err = ScannerError("Could not connect")
        _scan(test_db, {"10.0.0.1": err, "10.0.0.2": err})
        assert [a.context["switch_id"] for a in _alerts(test_db, rid)] == [s2]

    def test_decrypt_failed_on_crash(self, test_db, dispatch_mock):
        ch = _channel(test_db)
        r_dec = _rule(test_db, "credential.decrypt_failed", channels=[ch])
        r_scan = _rule(test_db, "scan.failed")
        err = DecryptionError("A stored secret could not be decrypted.")
        assert alert_rules.evaluate_scan_crash(test_db, scan_id=1, error=err) == 2
        assert len(_alerts(test_db, r_dec)) == 1
        assert len(_alerts(test_db, r_scan)) == 1
        assert dispatch_mock.await_args.kwargs["rule_id"] == r_dec
        # Open alerts stop a repeat.
        assert alert_rules.evaluate_scan_crash(test_db, scan_id=2, error=err) == 0

    def test_other_crash_does_not_fire_decrypt_rule(self, test_db):
        r_dec = _rule(test_db, "credential.decrypt_failed")
        r_scan = _rule(test_db, "scan.failed")
        alert_rules.evaluate_scan_crash(test_db, scan_id=1, error=RuntimeError("x"))
        assert _alerts(test_db, r_dec) == []
        assert len(_alerts(test_db, r_scan)) == 1

    def test_scheduler_crash_fires_decrypt_rule(self, test_db):
        from netmapper import scheduler

        r_dec = _rule(test_db, "credential.decrypt_failed")
        with (
            patch("netmapper.scheduler.SessionLocal", return_value=test_db),
            patch(
                "netmapper.main._run_scan",
                side_effect=DecryptionError("cannot decrypt"),
            ),
            patch("netmapper.scan_governance.auto_scan_enabled", return_value=True),
        ):
            scheduler._run_scheduled_scan_for_all(1)
        assert len(_alerts(test_db, r_dec)) == 1


# ============================================
# minutes_offline
# ============================================


@pytest.mark.integration
class TestMinutesOffline:
    def test_fires_after_n_minutes_once_per_period(self, test_db):
        _switch(test_db)
        rid = _rule(test_db, "device.offline", conditions={"minutes_offline": 30})
        _seed(test_db, [_dev("aa:00:00:00:00:01")])
        _scan(test_db, {"10.0.0.1": []})  # goes offline now

        # The scan itself does not fire a minutes_offline rule.
        assert _alerts(test_db, rid) == []

        now = datetime.now(timezone.utc)

        def check(minutes):
            return alert_rules.check_offline_rules(
                test_db, now + timedelta(minutes=minutes)
            )

        assert check(10) == 0
        assert check(31) == 1
        alerts = _alerts(test_db, rid)
        assert alerts[0].context["why"]["threshold"] == 30
        assert "offline_since" in alerts[0].context
        # Same offline period: no second alert.
        assert check(45) == 0

        # Back online, then offline again: a new period fires again.
        _scan(test_db, {"10.0.0.1": [_dev("aa:00:00:00:00:01")]})
        assert check(50) == 0
        _scan(test_db, {"10.0.0.1": []})
        later = datetime.now(timezone.utc) + timedelta(minutes=31)
        assert alert_rules.check_offline_rules(test_db, later) == 1
        assert len(_alerts(test_db, rid)) == 2

    def test_offline_before_rule_creation_is_skipped(self, test_db):
        _switch(test_db)
        _seed(test_db, [_dev("aa:00:00:00:00:01")])
        _scan(test_db, {"10.0.0.1": []})
        rid = _rule(test_db, "device.offline", conditions={"minutes_offline": 5})
        later = datetime.now(timezone.utc) + timedelta(minutes=60)
        assert alert_rules.check_offline_rules(test_db, later) == 0
        assert _alerts(test_db, rid) == []

    def test_offline_check_applies_filters(self, test_db):
        _switch(test_db)
        rid = _rule(
            test_db,
            "device.offline",
            conditions={"minutes_offline": 1, "vlans": [99]},
        )
        _seed(test_db, [_dev("aa:00:00:00:00:01", vlan=10)])
        _scan(test_db, {"10.0.0.1": []})
        later = datetime.now(timezone.utc) + timedelta(minutes=5)
        assert alert_rules.check_offline_rules(test_db, later) == 0
        assert _alerts(test_db, rid) == []

    def test_one_summary_per_outage_wave(self, test_db, dispatch_mock):
        cap = alert_rules.MAX_ALERTS_PER_RULE_PER_RUN
        total = cap * 2 + 20  # needs three runs to alert every device
        _switch(test_db)
        rid = _rule(test_db, "device.offline", conditions={"minutes_offline": 5})
        devices = [_dev(f"aa:00:00:00:02:{i:02x}") for i in range(total)]
        _seed(test_db, devices)
        _scan(test_db, {"10.0.0.1": []})  # every device goes offline
        now = datetime.now(timezone.utc)

        def check(minutes):
            return alert_rules.check_offline_rules(
                test_db, now + timedelta(minutes=minutes)
            )

        def summaries():
            return [a for a in _alerts(test_db, rid) if a.device_id is None]

        # First run: the cap plus one summary.
        assert check(6) == cap + 1
        assert len(summaries()) == 1
        assert summaries()[0].context["not_shown"] == total - cap
        assert "wave_started_at" in summaries()[0].context

        # Next minutes: the devices left over, still capped, no new summary.
        assert check(7) == cap
        assert check(8) == total - 2 * cap
        assert check(9) == 0
        assert len(summaries()) == 1
        device_alerts = [a for a in _alerts(test_db, rid) if a.device_id]
        assert len(device_alerts) == total
        assert len({a.device_id for a in device_alerts}) == total
        assert dispatch_mock.await_count == 0  # the rule has no channels

    def test_new_wave_gets_a_new_summary(self, test_db):
        cap = alert_rules.MAX_ALERTS_PER_RULE_PER_RUN
        _switch(test_db)
        rid = _rule(test_db, "device.offline", conditions={"minutes_offline": 5})
        devices = [_dev(f"aa:00:00:00:03:{i:02x}") for i in range(cap + 5)]
        _seed(test_db, devices)
        _scan(test_db, {"10.0.0.1": []})
        now = datetime.now(timezone.utc)
        assert alert_rules.check_offline_rules(test_db, now + timedelta(minutes=6)) == (
            cap + 1
        )
        assert alert_rules.check_offline_rules(test_db, now + timedelta(minutes=7)) == 5

        # Every device comes back, then a second outage: a new wave.
        _scan(test_db, {"10.0.0.1": devices})
        _scan(test_db, {"10.0.0.1": []})
        later = datetime.now(timezone.utc) + timedelta(minutes=6)
        assert alert_rules.check_offline_rules(test_db, later) == cap + 1
        assert len([a for a in _alerts(test_db, rid) if a.device_id is None]) == 2

    def test_acknowledged_summary_allows_a_new_one(self, test_db):
        cap = alert_rules.MAX_ALERTS_PER_RULE_PER_RUN
        total = cap * 2 + 3
        _switch(test_db)
        rid = _rule(test_db, "device.offline", conditions={"minutes_offline": 5})
        devices = [_dev(f"aa:00:00:00:04:{i:02x}") for i in range(total)]
        _seed(test_db, devices)
        _scan(test_db, {"10.0.0.1": []})
        now = datetime.now(timezone.utc)
        assert alert_rules.check_offline_rules(test_db, now + timedelta(minutes=6)) == (
            cap + 1
        )
        summary = next(a for a in _alerts(test_db, rid) if a.device_id is None)
        summary.is_acknowledged = True
        test_db.commit()
        # Still more than the cap left over and no open summary: a new one.
        assert alert_rules.check_offline_rules(test_db, now + timedelta(minutes=7)) == (
            cap + 1
        )
        assert len([a for a in _alerts(test_db, rid) if a.device_id is None]) == 2

    def test_offline_job_never_raises(self):
        with patch(
            "netmapper.alert_rules.check_offline_rules", side_effect=RuntimeError("x")
        ), patch("netmapper.database.SessionLocal") as sl:
            alert_rules.offline_check_job()
            sl.return_value.close.assert_called_once()


# ============================================
# arp.growth
# ============================================


def _last_history(db) -> ScanHistory:
    db.expire_all()
    return db.query(ScanHistory).order_by(ScanHistory.id.desc()).first()


@pytest.mark.integration
class TestArpGrowth:
    def test_scan_stores_arp_entry_count(self, test_db):
        _switch(test_db, "SW1", "10.0.0.1")
        _switch(test_db, "SW2", "10.0.0.2")
        _scan(
            test_db,
            {"10.0.0.1": [], "10.0.0.2": []},
            arp={"10.0.0.1": 7, "10.0.0.2": 5},
        )
        assert _last_history(test_db).arp_entry_count == 12

    def test_count_is_unknown_when_a_switch_fails(self, test_db):
        _switch(test_db, "SW1", "10.0.0.1")
        _switch(test_db, "SW2", "10.0.0.2")
        _scan(
            test_db,
            {"10.0.0.1": [], "10.0.0.2": ScannerError("Could not connect")},
            arp={"10.0.0.1": 7},
        )
        assert _last_history(test_db).arp_entry_count is None

    def test_count_is_unknown_when_scanner_reports_none(self, test_db):
        _switch(test_db)
        _scan(test_db, {"10.0.0.1": []}, arp={"10.0.0.1": None})
        assert _last_history(test_db).arp_entry_count is None

    def test_fires_above_default_threshold(self, test_db, dispatch_mock):
        _switch(test_db)
        ch = _channel(test_db)
        rid = _rule(test_db, "arp.growth", channels=[ch], severity="info")
        _scan(test_db, {"10.0.0.1": []}, arp={"10.0.0.1": 100})
        assert _alerts(test_db, rid) == []  # nothing to compare with
        _scan(test_db, {"10.0.0.1": []}, arp={"10.0.0.1": 110})
        assert _alerts(test_db, rid) == []  # 10% is not more than 10%
        _scan(test_db, {"10.0.0.1": []}, arp={"10.0.0.1": 125})
        alerts = _alerts(test_db, rid)
        assert len(alerts) == 1
        a = alerts[0]
        assert a.alert_type == "arp.growth"
        assert a.severity == "info"
        assert a.device_id is None
        assert "13.6%" in a.title
        assert "110 to 125" in a.message
        assert a.context["previous_arp_entry_count"] == 110
        assert a.context["arp_entry_count"] == 125
        assert a.context["threshold_pct"] == 10.0
        assert a.context["why"]["unit"] == "percent"
        assert dispatch_mock.await_count == 1
        assert dispatch_mock.await_args.kwargs["rule_id"] == rid

    def test_custom_threshold_and_alias(self, test_db):
        _switch(test_db)
        rid = _rule(test_db, "arp_table_growth", conditions={"growth_pct": 50})
        _scan(test_db, {"10.0.0.1": []}, arp={"10.0.0.1": 100})
        _scan(test_db, {"10.0.0.1": []}, arp={"10.0.0.1": 140})
        assert _alerts(test_db, rid) == []
        _scan(test_db, {"10.0.0.1": []}, arp={"10.0.0.1": 220})
        assert len(_alerts(test_db, rid)) == 1

    def test_shrink_does_not_fire(self, test_db):
        _switch(test_db)
        rid = _rule(test_db, "arp.growth")
        _scan(test_db, {"10.0.0.1": []}, arp={"10.0.0.1": 100})
        _scan(test_db, {"10.0.0.1": []}, arp={"10.0.0.1": 20})
        assert _alerts(test_db, rid) == []

    def test_previous_zero_is_not_compared(self, test_db):
        _switch(test_db)
        rid = _rule(test_db, "arp.growth")
        _scan(test_db, {"10.0.0.1": []}, arp={"10.0.0.1": 0})
        _scan(test_db, {"10.0.0.1": []}, arp={"10.0.0.1": 50})
        assert _alerts(test_db, rid) == []

    def test_compares_with_same_scope_only(self, test_db):
        sw1 = _switch(test_db, "SW1", "10.0.0.1")
        _switch(test_db, "SW2", "10.0.0.2")
        rid = _rule(test_db, "arp.growth")
        both = {"10.0.0.1": [], "10.0.0.2": []}
        _scan(test_db, both, arp={"10.0.0.1": 100, "10.0.0.2": 100})
        # A scan of SW1 only has no earlier scan of the same scope.
        _scan(test_db, both, arp={"10.0.0.1": 100}, switch_ids=[sw1])
        assert _alerts(test_db, rid) == []
        _scan(test_db, both, arp={"10.0.0.1": 150}, switch_ids=[sw1])
        alerts = _alerts(test_db, rid)
        assert len(alerts) == 1
        assert alerts[0].context["previous_arp_entry_count"] == 100
        # The next full scan compares with the full scan (200), not SW1 (150).
        _scan(test_db, both, arp={"10.0.0.1": 110, "10.0.0.2": 100})
        assert len(_alerts(test_db, rid)) == 1

    def test_skips_scan_with_failed_switch(self, test_db):
        _switch(test_db, "SW1", "10.0.0.1")
        _switch(test_db, "SW2", "10.0.0.2")
        rid = _rule(test_db, "arp.growth")
        both = {"10.0.0.1": [], "10.0.0.2": []}
        _scan(test_db, both, arp={"10.0.0.1": 50, "10.0.0.2": 50})
        _scan(
            test_db,
            {"10.0.0.1": [], "10.0.0.2": ScannerError("Could not connect")},
            arp={"10.0.0.1": 90},
        )
        assert _alerts(test_db, rid) == []
        # Compared with the last scan that has a count (100), not the failed one.
        _scan(test_db, both, arp={"10.0.0.1": 60, "10.0.0.2": 60})
        alerts = _alerts(test_db, rid)
        assert len(alerts) == 1
        assert alerts[0].context["previous_arp_entry_count"] == 100

    @pytest.mark.parametrize(
        "raw,expected",
        [
            (None, 10.0),
            (25, 25.0),
            ("5.5", 5.5),
            ("x", 10.0),
            (-3, 10.0),
            (True, 10.0),
            (0, 0.0),
        ],
    )
    def test_growth_pct_parsing(self, raw, expected):
        assert alert_rules._growth_pct({"growth_pct": raw}) == expected


# ============================================
# API
# ============================================


@pytest.mark.integration
class TestRuleApi:
    def _body(self, alert_type):
        return {
            "name": "r",
            "alert_type": alert_type,
            "notification_channel_ids": [],
            "severity": "warning",
        }

    def test_create_rejects_unknown_type(self, client, auth_headers):
        resp = client.post(
            "/alert-rules", json=self._body("arp.shrink"), headers=auth_headers
        )
        assert resp.status_code == 422
        assert "alert-rule-types" in resp.json()["detail"]

    def test_create_accepts_alias_and_reports_supported(self, client, auth_headers):
        resp = client.post(
            "/alert-rules", json=self._body("new_device"), headers=auth_headers
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["alert_type"] == "new_device"
        assert data["supported"] is True
        assert data["canonical_type"] == "device.new"

    def test_existing_odd_type_still_loads_and_edits(
        self, client, auth_headers, test_db
    ):
        rid = _rule(test_db, "legacy_thing")
        resp = client.get("/alert-rules", headers=auth_headers)
        assert resp.status_code == 200
        row = next(r for r in resp.json() if r["id"] == rid)
        assert row["supported"] is False
        assert row["canonical_type"] is None

        # Editing another field keeps the odd type.
        body = self._body("legacy_thing")
        body["name"] = "renamed"
        resp = client.put(f"/alert-rules/{rid}", json=body, headers=auth_headers)
        assert resp.status_code == 200, resp.text
        resp = client.patch(
            f"/alert-rules/{rid}", json={"severity": "info"}, headers=auth_headers
        )
        assert resp.status_code == 200

    def test_update_to_unknown_type_rejected(self, client, auth_headers, test_db):
        rid = _rule(test_db, "device.new")
        resp = client.put(
            f"/alert-rules/{rid}", json=self._body("nope"), headers=auth_headers
        )
        assert resp.status_code == 422
        resp = client.patch(
            f"/alert-rules/{rid}", json={"alert_type": "nope"}, headers=auth_headers
        )
        assert resp.status_code == 422
        resp = client.patch(
            f"/alert-rules/{rid}",
            json={"alert_type": "device.offline"},
            headers=auth_headers,
        )
        assert resp.status_code == 200

    def test_rule_types_endpoint(self, client, auth_headers):
        resp = client.get("/alert-rule-types", headers=auth_headers)
        assert resp.status_code == 200
        types = [t["type"] for t in resp.json()]
        assert types == list(alert_rules.SUPPORTED_ALERT_TYPES)
        assert client.get("/alert-rule-types").status_code == 401

    def test_templates_carry_supported_flag(self, client, auth_headers):
        resp = client.get("/alert-rule-templates", headers=auth_headers)
        flags = {t["rule_type"]: t["supported"] for t in resp.json()}
        assert flags["arp.growth"] is True
        assert all(flags.values())
        assert flags["device.new"] is True
        assert flags["device.offline"] is True

    def test_rule_test_endpoint_still_works(
        self, client, auth_headers, test_db, dispatch_mock
    ):
        ch = _channel(test_db)
        rid = _rule(test_db, "device.new", channels=[ch])
        resp = client.post(f"/alert-rules/{rid}/test", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        assert resp.json()["fired"] is True
        assert dispatch_mock.await_args.kwargs["rule_id"] == rid
