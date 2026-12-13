"""Switch + Device status derivation tests.

Covers:
  - SwitchResponse online -> warning upgrade when last_scan is stale.
  - SwitchResponse offline stays offline regardless of last_scan age.
  - SwitchResponse unknown when no last_scan.
  - DeviceResponse online when is_active=True and last_seen fresh.
  - DeviceResponse warning when is_active=True but last_seen stale.
  - DeviceResponse offline when is_active=False.
  - Env-var overrides for stale thresholds.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from netmapper.database import Device, Switch


def _make_switch(**kw):
    # ORM instance without DB flush -> Column defaults DO NOT run, so we
    # supply every field the response schema requires explicitly.
    defaults = dict(
        id=1,
        name="test-sw",
        ip_address="192.0.2.1",
        username="admin",
        password="pw",
        port=22,
        device_type="hp_comware",
        is_active=True,
        status="unknown",
        auth_method="password",
    )
    defaults.update(kw)
    return Switch(**defaults)


def _make_device(**kw):
    defaults = dict(
        id=1,
        mac_address="aa:bb:cc:dd:ee:ff",
        ip_address="10.0.0.1",
        vendor=None,
        first_seen=datetime.now(timezone.utc).replace(tzinfo=None),
        last_seen=datetime.now(timezone.utc).replace(tzinfo=None),
        is_active=True,
    )
    defaults.update(kw)
    return Device(**defaults)


class TestSwitchResponseStatus:
    def test_fresh_online_stays_online(self):
        from netmapper.main import SwitchResponse

        sw = _make_switch(
            status="online",
            last_scan=datetime.now(timezone.utc).replace(tzinfo=None),
        )
        resp = SwitchResponse.model_validate(sw)
        assert resp.status == "online"

    def test_stale_online_upgrades_to_warning(self, monkeypatch):
        from netmapper.main import SwitchResponse

        monkeypatch.setenv("NETMAPPER_SWITCH_STALE_HOURS", "24")
        sw = _make_switch(
            status="online",
            last_scan=(datetime.now(timezone.utc) - timedelta(hours=48)).replace(
                tzinfo=None
            ),
        )
        resp = SwitchResponse.model_validate(sw)
        assert resp.status == "warning"

    def test_offline_stays_offline_even_when_stale(self):
        from netmapper.main import SwitchResponse

        sw = _make_switch(
            status="offline",
            last_scan=(datetime.now(timezone.utc) - timedelta(hours=48)).replace(
                tzinfo=None
            ),
        )
        resp = SwitchResponse.model_validate(sw)
        assert resp.status == "offline"

    def test_offline_stays_offline_even_when_recent(self):
        from netmapper.main import SwitchResponse

        sw = _make_switch(
            status="offline",
            last_scan=datetime.now(timezone.utc).replace(tzinfo=None),
        )
        resp = SwitchResponse.model_validate(sw)
        assert resp.status == "offline"

    def test_unknown_when_never_scanned(self):
        from netmapper.main import SwitchResponse

        sw = _make_switch(status="unknown", last_scan=None)
        resp = SwitchResponse.model_validate(sw)
        assert resp.status == "unknown"

    def test_env_var_override_shrinks_stale_window(self, monkeypatch):
        from netmapper.main import SwitchResponse

        # 1-hour window: 2h-old scan is already stale.
        monkeypatch.setenv("NETMAPPER_SWITCH_STALE_HOURS", "1")
        sw = _make_switch(
            status="online",
            last_scan=(datetime.now(timezone.utc) - timedelta(hours=2)).replace(
                tzinfo=None
            ),
        )
        resp = SwitchResponse.model_validate(sw)
        assert resp.status == "warning"


class TestDeviceResponseStatus:
    def test_fresh_active_is_online(self):
        from netmapper.main import DeviceResponse

        d = _make_device(
            is_active=True,
            last_seen=datetime.now(timezone.utc).replace(tzinfo=None),
        )
        resp = DeviceResponse.model_validate(d)
        assert resp.status == "online"

    def test_inactive_is_offline_even_when_recent(self):
        from netmapper.main import DeviceResponse

        d = _make_device(
            is_active=False,
            last_seen=datetime.now(timezone.utc).replace(tzinfo=None),
        )
        resp = DeviceResponse.model_validate(d)
        assert resp.status == "offline"

    def test_stale_active_is_warning(self, monkeypatch):
        from netmapper.main import DeviceResponse

        monkeypatch.setenv("NETMAPPER_DEVICE_STALE_HOURS", "24")
        d = _make_device(
            is_active=True,
            last_seen=(datetime.now(timezone.utc) - timedelta(hours=48)).replace(
                tzinfo=None
            ),
        )
        resp = DeviceResponse.model_validate(d)
        assert resp.status == "warning"

    def test_env_var_override_shrinks_device_stale_window(self, monkeypatch):
        from netmapper.main import DeviceResponse

        monkeypatch.setenv("NETMAPPER_DEVICE_STALE_HOURS", "1")
        d = _make_device(
            is_active=True,
            last_seen=(datetime.now(timezone.utc) - timedelta(hours=3)).replace(
                tzinfo=None
            ),
        )
        resp = DeviceResponse.model_validate(d)
        assert resp.status == "warning"


class TestEnvVarReaders:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            (None, 24),
            ("48", 48),
            ("1", 1),
            ("0", 1),  # clamped to min 1
            ("-5", 1),
            ("abc", 24),
        ],
    )
    def test_switch_stale_hours_reader(self, monkeypatch, raw, expected):
        from netmapper.main import _switch_stale_hours

        if raw is None:
            monkeypatch.delenv("NETMAPPER_SWITCH_STALE_HOURS", raising=False)
        else:
            monkeypatch.setenv("NETMAPPER_SWITCH_STALE_HOURS", raw)
        assert _switch_stale_hours() == expected

    @pytest.mark.parametrize(
        "raw,expected",
        [
            (None, 24),
            ("48", 48),
            ("1", 1),
            ("0", 1),
            ("abc", 24),
        ],
    )
    def test_device_stale_hours_reader(self, monkeypatch, raw, expected):
        from netmapper.main import _device_stale_hours

        if raw is None:
            monkeypatch.delenv("NETMAPPER_DEVICE_STALE_HOURS", raising=False)
        else:
            monkeypatch.setenv("NETMAPPER_DEVICE_STALE_HOURS", raw)
        assert _device_stale_hours() == expected


# ---------------------------------------------------------------------------
# API round trip. The tests above build SwitchResponse straight from the ORM
# row, so they did not see that _switch_response() (used by every /switches
# endpoint) dropped the status columns and every switch read "unknown".
# ---------------------------------------------------------------------------


def _get_switch(client, auth_headers, switch_id):
    resp = client.get("/switches", headers=auth_headers)
    assert resp.status_code == 200
    rows = [r for r in resp.json() if r["id"] == switch_id]
    assert len(rows) == 1
    return rows[0]


def _add_switch(test_db, **kw):
    data = dict(
        name="sw-status",
        ip_address="10.20.0.1",
        username="admin",
        password="pw",
        device_type="mock",
        port=22,
    )
    data.update(kw)
    sw = Switch(**data)
    test_db.add(sw)
    test_db.commit()
    test_db.refresh(sw)
    return sw.id


class TestSwitchStatusApi:
    def test_list_returns_stored_status_columns(self, client, test_db, auth_headers):
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        sw_id = _add_switch(test_db)
        sw = test_db.get(Switch, sw_id)
        sw.status = "offline"
        sw.last_scan_status = "failure"
        sw.last_scan_error = "SSH timeout"
        sw.last_scan = now
        test_db.commit()

        row = _get_switch(client, auth_headers, sw_id)
        assert row["status"] == "offline"
        assert row["last_scan_status"] == "failure"
        assert row["last_scan_error"] == "SSH timeout"

    def test_never_scanned_switch_is_unknown(self, client, test_db, auth_headers):
        sw_id = _add_switch(test_db)
        row = _get_switch(client, auth_headers, sw_id)
        assert row["status"] == "unknown"
        assert row["last_scan_status"] is None
        assert row["last_scan_error"] is None

    def test_successful_mock_scan_shows_online(self, client, test_db, auth_headers):
        # Real ScannerFactory + MockScanner: the same scan loop as SSH
        # switches, without a network.
        sw_id = _add_switch(test_db)
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            resp = client.post("/scan", headers=auth_headers)
        assert resp.status_code == 202

        row = _get_switch(client, auth_headers, sw_id)
        assert row["last_scan"] is not None
        assert row["status"] == "online"
        assert row["last_scan_status"] == "success"
        assert row["last_scan_error"] is None

    def test_failed_scan_shows_offline_with_error(self, client, test_db, auth_headers):
        sw_id = _add_switch(test_db, device_type="hp_comware")
        with (
            patch("netmapper.main.ScannerFactory") as factory,
            patch("netmapper.main.SessionLocal", return_value=test_db),
        ):
            scanner = factory.create.return_value
            scanner.get_device_info.return_value = {}
            scanner.scan.side_effect = RuntimeError("Authentication failed")
            resp = client.post("/scan", headers=auth_headers)
        assert resp.status_code == 202

        row = _get_switch(client, auth_headers, sw_id)
        assert row["status"] == "offline"
        assert row["last_scan_status"] == "failure"
        assert "Authentication failed" in row["last_scan_error"]

    def test_unsupported_device_type_shows_offline(self, client, test_db, auth_headers):
        sw_id = _add_switch(test_db, device_type="no_such_vendor")
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            resp = client.post("/scan", headers=auth_headers)
        assert resp.status_code == 202

        row = _get_switch(client, auth_headers, sw_id)
        assert row["status"] == "offline"
        assert row["last_scan_status"] == "failure"
        assert row["last_scan_error"]

    def test_unreachable_ssh_switch_shows_offline(self, client, test_db, auth_headers):
        # A real vendor scanner whose connect() fails (netmiko timeout)
        # used to make BaseScanner.scan() return [], which the scan loop
        # read as an empty success and stamped "online".
        sw_id = _add_switch(test_db, device_type="hp_comware")
        with (
            patch("netmapper.main.ScannerFactory") as factory,
            patch("netmapper.main.SessionLocal", return_value=test_db),
        ):
            factory.create.return_value = _UnreachableScanner(
                host="10.20.0.1", username="admin", password="pw"
            )
            resp = client.post("/scan", headers=auth_headers)
        assert resp.status_code == 202

        row = _get_switch(client, auth_headers, sw_id)
        assert row["status"] == "offline"
        assert row["last_scan_status"] == "failure"
        assert "Could not connect to 10.20.0.1" in row["last_scan_error"]


# ---------------------------------------------------------------------------
# Scanner contract: a failed scan raises, it does not return [].
# ---------------------------------------------------------------------------

from netmapper.exceptions import ScannerError  # noqa: E402
from netmapper.scanners.base_scanner import BaseScanner  # noqa: E402


class _StubScanner(BaseScanner):
    connect_ok = True
    fail_fetch = False

    def connect(self) -> bool:
        return self.connect_ok

    def disconnect(self) -> None:
        self.disconnected = True

    def get_mac_address_table(self):
        if self.fail_fetch:
            raise OSError("channel closed")
        return [{"mac_address": "aa:bb:cc:00:00:01", "port": "1", "vlan": "1"}]

    def get_arp_table(self):
        return []


class _UnreachableScanner(_StubScanner):
    connect_ok = False


class TestBaseScannerFailureContract:
    def _make(self, cls=_StubScanner):
        return cls(host="192.0.2.7", username="u", password="p")

    def test_success_returns_devices(self):
        assert len(self._make().scan()) == 1

    def test_connect_failure_raises(self):
        s = self._make(_UnreachableScanner)
        with pytest.raises(ScannerError, match="Could not connect to 192.0.2.7"):
            s.scan()
        assert s.disconnected is True

    def test_fetch_failure_raises_and_disconnects(self):
        s = self._make()
        s.fail_fetch = True
        with pytest.raises(ScannerError, match="channel closed"):
            s.scan()
        assert s.disconnected is True
        assert s._last_neighbors == []

    def test_snmp_probe_failure_raises(self):
        from netmapper.scanners.mock_snmp_scanner import MockSNMPScanner

        s = MockSNMPScanner(host="192.0.2.8", username="u", password="p")

        async def _down() -> bool:
            return False

        s._probe = _down  # type: ignore[method-assign]
        with pytest.raises(ScannerError, match="SNMP probe failed for 192.0.2.8"):
            s.scan()
        assert s._reachable is False
