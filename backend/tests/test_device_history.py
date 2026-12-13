"""Tests for the device change-event history.

Covers:

* The diff writer wired into ``POST /scan`` - one observation row per real
  state change, zero on an unchanged re-scan.
* The cross-switch ``offline`` transition pass.
* The new read endpoints ``GET /devices/{id}/history`` and ``GET /history``
  (filtering by event_type / since / until / limit).

The scan path is exercised via the existing ``main.ScannerFactory`` patch
seam used by ``TestScanEndpoint`` so we never touch a real switch.

Note: POST /scan is async (202 Accepted). The background task opens a
fresh ``SessionLocal()`` session. Tests that verify DB state after a scan
must patch ``main.SessionLocal`` to return the in-memory test session so
the background task writes to the same DB as the assertions.
"""

import time
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from netmapper.database import Device, DeviceObservation, Switch


def _mock_factory(mock_class, devices_returned, neighbors_returned=None):
    """Wire a ``main.ScannerFactory`` patch to return the given device list.

    Returns the inner scanner mock so the test can assert on it.
    """
    mock_scanner = mock_class.create.return_value
    mock_scanner.get_device_info.return_value = {}
    mock_scanner.get_lldp_neighbors.return_value = neighbors_returned or []
    mock_scanner.scan.return_value = devices_returned
    return mock_scanner


# ============================================
# Diff-writer behaviour on POST /scan
# ============================================


@pytest.mark.integration
class TestScanWritesObservations:
    """Each block of state-change behaviour gets its own focused test."""

    @patch("netmapper.main.ScannerFactory")
    def test_new_device_emits_one_new_event(
        self,
        mock_scanner_class,
        client,
        sample_switch_data,
        test_db,
        auth_headers,
    ):
        """First time we see a MAC -> exactly one ``new`` event."""
        switch = Switch(**sample_switch_data)
        test_db.add(switch)
        test_db.commit()
        # Save switch.id now; background task calls db.close() which detaches
        # ORM objects, making attribute access raise DetachedInstanceError.
        switch_id = switch.id

        _mock_factory(
            mock_scanner_class,
            [
                {
                    "mac_address": "00:11:22:33:44:55",
                    "ip_address": "192.168.1.10",
                    "vlan": "1",
                    "port": "GE1/0/1",
                }
            ],
        )

        with patch("netmapper.main.SessionLocal", return_value=test_db):
            resp = client.post("/scan", headers=auth_headers)
        assert resp.status_code == 202  # async 202
        body = resp.json()
        assert body["scan_id"] is not None
        assert body["status"] == "queued"

        test_db.expire_all()
        observations = (
            test_db.query(DeviceObservation)
            .filter(DeviceObservation.mac_address == "00:11:22:33:44:55")
            .all()
        )
        assert len(observations) == 1
        assert observations[0].event_type == "new"
        assert observations[0].scan_id == body["scan_id"]
        # Denormalised snapshot copied from the scanner output.
        assert observations[0].port == "GE1/0/1"
        assert observations[0].ip_address == "192.168.1.10"
        assert observations[0].switch_id == switch_id

    @patch("netmapper.main.ScannerFactory")
    def test_unchanged_rescan_emits_zero_events(
        self,
        mock_scanner_class,
        client,
        sample_switch_data,
        test_db,
        auth_headers,
    ):
        """Re-scanning an already-known, unchanged device -> 0 events.

        This is the core PLAN.md decision #3 invariant: ``device_observation``
        is a change-event timeline, NOT one-row-per-scan.
        """
        switch = Switch(**sample_switch_data)
        test_db.add(switch)
        test_db.commit()

        scan_payload = [
            {
                "mac_address": "00:11:22:33:44:55",
                "ip_address": "192.168.1.10",
                "vlan": "1",
                "port": "GE1/0/1",
            }
        ]
        _mock_factory(mock_scanner_class, scan_payload)

        # First scan -> "new" (background task uses test_db via patch)
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            resp1 = client.post("/scan", headers=auth_headers)
        assert resp1.status_code == 202  # async 202

        test_db.expire_all()
        baseline = test_db.query(DeviceObservation).count()
        assert baseline == 1

        # Second scan, identical payload -> NO additional events.
        # (need to sleep so the time-based scan_id differs - not for the
        # invariant being tested, but so subsequent diagnostic queries by
        # scan_id remain useful.)
        time.sleep(0.005)
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            resp2 = client.post("/scan", headers=auth_headers)
        assert resp2.status_code == 202  # async 202

        test_db.expire_all()
        assert test_db.query(DeviceObservation).count() == baseline

    @patch("netmapper.main.ScannerFactory")
    def test_moved_port_emits_one_moved_event(
        self,
        mock_scanner_class,
        client,
        sample_switch_data,
        test_db,
        auth_headers,
    ):
        """Same MAC, different port -> exactly one ``moved`` event."""
        switch = Switch(**sample_switch_data)
        test_db.add(switch)
        test_db.commit()

        # First scan establishes baseline (background task uses test_db).
        _mock_factory(
            mock_scanner_class,
            [
                {
                    "mac_address": "00:11:22:33:44:55",
                    "ip_address": "192.168.1.10",
                    "vlan": "1",
                    "port": "GE1/0/1",
                }
            ],
        )
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            client.post("/scan", headers=auth_headers)

        # Second scan moves the device to a new port.
        _mock_factory(
            mock_scanner_class,
            [
                {
                    "mac_address": "00:11:22:33:44:55",
                    "ip_address": "192.168.1.10",
                    "vlan": "1",
                    "port": "GE1/0/42",  # moved
                }
            ],
        )
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            client.post("/scan", headers=auth_headers)
        test_db.expire_all()

        moved_events = (
            test_db.query(DeviceObservation)
            .filter(
                DeviceObservation.mac_address == "00:11:22:33:44:55",
                DeviceObservation.event_type == "moved",
            )
            .all()
        )
        assert len(moved_events) == 1
        assert moved_events[0].port == "GE1/0/42"

    @patch("netmapper.main.ScannerFactory")
    def test_ip_changed_emits_one_ip_changed_event(
        self,
        mock_scanner_class,
        client,
        sample_switch_data,
        test_db,
        auth_headers,
    ):
        """Same MAC + port, different IP -> exactly one ``ip_changed``."""
        switch = Switch(**sample_switch_data)
        test_db.add(switch)
        test_db.commit()

        _mock_factory(
            mock_scanner_class,
            [
                {
                    "mac_address": "00:11:22:33:44:55",
                    "ip_address": "192.168.1.10",
                    "vlan": "1",
                    "port": "GE1/0/1",
                }
            ],
        )
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            client.post("/scan", headers=auth_headers)

        _mock_factory(
            mock_scanner_class,
            [
                {
                    "mac_address": "00:11:22:33:44:55",
                    "ip_address": "192.168.1.99",  # changed
                    "vlan": "1",
                    "port": "GE1/0/1",
                }
            ],
        )
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            client.post("/scan", headers=auth_headers)
        test_db.expire_all()

        ip_events = (
            test_db.query(DeviceObservation)
            .filter(
                DeviceObservation.mac_address == "00:11:22:33:44:55",
                DeviceObservation.event_type == "ip_changed",
            )
            .all()
        )
        assert len(ip_events) == 1
        assert ip_events[0].ip_address == "192.168.1.99"

    @patch("netmapper.main.ScannerFactory")
    def test_offline_transition_emits_one_offline_event(
        self,
        mock_scanner_class,
        client,
        sample_switch_data,
        test_db,
        auth_headers,
    ):
        """Device was active, not seen this scan -> one ``offline`` event,
        and the Device row flips ``is_active=False``."""
        switch = Switch(**sample_switch_data)
        test_db.add(switch)
        test_db.commit()

        # Baseline: one device known (background task uses test_db).
        _mock_factory(
            mock_scanner_class,
            [
                {
                    "mac_address": "00:11:22:33:44:55",
                    "ip_address": "192.168.1.10",
                    "vlan": "1",
                    "port": "GE1/0/1",
                }
            ],
        )
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            client.post("/scan", headers=auth_headers)

        # Re-scan with the device absent.
        _mock_factory(mock_scanner_class, [])
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            client.post("/scan", headers=auth_headers)
        test_db.expire_all()

        device = (
            test_db.query(Device)
            .filter(Device.mac_address == "00:11:22:33:44:55")
            .first()
        )
        assert device.is_active is False

        offline_events = (
            test_db.query(DeviceObservation)
            .filter(
                DeviceObservation.mac_address == "00:11:22:33:44:55",
                DeviceObservation.event_type == "offline",
            )
            .all()
        )
        assert len(offline_events) == 1
        # ``switch_id`` on an offline event is NULL by design - the device
        # isn't on any switch this scan.
        assert offline_events[0].switch_id is None

    @staticmethod
    def _scanners_by_host(mock_scanner_class, results):
        """Make ScannerFactory.create return a scanner per host.

        ``results`` maps host -> list of device dicts, or an Exception to
        raise from scan().
        """
        from unittest.mock import MagicMock

        def _create(**kw):
            scanner = MagicMock()
            scanner.get_device_info.return_value = {}
            scanner._last_neighbors = []
            outcome = results[kw["host"]]
            if isinstance(outcome, Exception):
                scanner.scan.side_effect = outcome
            else:
                scanner.scan.return_value = outcome
            return scanner

        mock_scanner_class.create.side_effect = _create

    @patch("netmapper.main.ScannerFactory")
    def test_failed_switch_does_not_mark_its_devices_offline(
        self,
        mock_scanner_class,
        client,
        sample_switch_data,
        test_db,
        auth_headers,
    ):
        """Switch A scans OK, switch B fails. B's devices stay active; a
        device that vanished from A still goes offline."""
        from netmapper.exceptions import ScannerError

        sw_a = Switch(**{**sample_switch_data, "name": "A", "ip_address": "10.0.0.1"})
        sw_b = Switch(**{**sample_switch_data, "name": "B", "ip_address": "10.0.0.2"})
        test_db.add_all([sw_a, sw_b])
        test_db.commit()

        def dev(mac):
            return {"mac_address": mac, "vlan": "1", "port": "GE1/0/1"}

        self._scanners_by_host(
            mock_scanner_class,
            {
                "10.0.0.1": [dev("aa:00:00:00:00:01"), dev("aa:00:00:00:00:02")],
                "10.0.0.2": [dev("bb:00:00:00:00:01")],
            },
        )
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            client.post("/scan", headers=auth_headers)

        # Second scan: A no longer sees ...:02, B is unreachable.
        self._scanners_by_host(
            mock_scanner_class,
            {
                "10.0.0.1": [dev("aa:00:00:00:00:01")],
                "10.0.0.2": ScannerError("Could not connect to 10.0.0.2"),
            },
        )
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            client.post("/scan", headers=auth_headers)
        test_db.expire_all()

        active = {d.mac_address: d.is_active for d in test_db.query(Device).all()}
        assert active == {
            "aa:00:00:00:00:01": True,
            "aa:00:00:00:00:02": False,
            "bb:00:00:00:00:01": True,
        }
        offline = test_db.query(DeviceObservation).filter(
            DeviceObservation.event_type == "offline"
        )
        assert [o.mac_address for o in offline] == ["aa:00:00:00:00:02"]

    @patch("netmapper.main.ScannerFactory")
    def test_all_switches_failing_keeps_the_inventory_active(
        self,
        mock_scanner_class,
        client,
        sample_switch_data,
        test_db,
        auth_headers,
    ):
        """Every switch fails: seen_macs is empty, but no device may go
        offline (this used to flip the whole inventory)."""
        from netmapper.exceptions import ScannerError

        test_db.add(Switch(**sample_switch_data))
        test_db.commit()
        host = sample_switch_data["ip_address"]
        self._scanners_by_host(
            mock_scanner_class,
            {host: [{"mac_address": "cc:00:00:00:00:01", "vlan": "1", "port": "1"}]},
        )
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            client.post("/scan", headers=auth_headers)

        self._scanners_by_host(mock_scanner_class, {host: ScannerError("timeout")})
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            client.post("/scan", headers=auth_headers)
        test_db.expire_all()

        device = test_db.query(Device).one()
        assert device.is_active is True
        assert (
            test_db.query(DeviceObservation)
            .filter(DeviceObservation.event_type == "offline")
            .count()
            == 0
        )

    @patch("netmapper.main.ScannerFactory")
    def test_online_transition_emits_one_online_event(
        self,
        mock_scanner_class,
        client,
        sample_switch_data,
        test_db,
        auth_headers,
    ):
        """Device was inactive, seen again -> one ``online`` event."""
        switch = Switch(**sample_switch_data)
        test_db.add(switch)
        test_db.commit()
        switch_id = switch.id  # save before db.close() detaches the object

        # Seed an inactive device directly so we don't have to drive a
        # multi-scan setup just to get to that state.
        device = Device(
            mac_address="00:11:22:33:44:55",
            ip_address="192.168.1.10",
            port="GE1/0/1",
            vlan="1",
            switch_id=switch_id,
            is_active=False,
        )
        test_db.add(device)
        test_db.commit()

        _mock_factory(
            mock_scanner_class,
            [
                {
                    "mac_address": "00:11:22:33:44:55",
                    "ip_address": "192.168.1.10",
                    "vlan": "1",
                    "port": "GE1/0/1",
                }
            ],
        )
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            client.post("/scan", headers=auth_headers)
        # Re-query instead of refresh() because db.close() detaches objects.
        test_db.expire_all()

        online_events = (
            test_db.query(DeviceObservation)
            .filter(
                DeviceObservation.mac_address == "00:11:22:33:44:55",
                DeviceObservation.event_type == "online",
            )
            .all()
        )
        assert len(online_events) == 1

        # And the Device row should be is_active=True again (re-query, not refresh).
        reloaded_device = (
            test_db.query(Device)
            .filter(Device.mac_address == "00:11:22:33:44:55")
            .first()
        )
        assert reloaded_device is not None
        assert reloaded_device.is_active is True


# ============================================
# GET /devices/{id}/history + GET /history
# ============================================


@pytest.mark.integration
class TestHistoryEndpoints:
    """Read-side endpoints surface what the diff writer persisted."""

    @pytest.fixture(autouse=True)
    def _authenticated(self, client, auth_headers):
        # The history routes need devices:read; send admin auth on every call.
        client.headers.update(auth_headers)

    def _seed_history(self, test_db, sample_switch_data):
        """Insert a small fixture history covering all event types.

        Returns ``(device, observations)`` for assertion convenience.
        """
        switch = Switch(**sample_switch_data)
        test_db.add(switch)
        test_db.commit()
        test_db.refresh(switch)

        device = Device(
            mac_address="00:11:22:33:44:55",
            ip_address="192.168.1.10",
            port="GE1/0/1",
            vlan="1",
            switch_id=switch.id,
            is_active=True,
        )
        test_db.add(device)
        test_db.commit()
        test_db.refresh(device)

        # device_observation is RANGE-partitioned by observed_at on Postgres,
        # and the alembic seed only creates partitions for the current month
        # and the next month. Spreading observations across days risks running
        # off the partition window (e.g. when the migration ran late in a month
        # and the test seed reaches into the prior month). Use hours instead so
        # every observation stays in today's partition.
        now = datetime.now(timezone.utc)
        observations = [
            DeviceObservation(
                device_id=device.id,
                mac_address=device.mac_address,
                switch_id=switch.id,
                port="GE1/0/1",
                vlan="1",
                ip_address="192.168.1.10",
                event_type="new",
                observed_at=now - timedelta(hours=10),
                scan_id=1,
            ),
            DeviceObservation(
                device_id=device.id,
                mac_address=device.mac_address,
                switch_id=switch.id,
                port="GE1/0/2",
                vlan="1",
                ip_address="192.168.1.10",
                event_type="moved",
                observed_at=now - timedelta(hours=5),
                scan_id=2,
            ),
            DeviceObservation(
                device_id=device.id,
                mac_address=device.mac_address,
                switch_id=switch.id,
                port="GE1/0/2",
                vlan="1",
                ip_address="192.168.1.99",
                event_type="ip_changed",
                observed_at=now - timedelta(hours=1),
                scan_id=3,
            ),
        ]
        for obs in observations:
            test_db.add(obs)
        test_db.commit()

        return device, observations

    def test_get_device_history_happy_path(self, client, sample_switch_data, test_db):
        device, _ = self._seed_history(test_db, sample_switch_data)

        resp = client.get(f"/devices/{device.id}/history")
        assert resp.status_code == 200
        rows = resp.json()
        assert len(rows) == 3
        # Newest first.
        assert rows[0]["event_type"] == "ip_changed"
        assert rows[1]["event_type"] == "moved"
        assert rows[2]["event_type"] == "new"
        # Schema sanity: snapshot fields surface.
        assert rows[0]["ip_address"] == "192.168.1.99"
        assert rows[1]["port"] == "GE1/0/2"

    def test_get_device_history_event_type_filter(
        self, client, sample_switch_data, test_db
    ):
        device, _ = self._seed_history(test_db, sample_switch_data)

        resp = client.get(f"/devices/{device.id}/history?event_type=moved")
        assert resp.status_code == 200
        rows = resp.json()
        assert len(rows) == 1
        assert rows[0]["event_type"] == "moved"

    def test_get_device_history_404_for_unknown_device(self, client):
        resp = client.get("/devices/9999/history")
        assert resp.status_code == 404

    def test_get_device_history_rejects_unknown_event_type(
        self, client, sample_switch_data, test_db
    ):
        device, _ = self._seed_history(test_db, sample_switch_data)
        resp = client.get(f"/devices/{device.id}/history?event_type=bogus")
        assert resp.status_code == 400

    def test_list_history_filters_by_since_and_until(
        self, client, sample_switch_data, test_db
    ):
        """``since`` and ``until`` combine as a half-open [since, until)
        window - so seeding events at t-10h, t-5h, t-1h and asking for
        ``since=t-7h, until=t-2h`` returns ONLY the moved event.

        Note: timestamps were narrowed from days to hours so observations
        remain inside the device_observation Postgres partition window
        (see _seed_history for the partition rationale).
        """
        _, _ = self._seed_history(test_db, sample_switch_data)

        now = datetime.now(timezone.utc)
        since = (now - timedelta(hours=7)).isoformat()
        until = (now - timedelta(hours=2)).isoformat()

        resp = client.get(f"/history?since={since}&until={until}")
        assert resp.status_code == 200
        rows = resp.json()
        assert len(rows) == 1
        assert rows[0]["event_type"] == "moved"

    def test_list_history_filters_by_device_id(
        self, client, sample_switch_data, test_db
    ):
        device, _ = self._seed_history(test_db, sample_switch_data)
        resp = client.get(f"/history?device_id={device.id}")
        assert resp.status_code == 200
        assert len(resp.json()) == 3

        # Different device id -> empty.
        resp_empty = client.get(f"/history?device_id={device.id + 9999}")
        assert resp_empty.status_code == 200
        assert resp_empty.json() == []
