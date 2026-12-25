"""Tests for B2 bulk device operations and CSV export.

Covers:

* POST /devices/bulk-action (delete + rescan)
* GET /devices.csv (export with optional filters)
"""

from __future__ import annotations

import csv
import io

import pytest

from netmapper.database import AuditLog, Device, Switch, User
from netmapper.security import hash_password

# ------------------------------------------------------------------ helpers


def _make_switch(db, *, name="sw1", ip="10.0.0.1"):
    sw = Switch(
        name=name,
        ip_address=ip,
        username="admin",
        password="pass",
        device_type="hp_comware",
        port=22,
    )
    db.add(sw)
    db.commit()
    db.refresh(sw)
    return sw


def _make_device(db, *, mac, switch=None, vendor=None, vlan=None, ip=None):
    dev = Device(
        mac_address=mac,
        ip_address=ip or f"10.1.0.{mac[-2:].replace(':', '')}",
        vendor=vendor,
        vlan=vlan,
        switch_id=switch.id if switch else None,
        is_active=True,
    )
    db.add(dev)
    db.commit()
    db.refresh(dev)
    return dev


def _admin(db, username="admin", password="Admin!Pass1"):
    u = User(
        username=username,
        hashed_password=hash_password(password),
        role="admin",
        is_active=True,
        is_superuser=True,
        must_change_password=False,
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    return u


def _viewer(db):
    u = User(
        username="viewer",
        hashed_password=hash_password("View!Pass1"),
        role="viewer",
        is_active=True,
        is_superuser=False,
        must_change_password=False,
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    return u


def _login(client, username, password):
    r = client.post(
        "/auth/login/json", json={"username": username, "password": password}
    )
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _auth(client, username="admin", password="Admin!Pass1"):
    return {"Authorization": f"Bearer {_login(client, username, password)}"}


# ================================================================== bulk-action


@pytest.mark.integration
class TestBulkDelete:
    def test_bulk_delete_happy_path(self, client, test_db):
        """Create 3 devices, delete 2, third still present, audit row exists."""
        _admin(test_db)
        sw = _make_switch(test_db)
        d1 = _make_device(test_db, mac="aa:bb:cc:dd:ee:01", switch=sw)
        d2 = _make_device(test_db, mac="aa:bb:cc:dd:ee:02", switch=sw)
        d3 = _make_device(test_db, mac="aa:bb:cc:dd:ee:03", switch=sw)
        # Capture IDs before the request; after the bulk delete the ORM objects
        # are stale and accessing .id would raise ObjectDeletedError.
        id1, id2, id3 = d1.id, d2.id, d3.id
        # Log in first, then capture the audit count AFTER login (login itself
        # writes an auth.login.success audit row that we don't want to count).
        headers = _auth(client)
        before_audit = test_db.query(AuditLog).count()

        r = client.post(
            "/devices/bulk-action",
            json={"action": "delete", "device_ids": [id1, id2]},
            headers=headers,
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["action"] == "delete"
        assert body["requested"] == 2
        assert body["affected"] == 2
        assert body["not_found"] == []

        # d1 and d2 gone, d3 still present.
        test_db.expire_all()  # flush the session cache so queries hit the DB
        assert test_db.query(Device).filter(Device.id == id1).first() is None
        assert test_db.query(Device).filter(Device.id == id2).first() is None
        assert test_db.query(Device).filter(Device.id == id3).first() is not None

        # Exactly one new audit row with action=devices.bulk_delete.
        audit_rows = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "devices.bulk_delete")
            .all()
        )
        assert len(audit_rows) == 1
        assert test_db.query(AuditLog).count() == before_audit + 1
        assert audit_rows[0].context["affected"] == 2

    def test_bulk_delete_with_missing_ids(self, client, test_db):
        """One nonexistent ID -> not_found reports it, others deleted."""
        _admin(test_db)
        sw = _make_switch(test_db)
        d1 = _make_device(test_db, mac="aa:bb:cc:dd:ee:11", switch=sw)
        id1 = d1.id  # capture before request
        missing_id = 99999

        r = client.post(
            "/devices/bulk-action",
            json={"action": "delete", "device_ids": [id1, missing_id]},
            headers=_auth(client),
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["affected"] == 1
        assert missing_id in body["not_found"]
        test_db.expire_all()
        assert test_db.query(Device).filter(Device.id == id1).first() is None

    def test_bulk_delete_requires_auth(self, client, test_db):
        """No token -> 401."""
        r = client.post(
            "/devices/bulk-action",
            json={"action": "delete", "device_ids": [1]},
        )
        assert r.status_code == 401

    def test_bulk_delete_requires_admin(self, client, test_db):
        """Viewer token -> 403."""
        _viewer(test_db)
        token = _login(client, "viewer", "View!Pass1")
        r = client.post(
            "/devices/bulk-action",
            json={"action": "delete", "device_ids": [1]},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 403

    def test_bulk_delete_max_size(self, client, test_db):
        """1001 IDs -> 422 (Pydantic max_length validation)."""
        _admin(test_db)
        r = client.post(
            "/devices/bulk-action",
            json={"action": "delete", "device_ids": list(range(1001))},
            headers=_auth(client),
        )
        assert r.status_code == 422

    def test_bulk_action_unknown_returns_422(self, client, test_db):
        """Unknown action value -> 422 (Literal validation)."""
        _admin(test_db)
        r = client.post(
            "/devices/bulk-action",
            json={"action": "explode", "device_ids": [1]},
            headers=_auth(client),
        )
        assert r.status_code == 422


@pytest.mark.integration
class TestBulkRescan:
    def test_bulk_rescan_returns_affected_switches(self, client, test_db, mocker):
        """Rescan resolves unique switch_ids and triggers _run_scan for those switches.

        The ScannerFactory is mocked so no real SSH is attempted. We verify
        the endpoint returns action="rescan", affected=<number of switches>,
        and a devices.bulk_rescan AuditLog row was written.
        """
        _admin(test_db)
        sw = _make_switch(test_db, name="sw-rescan", ip="10.0.1.1")
        d1 = _make_device(test_db, mac="aa:bb:cc:dd:ff:01", switch=sw)
        d2 = _make_device(test_db, mac="aa:bb:cc:dd:ff:02", switch=sw)

        # Mock out the scanner so _run_scan doesn't attempt real SSH.
        mock_scanner = mocker.MagicMock()
        mock_scanner.scan.return_value = []
        mock_scanner.get_device_info.return_value = None
        mock_scanner.get_lldp_neighbors.return_value = []
        mocker.patch("netmapper.main.ScannerFactory.create", return_value=mock_scanner)

        before_audit = test_db.query(AuditLog).count()
        r = client.post(
            "/devices/bulk-action",
            json={"action": "rescan", "device_ids": [d1.id, d2.id]},
            headers=_auth(client),
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["action"] == "rescan"
        assert body["requested"] == 2
        assert body["affected"] == 1  # one unique switch_id
        assert body["not_found"] == []

        # AuditLog row for the rescan itself.
        rescan_audit = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "devices.bulk_rescan")
            .all()
        )
        assert len(rescan_audit) >= 1
        # The overall audit count grew (rescan + scan.complete).
        assert test_db.query(AuditLog).count() > before_audit

    def test_bulk_rescan_no_switch_id(self, client, test_db):
        """Devices with no switch_id -> affected=0, no scan triggered."""
        _admin(test_db)
        # Device with switch_id=None (no switch assignment)
        d = _make_device(test_db, mac="aa:bb:cc:dd:aa:01", switch=None)

        r = client.post(
            "/devices/bulk-action",
            json={"action": "rescan", "device_ids": [d.id]},
            headers=_auth(client),
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["affected"] == 0


# ================================================================== CSV export


@pytest.mark.integration
class TestCsvExport:
    @pytest.fixture(autouse=True)
    def _authenticated(self, client, auth_headers):
        # GET /devices.csv needs devices:read; send admin auth on every call.
        client.headers.update(auth_headers)

    def test_csv_export_requires_auth(self, client):
        assert (
            client.get("/devices.csv", headers={"Authorization": ""}).status_code == 401
        )

    def test_csv_export_happy_path(self, client, test_db):
        """Two devices on one switch -> correct headers and both rows."""
        sw = _make_switch(test_db, name="MySW", ip="10.0.2.1")
        _make_device(test_db, mac="cc:dd:ee:ff:00:01", switch=sw, vendor="CiscoV")
        _make_device(test_db, mac="cc:dd:ee:ff:00:02", switch=sw, vendor="HPE")

        r = client.get("/devices.csv")
        assert r.status_code == 200
        assert "text/csv" in r.headers["content-type"]
        assert "attachment" in r.headers["content-disposition"]
        assert "devices.csv" in r.headers["content-disposition"]

        # Parse the body as CSV and verify.
        rows = list(csv.DictReader(io.StringIO(r.text)))
        assert len(rows) == 2
        macs = {row["mac_address"] for row in rows}
        assert "cc:dd:ee:ff:00:01" in macs
        assert "cc:dd:ee:ff:00:02" in macs
        # switch_name should be populated from the switch.
        for row in rows:
            assert row["switch_name"] == "MySW"

    def test_csv_export_empty(self, client, test_db):
        """No devices -> header row only."""
        r = client.get("/devices.csv")
        assert r.status_code == 200
        lines = [ln for ln in r.text.splitlines() if ln.strip()]
        assert len(lines) == 1  # header only
        assert "mac_address" in lines[0]

    def test_csv_export_vendor_filter(self, client, test_db):
        """Filter by vendor substring -> only matching row returned."""
        sw = _make_switch(test_db, name="sw-filter", ip="10.0.3.1")
        _make_device(
            test_db, mac="11:22:33:44:55:66", switch=sw, vendor="Cisco Systems"
        )
        _make_device(
            test_db, mac="11:22:33:44:55:77", switch=sw, vendor="HP Enterprise"
        )

        r = client.get("/devices.csv?vendor=cisco")
        assert r.status_code == 200
        rows = list(csv.DictReader(io.StringIO(r.text)))
        assert len(rows) == 1
        assert rows[0]["mac_address"] == "11:22:33:44:55:66"

    def test_csv_export_is_active_filter(self, client, test_db):
        """is_active=false returns only inactive devices."""
        sw = _make_switch(test_db, name="sw-active", ip="10.0.4.1")
        _make_device(test_db, mac="aa:aa:aa:aa:aa:01", switch=sw)
        inactive = Device(
            mac_address="aa:aa:aa:aa:aa:02",
            ip_address="10.2.0.2",
            switch_id=sw.id,
            is_active=False,
        )
        test_db.add(inactive)
        test_db.commit()

        r = client.get("/devices.csv?is_active=false")
        assert r.status_code == 200
        rows = list(csv.DictReader(io.StringIO(r.text)))
        assert len(rows) == 1
        assert rows[0]["mac_address"] == "aa:aa:aa:aa:aa:02"

    def test_csv_export_handles_commas_in_fields(self, client, test_db):
        """interface_description with comma is properly quoted in CSV output."""
        sw = _make_switch(test_db, name="sw-comma", ip="10.0.5.1")
        dev = Device(
            mac_address="bb:bb:bb:bb:bb:01",
            ip_address="10.3.0.1",
            switch_id=sw.id,
            is_active=True,
            interface_description="server, rack 4",
        )
        test_db.add(dev)
        test_db.commit()

        r = client.get("/devices.csv")
        assert r.status_code == 200
        rows = list(csv.DictReader(io.StringIO(r.text)))
        # The csv module round-trip correctly quoted/unquoted the description.
        matching = [row for row in rows if row["mac_address"] == "bb:bb:bb:bb:bb:01"]
        assert len(matching) == 1
        assert matching[0]["interface_description"] == "server, rack 4"

    def test_csv_export_streaming(self, client, test_db):
        """Response is iterable (streaming). Verify we can read it line-by-line."""
        sw = _make_switch(test_db, name="sw-stream", ip="10.0.6.1")
        _make_device(test_db, mac="cc:cc:cc:cc:cc:01", switch=sw)

        r = client.get("/devices.csv")
        assert r.status_code == 200
        # The TestClient materialises the full body; check we can iterate lines.
        lines = [ln for ln in r.text.splitlines() if ln.strip()]
        # At least header + 1 data row.
        assert len(lines) >= 2

    def test_csv_export_vlan_filter(self, client, test_db):
        """Filter by exact vlan -> only matching row returned."""
        sw = _make_switch(test_db, name="sw-vlan", ip="10.0.7.1")
        _make_device(test_db, mac="dd:dd:dd:dd:dd:01", switch=sw, vlan="10")
        _make_device(test_db, mac="dd:dd:dd:dd:dd:02", switch=sw, vlan="20")

        r = client.get("/devices.csv?vlan=10")
        assert r.status_code == 200
        rows = list(csv.DictReader(io.StringIO(r.text)))
        assert len(rows) == 1
        assert rows[0]["vlan"] == "10"

    def test_csv_export_switch_id_filter(self, client, test_db):
        """Filter by switch_id -> only devices on that switch returned."""
        sw1 = _make_switch(test_db, name="sw-a", ip="10.0.8.1")
        sw2 = _make_switch(test_db, name="sw-b", ip="10.0.8.2")
        _make_device(test_db, mac="ee:ee:ee:ee:ee:01", switch=sw1)
        _make_device(test_db, mac="ee:ee:ee:ee:ee:02", switch=sw2)

        r = client.get(f"/devices.csv?switch_id={sw1.id}")
        assert r.status_code == 200
        rows = list(csv.DictReader(io.StringIO(r.text)))
        assert len(rows) == 1
        assert rows[0]["switch_id"] == str(sw1.id)
