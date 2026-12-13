"""Discovery and inventory feature tests.

Covers:
  Scan diff - GET /scans/{scan_id_a}/diff/{scan_id_b}: scan comparison via
        device_observation rows. Happy path (added/removed/moved/unchanged),
        404 on unknown scan, all-zero counts when both scans are empty.

  Bulk tag - POST /devices/bulk-tag: add + remove tags on multiple devices,
        tag-regex 422 rejection, not_found list for missing device ids.

  Device kind - device_classifier.py unit tests for each heuristic branch +
        None fallback. Endpoint tests for:
        - POST /devices/{id}/classify (single)
        - POST /devices/classify-all (bulk)
        - PATCH /devices/{id}/kind (operator override)
        - Invalid kind -> 422

  Credential rotation - POST /switches/{id}/mark-rotated (single) and
        POST /switches/bulk-mark-rotated (bulk).
        Verify SwitchResponse carries credentials_rotated_at.

  VLAN counts - GET /switches returns vlan_device_counts dict populated
        from active Device rows grouped by vlan.

  Port history - GET /switches/{id}/port-history: limit honoured,
        newest-first. GET /switches/{id}/port-traffic: 501 (not
        implemented) response. 404 on unknown switch for both endpoints.

Notes on CSRF: all mutating endpoints use Depends(require_csrf).  The
require_csrf implementation bypasses the check when an ``Authorization:
Bearer ...`` header is present (Bearer tokens cannot be CSRF'd).  The
``auth_headers`` fixture provides Bearer auth, so no CSRF token header
is needed in these tests.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from netmapper.database import (
    Device,
    DeviceObservation,
    ScanHistory,
    Switch,
)

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _make_switch(db, *, ip="10.0.0.1", name="Core-1") -> Switch:
    s = Switch(
        name=name,
        ip_address=ip,
        username="admin",
        password="s3cret",
        device_type="hp_comware",
        port=22,
        is_active=True,
    )
    db.add(s)
    db.commit()
    db.refresh(s)
    return s


def _make_device(
    db, *, mac: str, switch: Switch, port: str = "GE1/0/1", vlan: str = "1"
) -> Device:
    d = Device(
        mac_address=mac,
        ip_address=None,
        is_active=True,
        switch_id=switch.id,
        port=port,
        vlan=vlan,
    )
    db.add(d)
    db.commit()
    db.refresh(d)
    return d


def _make_scan_history(db, *, scan_id: int, switch_count: int = 1) -> ScanHistory:
    h = ScanHistory(
        scan_id=scan_id,
        started_at=datetime.now(timezone.utc),
        status="success",
        trigger="manual",
        switch_count=switch_count,
        switches_done=switch_count,
        device_count=0,
    )
    db.add(h)
    db.commit()
    db.refresh(h)
    return h


def _make_obs(
    db, *, scan_id: int, device: Device, switch: Switch, port: str = "GE1/0/1"
) -> DeviceObservation:
    obs = DeviceObservation(
        scan_id=scan_id,
        device_id=device.id,
        mac_address=device.mac_address,
        switch_id=switch.id,
        port=port,
        event_type="new",
        observed_at=datetime.now(timezone.utc),
    )
    db.add(obs)
    db.commit()
    db.refresh(obs)
    return obs


# ---------------------------------------------------------------------------
# Scan diff
# ---------------------------------------------------------------------------


@pytest.mark.inventory
class TestScanDiff:
    """GET /scans/{a}/diff/{b} - scan comparison via device_observation."""

    def test_404_unknown_scan_a(self, client, test_db, auth_headers):
        _make_scan_history(test_db, scan_id=9999)
        resp = client.get("/scans/1111/diff/9999", headers=auth_headers)
        assert resp.status_code == 404
        assert "1111" in resp.json()["detail"]

    def test_404_unknown_scan_b(self, client, test_db, auth_headers):
        _make_scan_history(test_db, scan_id=1111)
        resp = client.get("/scans/1111/diff/9999", headers=auth_headers)
        assert resp.status_code == 404

    def test_both_empty_all_zero(self, client, test_db, auth_headers):
        _make_scan_history(test_db, scan_id=1001)
        _make_scan_history(test_db, scan_id=1002)
        resp = client.get("/scans/1001/diff/1002", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["added"] == []
        assert data["removed"] == []
        assert data["moved"] == []
        assert data["unchanged_count"] == 0

    def test_happy_path_added_removed_moved_unchanged(
        self, client, test_db, auth_headers
    ):
        sw = _make_switch(test_db)

        # Devices
        d_only_a = _make_device(
            test_db, mac="aa:bb:cc:00:00:01", switch=sw, port="GE1/0/1"
        )
        d_only_b = _make_device(
            test_db, mac="aa:bb:cc:00:00:02", switch=sw, port="GE1/0/2"
        )
        d_moved = _make_device(
            test_db, mac="aa:bb:cc:00:00:03", switch=sw, port="GE1/0/3"
        )
        d_same = _make_device(
            test_db, mac="aa:bb:cc:00:00:04", switch=sw, port="GE1/0/4"
        )

        _make_scan_history(test_db, scan_id=2001)
        _make_scan_history(test_db, scan_id=2002)

        # Scan A: d_only_a, d_moved (port GE1/0/3), d_same
        _make_obs(test_db, scan_id=2001, device=d_only_a, switch=sw, port="GE1/0/1")
        _make_obs(test_db, scan_id=2001, device=d_moved, switch=sw, port="GE1/0/3")
        _make_obs(test_db, scan_id=2001, device=d_same, switch=sw, port="GE1/0/4")

        # Scan B: d_only_b, d_moved (now port GE1/0/9), d_same
        _make_obs(test_db, scan_id=2002, device=d_only_b, switch=sw, port="GE1/0/2")
        _make_obs(test_db, scan_id=2002, device=d_moved, switch=sw, port="GE1/0/9")
        _make_obs(test_db, scan_id=2002, device=d_same, switch=sw, port="GE1/0/4")

        resp = client.get("/scans/2001/diff/2002", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        data = resp.json()

        added_macs = {e["mac_address"] for e in data["added"]}
        removed_macs = {e["mac_address"] for e in data["removed"]}
        moved_macs = {e["mac_address"] for e in data["moved"]}

        assert "aa:bb:cc:00:00:02" in added_macs
        assert "aa:bb:cc:00:00:01" in removed_macs
        assert "aa:bb:cc:00:00:03" in moved_macs
        assert data["unchanged_count"] == 1  # d_same

        # Verify moved entry has old/new port
        moved_entry = next(
            e for e in data["moved"] if e["mac_address"] == "aa:bb:cc:00:00:03"
        )
        assert moved_entry["old_port"] == "GE1/0/3"
        assert moved_entry["new_port"] == "GE1/0/9"

        # Verify scan summary is present
        assert data["scan_a"]["id"] == 2001
        assert data["scan_b"]["id"] == 2002


# ---------------------------------------------------------------------------
# Bulk tag operations
# ---------------------------------------------------------------------------


@pytest.mark.inventory
class TestBulkTag:
    """POST /devices/bulk-tag - add + remove tags.

    Bearer auth bypasses CSRF, so no X-CSRF-Token header is needed.
    """

    def _create_device_with_tags(self, db, mac, switch, tags=None):
        import json as _json

        d = _make_device(db, mac=mac, switch=switch)
        if tags is not None:
            d.tags_json = _json.dumps(tags)
            db.commit()
            db.refresh(d)
        return d

    def test_add_tags(self, client, test_db, auth_headers):
        sw = _make_switch(test_db)
        d = self._create_device_with_tags(test_db, "bb:00:00:00:00:01", sw)
        resp = client.post(
            "/devices/bulk-tag",
            json={"device_ids": [d.id], "add_tags": ["prod", "web"]},
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["updated"] == 1
        assert data["not_found"] == []

        # Verify tags persisted.
        test_db.refresh(d)
        import json as _json

        assert "prod" in _json.loads(d.tags_json)
        assert "web" in _json.loads(d.tags_json)

    def test_remove_tags(self, client, test_db, auth_headers):
        import json as _json

        sw = _make_switch(test_db)
        d = self._create_device_with_tags(
            test_db, "bb:00:00:00:00:02", sw, tags=["prod", "web"]
        )
        resp = client.post(
            "/devices/bulk-tag",
            json={"device_ids": [d.id], "remove_tags": ["prod"]},
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        test_db.refresh(d)
        remaining = _json.loads(d.tags_json)
        assert "prod" not in remaining
        assert "web" in remaining

    def test_tag_regex_rejection_422(self, client, test_db, auth_headers):
        sw = _make_switch(test_db)
        d = _make_device(test_db, mac="bb:00:00:00:00:03", switch=sw)
        # Tags with spaces are invalid (only ^[a-zA-Z0-9_-]{1,40}$ allowed).
        resp = client.post(
            "/devices/bulk-tag",
            json={"device_ids": [d.id], "add_tags": ["invalid tag"]},
            headers=auth_headers,
        )
        assert resp.status_code == 422

    def test_not_found_list_populated(self, client, test_db, auth_headers):
        sw = _make_switch(test_db)
        d = _make_device(test_db, mac="bb:00:00:00:00:04", switch=sw)
        resp = client.post(
            "/devices/bulk-tag",
            json={"device_ids": [d.id, 99999], "add_tags": ["ok-tag"]},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["updated"] == 1
        assert 99999 in data["not_found"]

    def test_add_and_remove_combined(self, client, test_db, auth_headers):
        import json as _json

        sw = _make_switch(test_db)
        d = self._create_device_with_tags(
            test_db, "bb:00:00:00:00:05", sw, tags=["old"]
        )
        resp = client.post(
            "/devices/bulk-tag",
            json={"device_ids": [d.id], "add_tags": ["new"], "remove_tags": ["old"]},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        test_db.refresh(d)
        tags = _json.loads(d.tags_json)
        assert "new" in tags
        assert "old" not in tags


# ---------------------------------------------------------------------------
# Smart device categorisation
# ---------------------------------------------------------------------------


@pytest.mark.classification
class TestDeviceClassifierUnit:
    """Unit tests for device_classifier.classify_device pure function."""

    def test_network_equipment_via_lldp(self):
        from netmapper.device_classifier import classify_device

        assert (
            classify_device(
                vendor=None,
                lldp_sys_descr="Cisco IOS Switch v15.2",
                open_port_count=0,
            )
            == "network-equipment"
        )
        assert (
            classify_device(
                vendor="Other",
                lldp_sys_descr="Linux Router 5.15",
                open_port_count=0,
            )
            == "network-equipment"
        )
        assert (
            classify_device(
                vendor=None,
                lldp_sys_descr="FortiGate Firewall v7",
                open_port_count=0,
            )
            == "network-equipment"
        )

    def test_printer_via_vendor(self):
        from netmapper.device_classifier import classify_device

        assert (
            classify_device(
                vendor="HP LaserJet Printing", lldp_sys_descr=None, open_port_count=0
            )
            == "printer"
        )
        assert (
            classify_device(
                vendor="Brother Industries", lldp_sys_descr=None, open_port_count=0
            )
            == "printer"
        )
        assert (
            classify_device(vendor="Canon Inc.", lldp_sys_descr=None, open_port_count=0)
            == "printer"
        )
        assert (
            classify_device(vendor="Epson", lldp_sys_descr=None, open_port_count=0)
            == "printer"
        )

    def test_mobile_via_vendor_low_ports(self):
        from netmapper.device_classifier import classify_device

        assert (
            classify_device(
                vendor="Apple, Inc.", lldp_sys_descr=None, open_port_count=0
            )
            == "mobile"
        )
        assert (
            classify_device(
                vendor="Samsung Electronics",
                lldp_sys_descr=None,
                open_port_count=1,
            )
            == "mobile"
        )
        # High port count -> not mobile (rule 3 fires only when open_port_count <= 1)
        result = classify_device(
            vendor="Apple, Inc.", lldp_sys_descr=None, open_port_count=5
        )
        assert result != "mobile"

    def test_iot_via_vendor(self):
        from netmapper.device_classifier import classify_device

        assert (
            classify_device(
                vendor="Raspberry Pi Foundation",
                lldp_sys_descr=None,
                open_port_count=0,
            )
            == "iot"
        )
        assert (
            classify_device(
                vendor="Espressif Inc.", lldp_sys_descr=None, open_port_count=0
            )
            == "iot"
        )
        assert (
            classify_device(
                vendor="Belkin International",
                lldp_sys_descr=None,
                open_port_count=0,
            )
            == "iot"
        )

    def test_server_via_port_count(self):
        from netmapper.device_classifier import classify_device

        # Unknown vendor + 5+ ports -> server
        assert (
            classify_device(vendor=None, lldp_sys_descr=None, open_port_count=5)
            == "server"
        )
        assert (
            classify_device(
                vendor="Unknown Corp", lldp_sys_descr=None, open_port_count=10
            )
            == "server"
        )
        # Printer vendor with 5 ports should NOT be "server" (exclusion list).
        result = classify_device(
            vendor="Canon Inc.", lldp_sys_descr=None, open_port_count=5
        )
        assert result != "server"

    def test_workstation_via_vendor(self):
        from netmapper.device_classifier import classify_device

        assert (
            classify_device(vendor="Dell Inc.", lldp_sys_descr=None, open_port_count=0)
            == "workstation"
        )
        assert (
            classify_device(vendor="Lenovo", lldp_sys_descr=None, open_port_count=0)
            == "workstation"
        )
        assert (
            classify_device(
                vendor="Microsoft Corporation",
                lldp_sys_descr=None,
                open_port_count=0,
            )
            == "workstation"
        )

    def test_none_when_unsure(self):
        from netmapper.device_classifier import classify_device

        # No signals at all.
        assert (
            classify_device(vendor=None, lldp_sys_descr=None, open_port_count=0) is None
        )
        # Unknown vendor, low port count -> no rule fires.
        assert (
            classify_device(
                vendor="Random Vendor XYZ", lldp_sys_descr=None, open_port_count=2
            )
            is None
        )

    def test_lldp_takes_priority_over_vendor(self):
        from netmapper.device_classifier import classify_device

        # Vendor says Dell (workstation) but LLDP says Router -> network-equipment wins
        result = classify_device(
            vendor="Dell Inc.",
            lldp_sys_descr="Juniper Router OS",
            open_port_count=0,
        )
        assert result == "network-equipment"


@pytest.mark.classification
class TestDeviceClassifyEndpoints:
    """Endpoint tests for device kind classify and override.

    Bearer auth bypasses CSRF.
    """

    def test_classify_single(self, client, test_db, auth_headers):
        sw = _make_switch(test_db)
        d = _make_device(test_db, mac="cc:00:00:00:00:01", switch=sw)
        d.vendor = "Dell Inc."
        test_db.commit()
        resp = client.post(
            f"/devices/{d.id}/classify",
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        # device_kind should be set (Dell -> workstation) and timestamp present.
        assert data["device_kind"] == "workstation"
        assert data["device_kind_classified_at"] is not None

    def test_classify_single_404(self, client, test_db, auth_headers):
        resp = client.post("/devices/99999/classify", headers=auth_headers)
        assert resp.status_code == 404

    def test_classify_all(self, client, test_db, auth_headers):
        sw = _make_switch(test_db)
        # Two unclassified devices.
        _make_device(test_db, mac="cc:00:00:00:00:02", switch=sw)
        _make_device(test_db, mac="cc:00:00:00:00:03", switch=sw)
        resp = client.post("/devices/classify-all", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert "classified" in data
        assert data["classified"] >= 2

    def test_patch_kind_override_valid(self, client, test_db, auth_headers):
        sw = _make_switch(test_db)
        d = _make_device(test_db, mac="cc:00:00:00:00:04", switch=sw)
        resp = client.patch(
            f"/devices/{d.id}/kind",
            json={"device_kind": "server"},
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["device_kind"] == "server"
        assert data["device_kind_classified_at"] is not None

    def test_patch_kind_override_null(self, client, test_db, auth_headers):
        sw = _make_switch(test_db)
        d = _make_device(test_db, mac="cc:00:00:00:00:05", switch=sw)
        d.device_kind = "workstation"
        test_db.commit()
        resp = client.patch(
            f"/devices/{d.id}/kind",
            json={"device_kind": None},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["device_kind"] is None

    def test_patch_kind_invalid_422(self, client, test_db, auth_headers):
        sw = _make_switch(test_db)
        d = _make_device(test_db, mac="cc:00:00:00:00:06", switch=sw)
        resp = client.patch(
            f"/devices/{d.id}/kind",
            json={"device_kind": "not-a-real-kind"},
            headers=auth_headers,
        )
        assert resp.status_code == 422


# ---------------------------------------------------------------------------
# Per-switch credential rotation tracking
# ---------------------------------------------------------------------------


@pytest.mark.inventory
class TestCredentialRotation:
    """POST /switches/{id}/mark-rotated and bulk variant.

    Bearer auth bypasses CSRF.
    """

    def _create_switch(self, db, ip="10.2.2.1"):
        sw = Switch(
            name=f"SW-{ip}",
            ip_address=ip,
            username="admin",
            password="s3cret",
            device_type="hp_comware",
            port=22,
            is_active=True,
        )
        db.add(sw)
        db.commit()
        db.refresh(sw)
        return sw

    def test_mark_rotated_single(self, client, test_db, auth_headers):
        sw = self._create_switch(test_db, ip="10.2.2.1")
        assert sw.credentials_rotated_at is None

        resp = client.post(
            f"/switches/{sw.id}/mark-rotated",
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["credentials_rotated_at"] is not None
        assert data["id"] == sw.id

    def test_mark_rotated_404(self, client, test_db, auth_headers):
        resp = client.post("/switches/99999/mark-rotated", headers=auth_headers)
        assert resp.status_code == 404

    def test_bulk_mark_rotated(self, client, test_db, auth_headers):
        sw1 = self._create_switch(test_db, ip="10.3.3.1")
        sw2 = self._create_switch(test_db, ip="10.3.3.2")

        resp = client.post(
            "/switches/bulk-mark-rotated",
            json={"switch_ids": [sw1.id, sw2.id]},
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["updated"] == 2
        assert data["not_found"] == []

        # Verify DB updated.
        test_db.refresh(sw1)
        test_db.refresh(sw2)
        assert sw1.credentials_rotated_at is not None
        assert sw2.credentials_rotated_at is not None

    def test_bulk_mark_rotated_with_missing(self, client, test_db, auth_headers):
        sw = self._create_switch(test_db, ip="10.4.4.1")
        resp = client.post(
            "/switches/bulk-mark-rotated",
            json={"switch_ids": [sw.id, 99999]},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["updated"] == 1
        assert 99999 in data["not_found"]

    def test_switch_response_carries_credentials_rotated_at(
        self, client, test_db, auth_headers
    ):
        """GET /switches must include credentials_rotated_at field (None initially)."""
        sw = self._create_switch(test_db, ip="10.5.5.1")
        resp = client.get("/switches", headers=auth_headers)
        assert resp.status_code == 200
        switches = resp.json()
        target = next((s for s in switches if s["id"] == sw.id), None)
        assert target is not None
        # Field must be present; None before any rotation is confirmed.
        assert "credentials_rotated_at" in target


# ---------------------------------------------------------------------------
# Topology VLAN heatmap data
# ---------------------------------------------------------------------------


@pytest.mark.inventory
class TestVlanHeatmap:
    """GET /switches returns vlan_device_counts per node."""

    def test_vlan_device_counts_populated(self, client, test_db, auth_headers):
        sw = _make_switch(test_db)
        # 3 devices on VLAN 10, 2 on VLAN 20.
        _make_device(test_db, mac="dd:00:00:00:01:01", switch=sw, vlan="10")
        _make_device(test_db, mac="dd:00:00:00:01:02", switch=sw, vlan="10")
        _make_device(test_db, mac="dd:00:00:00:01:03", switch=sw, vlan="10")
        _make_device(test_db, mac="dd:00:00:00:01:04", switch=sw, vlan="20")
        _make_device(test_db, mac="dd:00:00:00:01:05", switch=sw, vlan="20")

        resp = client.get("/switches", headers=auth_headers)
        assert resp.status_code == 200
        switches = resp.json()
        target = next((s for s in switches if s["id"] == sw.id), None)
        assert target is not None
        counts = target["vlan_device_counts"]
        assert isinstance(counts, dict)
        assert counts.get("10") == 3
        assert counts.get("20") == 2

    def test_vlan_device_counts_empty_when_no_devices(
        self, client, test_db, auth_headers
    ):
        sw = _make_switch(test_db)
        resp = client.get("/switches", headers=auth_headers)
        assert resp.status_code == 200
        switches = resp.json()
        target = next((s for s in switches if s["id"] == sw.id), None)
        assert target is not None
        assert target["vlan_device_counts"] == {}

    def test_inactive_devices_excluded(self, client, test_db, auth_headers):
        """Inactive devices must NOT appear in vlan_device_counts."""
        sw = _make_switch(test_db)
        _make_device(test_db, mac="dd:00:00:00:02:01", switch=sw, vlan="30")
        inactive = Device(
            mac_address="dd:00:00:00:02:02",
            is_active=False,
            switch_id=sw.id,
            vlan="30",
        )
        test_db.add(inactive)
        test_db.commit()

        resp = client.get("/switches", headers=auth_headers)
        assert resp.status_code == 200
        switches = resp.json()
        target = next((s for s in switches if s["id"] == sw.id), None)
        assert target is not None
        counts = target["vlan_device_counts"]
        # Only the active device should count.
        assert counts.get("30") == 1


# ---------------------------------------------------------------------------
# Per-switch port history + port traffic
# ---------------------------------------------------------------------------


@pytest.mark.inventory
class TestPortHistory:
    """GET /switches/{id}/port-history and port-traffic."""

    def test_port_history_404_unknown_switch(self, client, test_db, auth_headers):
        resp = client.get("/switches/99999/port-history", headers=auth_headers)
        assert resp.status_code == 404

    def test_port_history_returns_newest_first(self, client, test_db, auth_headers):
        sw = _make_switch(test_db)
        d = _make_device(test_db, mac="ee:00:00:00:00:01", switch=sw)

        # Create observations with different timestamps.
        older = DeviceObservation(
            scan_id=3001,
            device_id=d.id,
            mac_address=d.mac_address,
            switch_id=sw.id,
            port="GE1/0/1",
            event_type="new",
            observed_at=datetime.now(timezone.utc) - timedelta(hours=2),
        )
        newer = DeviceObservation(
            scan_id=3002,
            device_id=d.id,
            mac_address=d.mac_address,
            switch_id=sw.id,
            port="GE1/0/2",
            event_type="moved",
            observed_at=datetime.now(timezone.utc) - timedelta(hours=1),
        )
        test_db.add_all([older, newer])
        test_db.commit()

        resp = client.get(f"/switches/{sw.id}/port-history", headers=auth_headers)
        assert resp.status_code == 200
        rows = resp.json()
        assert len(rows) >= 2
        # Newest first: "moved" (1 h ago) before "new" (2 h ago).
        change_kinds = [r["change_kind"] for r in rows]
        assert change_kinds[0] == "moved"
        assert change_kinds[1] == "new"

    def test_port_history_limit_honoured(self, client, test_db, auth_headers):
        sw = _make_switch(test_db)
        d = _make_device(test_db, mac="ee:00:00:00:00:02", switch=sw)

        # Insert 5 observations.
        for i in range(5):
            obs = DeviceObservation(
                scan_id=4000 + i,
                device_id=d.id,
                mac_address=d.mac_address,
                switch_id=sw.id,
                port=f"GE1/0/{i}",
                event_type="new",
                observed_at=datetime.now(timezone.utc) - timedelta(hours=i),
            )
            test_db.add(obs)
        test_db.commit()

        resp = client.get(
            f"/switches/{sw.id}/port-history?limit=3", headers=auth_headers
        )
        assert resp.status_code == 200
        assert len(resp.json()) == 3

    def test_port_traffic_501_not_implemented(self, client, test_db, auth_headers):
        sw = _make_switch(test_db)
        resp = client.get(f"/switches/{sw.id}/port-traffic", headers=auth_headers)
        assert resp.status_code == 501

    def test_port_traffic_404_unknown_switch(self, client, test_db, auth_headers):
        resp = client.get("/switches/99999/port-traffic", headers=auth_headers)
        assert resp.status_code == 404
