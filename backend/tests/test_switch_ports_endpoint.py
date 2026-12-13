"""Integration tests for GET /switches/{id}/ports.

Covers:
- 401 when unauthenticated
- 404 when switch does not exist
- 200 with empty list for non-SNMP switch with no cached data
- 200 serving from SwitchPort cache (no live poll needed)
- 200 from live MockSNMPScanner poll when no cache exists (snmp_mock type)
- 503 when SNMP scanner signals unreachable
- Correct PortEntryResponse shape
- Cache is populated after a live poll
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List
from unittest.mock import patch

import pytest

from netmapper.database import Switch, SwitchPort

pytestmark = pytest.mark.snmp


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _create_switch(db, device_type: str = "cisco_ios", port: int = 22) -> Switch:
    sw = Switch(
        name="test-switch",
        ip_address="192.0.2.50",
        username="admin",
        password="secret",
        port=port,
        device_type=device_type,
        is_active=True,
    )
    db.add(sw)
    db.commit()
    db.refresh(sw)
    return sw


def _create_cached_ports(db, switch_id: int) -> List[SwitchPort]:
    """Insert two SwitchPort rows for switch_id."""
    ports = [
        SwitchPort(
            switch_id=switch_id,
            if_index=1,
            name="GigabitEthernet0/1",
            admin_status="up",
            oper_status="up",
            speed_mbps=1000,
            in_octets=1000,
            out_octets=2000,
            in_errors=0,
            out_errors=0,
            scanned_at=datetime.now(timezone.utc),
        ),
        SwitchPort(
            switch_id=switch_id,
            if_index=2,
            name="GigabitEthernet0/2",
            admin_status="down",
            oper_status="down",
            speed_mbps=None,
            in_octets=0,
            out_octets=0,
            in_errors=0,
            out_errors=0,
            scanned_at=datetime.now(timezone.utc),
        ),
    ]
    for p in ports:
        db.add(p)
    db.commit()
    return ports


# ===========================================================================
# Tests
# ===========================================================================


class TestGetSwitchPortsEndpoint:
    """Integration tests for GET /switches/{id}/ports."""

    def test_unauthenticated_returns_401(self, client, test_db):
        sw = _create_switch(test_db)
        resp = client.get(f"/switches/{sw.id}/ports")
        assert resp.status_code == 401

    def test_switch_not_found_returns_404(self, client, test_db, admin_token):
        resp = client.get(
            "/switches/99999/ports",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert resp.status_code == 404
        assert "not found" in resp.json()["detail"].lower()

    def test_non_snmp_switch_no_cache_returns_empty_list(
        self, client, test_db, admin_token
    ):
        sw = _create_switch(test_db, device_type="cisco_ios")
        resp = client.get(
            f"/switches/{sw.id}/ports",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert resp.status_code == 200
        assert resp.json() == []

    def test_serves_cached_ports(self, client, test_db, admin_token):
        sw = _create_switch(test_db, device_type="cisco_ios")
        _create_cached_ports(test_db, sw.id)

        resp = client.get(
            f"/switches/{sw.id}/ports",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert len(data) == 2
        # Check shape
        port = data[0]
        assert "if_index" in port
        assert "name" in port
        assert "admin_status" in port
        assert "oper_status" in port
        assert port["if_index"] == 1
        assert port["name"] == "GigabitEthernet0/1"
        assert port["admin_status"] == "up"

    def test_cached_down_port_included(self, client, test_db, admin_token):
        sw = _create_switch(test_db, device_type="cisco_ios")
        _create_cached_ports(test_db, sw.id)

        resp = client.get(
            f"/switches/{sw.id}/ports",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert resp.status_code == 200
        data = resp.json()
        down = [p for p in data if p["admin_status"] == "down"]
        assert len(down) == 1
        assert down[0]["if_index"] == 2

    def test_snmp_mock_switch_live_poll(self, client, test_db, admin_token):
        """snmp_mock device_type triggers a live MockSNMPScanner poll."""
        sw = _create_switch(test_db, device_type="snmp_mock", port=161)

        resp = client.get(
            f"/switches/{sw.id}/ports",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        # MockSNMPScanner loads from fixtures -> 4 ports
        assert resp.status_code == 200
        data = resp.json()
        assert len(data) == 4

    def test_snmp_mock_live_poll_caches_result(self, client, test_db, admin_token):
        """After a live poll the results are persisted in SwitchPort."""
        sw = _create_switch(test_db, device_type="snmp_mock", port=161)

        # First request triggers the live poll
        resp1 = client.get(
            f"/switches/{sw.id}/ports",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert resp1.status_code == 200

        # Second request should serve from cache (same data)
        resp2 = client.get(
            f"/switches/{sw.id}/ports",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert resp2.status_code == 200
        assert len(resp2.json()) == len(resp1.json())

    def test_snmp_unreachable_returns_503(self, client, test_db, admin_token):
        """When the live SNMP poll fails to reach the device, return 503."""
        sw = _create_switch(test_db, device_type="snmp", port=161)

        # Patch SNMPScanner so get_port_entries() returns empty AND
        # _reachable stays False (simulates timeout).
        with patch(
            "netmapper.main.SNMPScanner.get_port_entries",
            return_value=[],
        ), patch.object(SNMPScanner, "_reachable", new=False, create=True):
            # We need to patch the instance attribute; use a different approach:
            pass

        # Simpler: patch SNMPScanner so connect() returns False
        with patch("netmapper.main.SNMPScanner") as MockClass:
            instance = MockClass.return_value
            instance.connect.return_value = False
            instance._reachable = False
            instance.get_port_entries.return_value = []

            resp = client.get(
                f"/switches/{sw.id}/ports",
                headers={"Authorization": f"Bearer {admin_token}"},
            )
        # For an snmp-type switch with no cache and unreachable device: 503
        assert resp.status_code == 503

    def test_response_fields_present(self, client, test_db, admin_token):
        """Verify all PortEntryResponse fields are present in the JSON."""
        sw = _create_switch(test_db, device_type="cisco_ios")
        _create_cached_ports(test_db, sw.id)

        resp = client.get(
            f"/switches/{sw.id}/ports",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert resp.status_code == 200
        port = resp.json()[0]
        expected_fields = {
            "if_index",
            "name",
            "admin_status",
            "oper_status",
            "speed_mbps",
            "duplex",
            "mac",
            "alias",
            "in_octets",
            "out_octets",
            "in_errors",
            "out_errors",
            "scanned_at",
        }
        assert expected_fields.issubset(set(port.keys()))


# Need to import for the 503 test
from netmapper.scanners.snmp_scanner import SNMPScanner  # noqa: E402
