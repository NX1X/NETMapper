"""Unit tests for the SNMP scanner plugin.

Covers:
- MockSNMPScanner fixture loading (v2c and v3 config paths)
- scan_ports() parsing + PortEntry shape
- scan_mac_address_table() parsing + MacEntry shape
- scan_arp_table() parsing + ArpEntry shape
- scan_lldp_neighbors() parsing + NeighborEntry shape
- scan() orchestration (full scan path via MockSNMPScanner)
- connect() / disconnect() semantics
- Error handling: missing fixture dir, malformed JSON, empty fixture
- SNMPScanner._mac_hex() helper
- SNMPScanner._admin_str / _oper_str maps
- Factory registration for "snmp", "snmpv3", "snmp_mock"
- get_port_entries() synchronous wrapper
- get_mac_address_table() synchronous wrapper
- get_arp_table() synchronous wrapper
- get_lldp_neighbors() synchronous wrapper
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, Dict

import pytest

from netmapper.scanners.snmp_scanner import (
    ArpEntry,
    MacEntry,
    NeighborEntry,
    PortEntry,
    SNMPScanner,
    _admin_str,
    _mac_hex,
    _oper_str,
)
from netmapper.scanners.mock_snmp_scanner import MockSNMPScanner
from netmapper.scanners.scanner_factory import ScannerFactory

# ---------------------------------------------------------------------------
# Fixture directory helpers
# ---------------------------------------------------------------------------

_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "snmp"


def _scanner_with_fixtures(
    tmp_path: Path | None = None, overrides: Dict[str, Any] | None = None
) -> MockSNMPScanner:
    """Return a MockSNMPScanner pointed at the real fixture dir (or a temp dir)."""
    fixture_dir = str(tmp_path) if tmp_path else str(_FIXTURE_DIR)
    return MockSNMPScanner(
        host="192.0.2.10",
        username="public",
        password="public",
        fixture_dir=fixture_dir,
    )


# ---------------------------------------------------------------------------
# Module marker
# ---------------------------------------------------------------------------

pytestmark = pytest.mark.snmp


# ===========================================================================
# 1. Helper / utility tests
# ===========================================================================


class TestMacHex:
    def test_bytes_input_6_bytes(self):
        raw = bytes([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])
        assert _mac_hex(raw) == "00:11:22:33:44:55"

    def test_bytes_input_wrong_length(self):
        assert _mac_hex(bytes([0x01, 0x02])) is None

    def test_str_colon_separated(self):
        assert _mac_hex("aa:bb:cc:dd:ee:ff") == "aa:bb:cc:dd:ee:ff"

    def test_str_dotted(self):
        assert _mac_hex("aabb.ccdd.eeff") == "aa:bb:cc:dd:ee:ff"

    def test_str_hyphen_separated(self):
        assert _mac_hex("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"

    def test_none_input(self):
        assert _mac_hex(None) is None

    def test_str_wrong_length(self):
        assert _mac_hex("aa:bb:cc") is None


class TestStatusMaps:
    def test_admin_up(self):
        assert _admin_str(1) == "up"

    def test_admin_down(self):
        assert _admin_str(2) == "down"

    def test_admin_testing(self):
        assert _admin_str(3) == "testing"

    def test_admin_unknown_value(self):
        assert _admin_str(99) == "unknown"

    def test_oper_up(self):
        assert _oper_str(1) == "up"

    def test_oper_lower_layer_down(self):
        assert _oper_str(7) == "lowerLayerDown"

    def test_oper_unknown_value(self):
        assert _oper_str(42) == "unknown"


# ===========================================================================
# 2. MockSNMPScanner fixture loading
# ===========================================================================


@pytest.mark.unit
class TestMockSNMPScannerFixtureLoading:
    def test_connect_always_true(self):
        scanner = _scanner_with_fixtures()
        assert scanner.connect() is True
        assert scanner._reachable is True

    def test_disconnect_noop(self):
        scanner = _scanner_with_fixtures()
        scanner.disconnect()  # must not raise

    def test_scan_ports_returns_port_entries(self):
        scanner = _scanner_with_fixtures()
        ports = asyncio.run(scanner.scan_ports())
        assert len(ports) == 4
        p1 = ports[0]
        assert isinstance(p1, PortEntry)
        assert p1.if_index == 1
        assert p1.name == "GigabitEthernet0/1"
        assert p1.admin_status == "up"
        assert p1.oper_status == "up"
        assert p1.speed_mbps == 1000
        assert p1.alias == "Uplink to core"
        assert p1.in_octets == 1234567890

    def test_scan_ports_down_port(self):
        scanner = _scanner_with_fixtures()
        ports = asyncio.run(scanner.scan_ports())
        down_ports = [p for p in ports if p.admin_status == "down"]
        assert len(down_ports) == 1
        assert down_ports[0].if_index == 3

    def test_scan_mac_returns_mac_entries(self):
        scanner = _scanner_with_fixtures()
        macs = asyncio.run(scanner.scan_mac_address_table())
        assert len(macs) == 4
        assert all(isinstance(m, MacEntry) for m in macs)
        assert macs[0].mac_address == "aa:bb:cc:dd:ee:01"
        assert macs[0].port == "GigabitEthernet0/1"

    def test_scan_arp_returns_arp_entries(self):
        scanner = _scanner_with_fixtures()
        arps = asyncio.run(scanner.scan_arp_table())
        assert len(arps) == 3
        assert all(isinstance(a, ArpEntry) for a in arps)
        assert arps[0].ip_address == "192.168.1.10"
        assert arps[0].mac_address == "aa:bb:cc:dd:ee:01"
        assert arps[0].if_index == 1

    def test_scan_lldp_returns_neighbor_entries(self):
        scanner = _scanner_with_fixtures()
        neighbors = asyncio.run(scanner.scan_lldp_neighbors())
        assert len(neighbors) == 2
        assert all(isinstance(n, NeighborEntry) for n in neighbors)
        assert neighbors[0].system_name == "core-switch-01"
        assert neighbors[1].local_port_num == 4

    def test_full_scan_returns_device_list(self):
        scanner = _scanner_with_fixtures()
        devices = scanner.scan()
        assert isinstance(devices, list)
        # MAC table has 4 entries, ARP has 3; merged on MAC
        assert len(devices) == 4
        # At least one device should have an IP (from ARP cross-reference)
        with_ip = [d for d in devices if d.get("ip_address")]
        assert len(with_ip) >= 1

    def test_full_scan_populates_last_neighbors(self):
        scanner = _scanner_with_fixtures()
        scanner.scan()
        assert len(scanner._last_neighbors) == 2
        assert scanner._last_neighbors[0]["neighbor_device"] == "core-switch-01"

    def test_get_port_entries_sync_wrapper(self):
        scanner = _scanner_with_fixtures()
        scanner.connect()
        ports = scanner.get_port_entries()
        assert len(ports) == 4
        assert all(isinstance(p, PortEntry) for p in ports)

    def test_get_mac_table_sync_wrapper_returns_dicts(self):
        scanner = _scanner_with_fixtures()
        scanner.connect()
        macs = scanner.get_mac_address_table()
        assert all(isinstance(m, dict) for m in macs)
        assert macs[0]["mac_address"] == "aa:bb:cc:dd:ee:01"

    def test_get_arp_table_sync_wrapper_returns_dicts(self):
        scanner = _scanner_with_fixtures()
        scanner.connect()
        arps = scanner.get_arp_table()
        assert all(isinstance(a, dict) for a in arps)
        assert "ip_address" in arps[0]
        assert "mac_address" in arps[0]

    def test_get_lldp_neighbors_sync_wrapper_returns_dicts(self):
        scanner = _scanner_with_fixtures()
        scanner.connect()
        neighbors = scanner.get_lldp_neighbors()
        assert all(isinstance(n, dict) for n in neighbors)
        assert "neighbor_device" in neighbors[0]


# ===========================================================================
# 3. Error handling
# ===========================================================================


@pytest.mark.unit
class TestMockSNMPScannerErrorHandling:
    def test_missing_fixture_dir_returns_empty_lists(self, tmp_path):
        scanner = MockSNMPScanner(
            host="192.0.2.1",
            username="u",
            password="p",
            fixture_dir=str(tmp_path / "nonexistent"),
        )
        scanner.connect()
        ports = asyncio.run(scanner.scan_ports())
        macs = asyncio.run(scanner.scan_mac_address_table())
        arps = asyncio.run(scanner.scan_arp_table())
        lldps = asyncio.run(scanner.scan_lldp_neighbors())
        assert ports == []
        assert macs == []
        assert arps == []
        assert lldps == []

    def test_malformed_json_returns_empty_list(self, tmp_path):
        broken = tmp_path / "ports.json"
        broken.write_text("NOT VALID JSON", encoding="utf-8")
        scanner = MockSNMPScanner(
            host="192.0.2.1",
            username="u",
            password="p",
            fixture_dir=str(tmp_path),
        )
        scanner.connect()
        ports = asyncio.run(scanner.scan_ports())
        assert ports == []

    def test_non_list_json_returns_empty_list(self, tmp_path):
        bad = tmp_path / "mac_table.json"
        bad.write_text('{"not": "a list"}', encoding="utf-8")
        scanner = MockSNMPScanner(
            host="192.0.2.1",
            username="u",
            password="p",
            fixture_dir=str(tmp_path),
        )
        scanner.connect()
        macs = asyncio.run(scanner.scan_mac_address_table())
        assert macs == []

    def test_missing_mac_field_skipped(self, tmp_path):
        bad = tmp_path / "mac_table.json"
        bad.write_text('[{"port": "Gi0/1"}]', encoding="utf-8")
        scanner = MockSNMPScanner(
            host="192.0.2.1",
            username="u",
            password="p",
            fixture_dir=str(tmp_path),
        )
        scanner.connect()
        macs = asyncio.run(scanner.scan_mac_address_table())
        assert macs == []

    def test_unreachable_sync_returns_empty(self, tmp_path):
        scanner = MockSNMPScanner(
            host="192.0.2.1",
            username="u",
            password="p",
            fixture_dir=str(tmp_path / "nonexistent"),
        )
        # Do not call connect() so _reachable stays False
        scanner._reachable = False
        macs = scanner.get_mac_address_table()
        arps = scanner.get_arp_table()
        lldps = scanner.get_lldp_neighbors()
        ports = scanner.get_port_entries()
        assert macs == []
        assert arps == []
        assert lldps == []
        assert ports == []


# ===========================================================================
# 4. SNMPScanner v2c / v3 config construction
# ===========================================================================


@pytest.mark.unit
class TestSNMPScannerConfig:
    def test_default_is_v2c(self):
        scanner = SNMPScanner(host="192.0.2.1", username="u", password="p")
        assert scanner._snmp_version == 2
        assert scanner._community == "public"

    def test_v3_config_via_snmp_config(self):
        scanner = SNMPScanner(
            host="192.0.2.1",
            username="u",
            password="p",
            snmp_config={
                "version": 3,
                "username": "snmpv3user",
                "auth_key": "authpassword",
                "priv_key": "privpassword",
                "auth_protocol": "SHA256",
                "priv_protocol": "AES128",
            },
        )
        assert scanner._snmp_version == 3
        assert scanner._v3_username == "snmpv3user"
        assert scanner._auth_protocol == "SHA256"

    def test_custom_community(self):
        scanner = SNMPScanner(
            host="192.0.2.1",
            username="u",
            password="p",
            snmp_config={"community": "secret-community"},
        )
        assert scanner._community == "secret-community"

    def test_custom_timeout_retries(self):
        scanner = SNMPScanner(
            host="192.0.2.1",
            username="u",
            password="p",
            snmp_config={"timeout": 10, "retries": 3},
        )
        assert scanner._timeout == 10
        assert scanner._retries == 3

    def test_make_auth_data_v2c(self):
        from pysnmp.hlapi.asyncio import CommunityData

        scanner = SNMPScanner(host="192.0.2.1", username="u", password="p")
        auth = scanner._make_auth_data()
        assert isinstance(auth, CommunityData)

    def test_make_auth_data_v3(self):
        from pysnmp.hlapi.asyncio import UsmUserData

        scanner = SNMPScanner(
            host="192.0.2.1",
            username="u",
            password="p",
            snmp_config={"version": 3, "auth_key": "authkey", "priv_key": "privkey"},
        )
        auth = scanner._make_auth_data()
        assert isinstance(auth, UsmUserData)

    def test_make_transport_is_coroutine(self):
        """_make_transport() in pysnmp 7.x returns a coroutine (must be awaited)."""
        import inspect

        scanner = SNMPScanner(host="192.0.2.1", username="u", password="p", port=161)
        coro = scanner._make_transport()
        assert inspect.iscoroutine(coro)
        coro.close()  # clean up without running


# ===========================================================================
# 5. Factory registration
# ===========================================================================


@pytest.mark.unit
class TestFactoryRegistration:
    def test_snmp_registered(self):
        assert ScannerFactory.is_supported("snmp")

    def test_snmpv3_registered(self):
        assert ScannerFactory.is_supported("snmpv3")

    def test_snmp_mock_registered(self):
        assert ScannerFactory.is_supported("snmp_mock")

    def test_factory_creates_snmp_scanner(self):
        scanner = ScannerFactory.create("snmp", "192.0.2.1", "u", "p", port=161)
        assert isinstance(scanner, SNMPScanner)

    def test_factory_creates_snmp_mock_scanner(self):
        scanner = ScannerFactory.create("snmp_mock", "192.0.2.1", "u", "p", port=161)
        assert isinstance(scanner, MockSNMPScanner)
