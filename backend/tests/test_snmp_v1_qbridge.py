"""Unit tests for SNMPv1 support and VLAN-aware MAC tables (Q-BRIDGE-MIB).

Covers:
- SNMPv1 auth data (CommunityData mpModel=0) and the GETNEXT walk path.
- Switch device_type -> snmp_config / port helpers and the factory wiring.
- dot1qTpFdbTable parsing with and without dot1qVlanFdbId.
- Fallback to BRIDGE-MIB dot1dTpFdbTable when Q-BRIDGE returns nothing.

No test opens a network connection: walks are faked.
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Tuple

import pytest

from netmapper.scanners.scanner_factory import ScannerFactory
from netmapper.scanners.snmp_scanner import (
    SNMPScanner,
    snmp_config_for_switch,
    snmp_port_for_switch,
)

pytestmark = pytest.mark.snmp

Q_FDB = "1.3.6.1.2.1.17.7.1.2.2"
Q_VLAN_FDB_ID = "1.3.6.1.2.1.17.7.1.4.2.1.3"
D_FDB = "1.3.6.1.2.1.17.4.3"
BP_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"
IF_DESCR = "1.3.6.1.2.1.2.2.1.2"

MAC_A = "0.17.34.51.68.85"  # 00:11:22:33:44:55
MAC_B = "170.187.204.221.238.255"  # aa:bb:cc:dd:ee:ff


def _fake_walks(scanner: SNMPScanner, walks: Dict[str, List[Tuple[str, Any]]]):
    """Replace _walk_oid with a dict lookup and record the walked OIDs."""
    walked: List[str] = []

    async def fake_walk(oid_str: str):
        walked.append(oid_str)
        return list(walks.get(oid_str, []))

    scanner._walk_oid = fake_walk  # type: ignore[method-assign]
    return walked


def _port_maps() -> Dict[str, List[Tuple[str, Any]]]:
    return {
        BP_IFINDEX: [(f"{BP_IFINDEX}.1", 10101), (f"{BP_IFINDEX}.2", 10102)],
        IF_DESCR: [(f"{IF_DESCR}.10101", "Gi1/0/1"), (f"{IF_DESCR}.10102", "Gi1/0/2")],
    }


def _q_row(fdb_id: int, mac: str, port: int, status: int = 3):
    base = f"{Q_FDB}.1"
    return [
        (f"{base}.2.{fdb_id}.{mac}", port),
        (f"{base}.3.{fdb_id}.{mac}", status),
    ]


def _d_row(mac: str, port: int, status: int = 3):
    base = f"{D_FDB}.1"
    return [(f"{base}.2.{mac}", port), (f"{base}.3.{mac}", status)]


def _scanner(version: int = 2) -> SNMPScanner:
    return SNMPScanner(
        host="192.0.2.1",
        username="u",
        password="p",
        port=161,
        snmp_config={"version": version, "community": "c"},
    )


# ===========================================================================
# SNMPv1
# ===========================================================================


@pytest.mark.unit
class TestSnmpV1:
    def test_v1_uses_mpmodel_0(self):
        from pysnmp.hlapi.asyncio import CommunityData

        auth = _scanner(1)._make_auth_data()
        assert isinstance(auth, CommunityData)
        assert auth.message_processing_model == 0

    def test_v2c_still_uses_mpmodel_1(self):
        auth = _scanner(2)._make_auth_data()
        assert auth.message_processing_model == 1

    def test_v1_walk_uses_getnext(self, monkeypatch):
        """A v1 walk goes through walk_cmd (GETNEXT), never GETBULK."""
        import pysnmp.hlapi.asyncio as hlapi

        calls: List[Any] = []

        async def fake_walk_cmd(engine, auth, transport, ctx, obj, **options):
            calls.append((auth, options))
            yield None, 0, 0, ((f"{IF_DESCR}.1", "port1"),)
            yield None, 0, 0, ((f"{IF_DESCR}.2", "port2"),)

        def no_bulk(*_a, **_kw):
            raise AssertionError("SNMPv1 must not use GETBULK")

        monkeypatch.setattr(hlapi, "walk_cmd", fake_walk_cmd)
        monkeypatch.setattr(hlapi, "bulk_walk_cmd", no_bulk)
        monkeypatch.setattr(hlapi, "bulk_cmd", no_bulk)

        scanner = _scanner(1)

        async def fake_transport():
            return object()

        scanner._make_transport = fake_transport  # type: ignore[method-assign]

        rows = asyncio.run(scanner._walk_oid(IF_DESCR))
        assert rows == [(f"{IF_DESCR}.1", "port1"), (f"{IF_DESCR}.2", "port2")]
        assert len(calls) == 1
        auth, options = calls[0]
        assert auth.message_processing_model == 0
        assert options.get("lexicographicMode") is False

    def test_v1_walk_stops_on_error(self, monkeypatch):
        import pysnmp.hlapi.asyncio as hlapi

        async def fake_walk_cmd(engine, auth, transport, ctx, obj, **options):
            yield "requestTimedOut", 0, 0, ()

        monkeypatch.setattr(hlapi, "walk_cmd", fake_walk_cmd)
        scanner = _scanner(1)

        async def fake_transport():
            return object()

        scanner._make_transport = fake_transport  # type: ignore[method-assign]
        assert asyncio.run(scanner._walk_oid(IF_DESCR)) == []


# ===========================================================================
# device_type helpers and factory wiring
# ===========================================================================


@pytest.mark.unit
class TestDeviceTypeConfig:
    @pytest.mark.parametrize(
        "device_type,version", [("snmpv1", 1), ("snmp", 2), ("snmp_mock", 2)]
    )
    def test_community_versions(self, device_type, version):
        cfg = snmp_config_for_switch(device_type, "secret")
        assert cfg == {"version": version, "community": "secret"}

    def test_v3_has_no_community(self):
        assert snmp_config_for_switch("snmpv3", "authkey") == {"version": 3}

    def test_blank_community_defaults_to_public(self):
        assert snmp_config_for_switch("snmpv1", "")["community"] == "public"

    @pytest.mark.parametrize("port,expected", [(22, 161), (None, 161), (1161, 1161)])
    def test_port(self, port, expected):
        assert snmp_port_for_switch(port) == expected

    def test_factory_snmpv1(self):
        assert ScannerFactory.is_supported("snmpv1")
        scanner = ScannerFactory.create("snmpv1", "192.0.2.1", "u", "community1")
        assert isinstance(scanner, SNMPScanner)
        assert scanner._snmp_version == 1
        assert scanner._community == "community1"
        assert scanner.port == 161

    def test_factory_snmp_v2c_uses_stored_community(self):
        scanner = ScannerFactory.create("snmp", "192.0.2.1", "u", "c2", port=1161)
        assert scanner._snmp_version == 2
        assert scanner._community == "c2"
        assert scanner.port == 1161

    def test_factory_snmpv3(self):
        scanner = ScannerFactory.create("snmpv3", "192.0.2.1", "v3user", "authkey")
        assert scanner._snmp_version == 3
        assert scanner._v3_username == "v3user"
        assert scanner._v3_auth_key == "authkey"


# ===========================================================================
# Q-BRIDGE-MIB parsing and BRIDGE-MIB fallback
# ===========================================================================


@pytest.mark.unit
class TestQBridgeMacTable:
    def test_fdb_id_is_vlan_without_vlan_fdb_table(self):
        scanner = _scanner()
        walks = _port_maps()
        walks[Q_FDB] = _q_row(10, MAC_A, 1) + _q_row(20, MAC_B, 2)
        walked = _fake_walks(scanner, walks)

        entries = asyncio.run(scanner.scan_mac_address_table())
        got = sorted((e.mac_address, e.port, e.vlan) for e in entries)
        assert got == [
            ("00:11:22:33:44:55", "Gi1/0/1", "10"),
            ("aa:bb:cc:dd:ee:ff", "Gi1/0/2", "20"),
        ]
        assert D_FDB not in walked  # Q-BRIDGE had rows: no fallback walk

    def test_vlan_fdb_id_maps_fdb_to_vlan(self):
        scanner = _scanner()
        walks = _port_maps()
        walks[Q_FDB] = _q_row(5, MAC_A, 1) + _q_row(6, MAC_B, 2)
        # index = dot1qVlanTimeMark.dot1qVlanIndex, value = FdbId
        walks[Q_VLAN_FDB_ID] = [
            (f"{Q_VLAN_FDB_ID}.0.100", 5),
            (f"{Q_VLAN_FDB_ID}.0.200", 6),
        ]
        _fake_walks(scanner, walks)

        entries = asyncio.run(scanner.scan_mac_address_table())
        vlans = {e.mac_address: e.vlan for e in entries}
        assert vlans == {"00:11:22:33:44:55": "100", "aa:bb:cc:dd:ee:ff": "200"}

    def test_shared_or_unknown_fdb_gives_no_vlan(self):
        scanner = _scanner()
        walks = _port_maps()
        walks[Q_FDB] = _q_row(1, MAC_A, 1) + _q_row(9, MAC_B, 2)
        walks[Q_VLAN_FDB_ID] = [
            (f"{Q_VLAN_FDB_ID}.0.10", 1),
            (f"{Q_VLAN_FDB_ID}.0.20", 1),  # shared VLAN learning
        ]
        _fake_walks(scanner, walks)

        entries = asyncio.run(scanner.scan_mac_address_table())
        assert {e.mac_address: e.vlan for e in entries} == {
            "00:11:22:33:44:55": None,
            "aa:bb:cc:dd:ee:ff": None,
        }

    def test_same_mac_in_two_vlans_gives_two_entries(self):
        scanner = _scanner()
        walks = _port_maps()
        walks[Q_FDB] = _q_row(10, MAC_A, 1) + _q_row(20, MAC_A, 2)
        _fake_walks(scanner, walks)

        entries = asyncio.run(scanner.scan_mac_address_table())
        assert sorted((e.vlan, e.port) for e in entries) == [
            ("10", "Gi1/0/1"),
            ("20", "Gi1/0/2"),
        ]

    def test_status_filter_and_unmapped_bridge_port(self):
        scanner = _scanner()
        walks = _port_maps()
        walks[Q_FDB] = (
            _q_row(10, MAC_A, 7, status=5)  # mgmt, bridge port not mapped
            + _q_row(10, MAC_B, 1, status=4)  # self: skipped
            + [(f"{Q_FDB}.1.2.10.1.2.3", 1)]  # malformed index: skipped
        )
        _fake_walks(scanner, walks)

        entries = asyncio.run(scanner.scan_mac_address_table())
        assert [(e.mac_address, e.port, e.vlan) for e in entries] == [
            ("00:11:22:33:44:55", "bridge-port-7", "10")
        ]

    def test_falls_back_to_bridge_mib(self):
        scanner = _scanner()
        walks = _port_maps()
        walks[D_FDB] = _d_row(MAC_A, 1) + _d_row(MAC_B, 2, status=2)
        walked = _fake_walks(scanner, walks)

        entries = asyncio.run(scanner.scan_mac_address_table())
        assert [(e.mac_address, e.port, e.vlan) for e in entries] == [
            ("00:11:22:33:44:55", "Gi1/0/1", None)
        ]
        assert Q_FDB in walked and D_FDB in walked

    def test_fallback_when_qbridge_rows_all_filtered(self):
        scanner = _scanner()
        walks = _port_maps()
        walks[Q_FDB] = _q_row(10, MAC_B, 1, status=4)
        walks[D_FDB] = _d_row(MAC_A, 2)
        _fake_walks(scanner, walks)

        entries = asyncio.run(scanner.scan_mac_address_table())
        assert [(e.mac_address, e.port) for e in entries] == [
            ("00:11:22:33:44:55", "Gi1/0/2")
        ]

    def test_mock_builtin_rows_carry_vlans(self, monkeypatch, tmp_path):
        """Without the fixture dir (production image) the mock still has VLANs."""
        import netmapper.scanners.mock_snmp_scanner as mock_mod

        monkeypatch.setattr(mock_mod, "_DEFAULT_FIXTURE_DIR", tmp_path / "absent")
        scanner = ScannerFactory.create("snmp_mock", "192.0.2.1", "u", "p")
        devices = scanner.scan()
        vlans = {d["mac_address"]: d["vlan"] for d in devices}
        assert vlans["aa:bb:cc:dd:ee:03"] == "10"
        assert vlans["aa:bb:cc:dd:ee:04"] == "100"
        assert len(scanner.get_port_entries()) == 4

    def test_full_scan_passes_vlan_to_devices(self):
        scanner = _scanner(1)
        walks = _port_maps()
        walks[Q_FDB] = _q_row(30, MAC_A, 1)
        _fake_walks(scanner, walks)

        async def ok():
            return True

        scanner._probe = ok  # type: ignore[method-assign]
        devices = scanner.scan()
        assert devices == [
            {
                "mac_address": "00:11:22:33:44:55",
                "ip_address": None,
                "port": "Gi1/0/1",
                "vlan": "30",
            }
        ]
