"""Neighbour platform and software version from the LLDP system description.

Covers:
* SNMP: lldpRemSysDesc (lldpRemTable column 10) is read, kept as raw text
  on NeighborEntry, and parsed into neighbor_platform and
  neighbor_software_version.
* The SNMP mock (fixture rows and built-in rows) reports a neighbour
  software version, so demo mode shows one.
* HPE Comware: the detail blocks of ``display lldp neighbor-information``
  (Comware 7 and Comware 5 shapes), several neighbours on one port, and the
  one-line table fallback.

All sample outputs in this file are written by hand from the documented
command formats. They are not captured from real devices.
"""

from __future__ import annotations

import asyncio
from typing import Any, List, Tuple

import pytest

from netmapper.scanners import mock_snmp_scanner
from netmapper.scanners.hp_comware import HPComwareScanner
from netmapper.scanners.mock_snmp_scanner import MockSNMPScanner
from netmapper.scanners.snmp_scanner import NeighborEntry, SNMPScanner

LLDP_REM_TABLE = "1.0.8802.1.1.2.1.4.1"
COL = "1.0.8802.1.1.2.1.4.1.1."

CISCO_DESCR = (
    "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), "
    "Version 15.2(7)E2, RELEASE SOFTWARE (fc3)"
)
JUNOS_DESCR = (
    "Juniper Networks, Inc. ex2300-24p Ethernet Switch, kernel JUNOS "
    "20.4R3-S2.6, Build date: 2021-08-12 08:10:11 UTC"
)


class _Octets:
    """Stand-in for a pysnmp OctetString value."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    def asOctets(self) -> bytes:  # noqa: N802 - pysnmp method name
        return self._data


def _scanner() -> SNMPScanner:
    return SNMPScanner(
        host="192.0.2.1",
        username="u",
        password="p",
        port=161,
        snmp_config={"version": 2, "community": "c"},
    )


def _rows(local_port: int, chassis: str, port: str, name: Any, descr: Any):
    idx = f"0.{local_port}.1"
    rows: List[Tuple[str, Any]] = [
        (f"{COL}5.{idx}", chassis),
        (f"{COL}7.{idx}", port),
        (f"{COL}9.{idx}", name),
    ]
    if descr is not None:
        rows.append((f"{COL}10.{idx}", descr))
    return rows


def _fake_walk(scanner: SNMPScanner, rows: List[Tuple[str, Any]]) -> None:
    async def fake_walk(oid_str: str):
        return list(rows) if oid_str == LLDP_REM_TABLE else []

    scanner._walk_oid = fake_walk  # type: ignore[method-assign]


# ===========================================================================
# SNMP
# ===========================================================================


@pytest.mark.unit
class TestSnmpLldpSysDesc:
    def test_column_10_is_kept_as_raw_text(self):
        s = _scanner()
        _fake_walk(
            s,
            _rows(1, "00:1a:6d:01:02:03", "Gi1/0/1", "core-01", CISCO_DESCR),
        )
        entries = asyncio.run(s.scan_lldp_neighbors())
        assert len(entries) == 1
        assert entries[0].system_description == CISCO_DESCR

    def test_octet_string_is_decoded(self):
        s = _scanner()
        _fake_walk(
            s,
            _rows(
                2,
                "00:1a:6d:01:02:04",
                "ge-0/0/1",
                "ex-01",
                _Octets(JUNOS_DESCR.encode() + b"\x00"),
            ),
        )
        entries = asyncio.run(s.scan_lldp_neighbors())
        assert entries[0].system_description == JUNOS_DESCR

    def test_neighbour_dict_has_platform_and_version(self):
        s = _scanner()
        s._reachable = True
        _fake_walk(
            s,
            _rows(1, "00:1a:6d:01:02:03", "Gi1/0/1", "core-01", CISCO_DESCR)
            + _rows(2, "00:1a:6d:01:02:04", "ge-0/0/1", "ex-01", JUNOS_DESCR),
        )
        by_port = {n["local_port"]: n for n in s.get_lldp_neighbors()}
        assert by_port["1"]["neighbor_platform"] == "C2960X"
        assert by_port["1"]["neighbor_software_version"] == "15.2(7)E2"
        assert by_port["2"]["neighbor_platform"] == "ex2300-24p"
        assert by_port["2"]["neighbor_software_version"] == "20.4R3-S2.6"

    def test_unparsed_description_stays_in_platform(self):
        s = _scanner()
        s._reachable = True
        _fake_walk(
            s,
            _rows(3, "00:1a:6d:01:02:05", "eth0", "nas-01", "Linux nas-01 6.1.0"),
        )
        [n] = s.get_lldp_neighbors()
        assert n["neighbor_platform"] == "Linux nas-01 6.1.0"
        assert n["neighbor_software_version"] is None

    def test_no_description_gives_none(self):
        s = _scanner()
        s._reachable = True
        _fake_walk(s, _rows(4, "00:1a:6d:01:02:06", "eth1", "ap-01", None))
        [n] = s.get_lldp_neighbors()
        assert n["neighbor_platform"] is None
        assert n["neighbor_software_version"] is None

    def test_full_scan_stashes_the_version(self):
        s = MockSNMPScanner("192.0.2.2", "u", "p")
        s.scan()
        by_name = {n["neighbor_device"]: n for n in s._last_neighbors}
        assert by_name["core-switch-01"]["neighbor_software_version"] == "15.2(7)E2"
        assert by_name["core-switch-01"]["neighbor_platform"] == "C2960X"
        assert by_name["server-rack-switch"]["neighbor_software_version"] == (
            "FL.10.06.0001"
        )

    def test_builtin_mock_rows_have_a_version(self, monkeypatch, tmp_path):
        monkeypatch.setattr(
            mock_snmp_scanner, "_DEFAULT_FIXTURE_DIR", tmp_path / "missing"
        )
        s = MockSNMPScanner("192.0.2.3", "u", "p")
        entries = asyncio.run(s.scan_lldp_neighbors())
        assert isinstance(entries[0], NeighborEntry)
        assert entries[0].system_description
        s.connect()
        [n] = s.get_lldp_neighbors()
        assert n["neighbor_software_version"] == "15.2(7)E2"


# ===========================================================================
# HPE Comware
# ===========================================================================

COMWARE7_DETAIL = """\
LLDP neighbor-information of port 1[GigabitEthernet1/0/1]:
LLDP agent nearest-bridge:
 LLDP neighbor index : 1
 Update time         : 0 days, 2 hours, 10 minutes, 5 seconds
 ChassisID/subtype   : 70f9-6d3a-1b00/MAC address
 PortID/subtype      : GigabitEthernet1/0/2/Interface name
 Port description    : GigabitEthernet1/0/2 Interface
 System name         : sw-access-02
 System description  : HPE Comware Platform Software, Software Version 7.1.070, Release 3208P08
                       HPE 5130 24G 4SFP+ EI Switch
                       Copyright (c) 2010-2019 Hewlett Packard Enterprise Development LP
 System capabilities supported : Bridge,Router,Customer Bridge,Service Bridge
 System capabilities enabled   : Bridge,Router,Customer Bridge
 Management address type           : IPv4
 Management address                : 192.0.2.12
 Management address interface type : IfIndex
 Management address interface ID   : Unknown

LLDP neighbor-information of port 25[Ten-GigabitEthernet1/0/25]:
LLDP agent nearest-bridge:
 LLDP neighbor index : 1
 ChassisID/subtype   : 001a-6d01-0203/MAC address
 PortID/subtype      : Te1/0/48/Interface name
 System name         : core-01
 System description  : Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E2, RELEASE SOFTWARE (fc3)
 System capabilities enabled   : Bridge,Router
 Management address type           : IPv4
 Management address                : 192.0.2.1
"""

COMWARE5_DETAIL = """\
LLDP neighbor-information of port 3[GigabitEthernet1/0/3]:
  Neighbor index   : 1
  Update time      : 1 days,4 hours,12 minutes,30 seconds
  Chassis type     : MAC address
  Chassis ID       : 0023-5daa-bbcc
  Port ID type     : Interface name
  Port ID          : GigabitEthernet1/0/24
  Port description : GigabitEthernet1/0/24 Interface
  System name        : sw-old-01
  System description : HP Comware Platform Software
                       Comware Software, Version 5.20.99, Release 2222P02
                       HP A5120-24G EI Switch with 2 Interface Slots
                       Copyright (c) 2010-2014 Hewlett-Packard Development Company, L.P.
  System capabilities supported : Bridge,Router
  System capabilities enabled   : Bridge,Router

  Neighbor index   : 2
  Chassis type     : MAC address
  Chassis ID       : 0023-5daa-bbdd
  Port ID type     : Locally assigned
  Port ID          : 5
  System name        : ap-hall-01
  System description : ArubaOS Version 8.10.0.2
  System capabilities enabled   : WLAN Access Point
"""

COMWARE_TABLE = """\
Local Interface  Neighbor Device       Neighbor Port         TTL
GE1/0/1          Switch-02             GigabitEthernet1/0/2  120
"""


@pytest.mark.unit
class TestComwareLldpDetail:
    def test_comware7_blocks(self):
        s = HPComwareScanner("h", "u", "p")
        access, core = s._parse_lldp_neighbors(COMWARE7_DETAIL)

        assert access["local_port"] == "GigabitEthernet1/0/1"
        assert access["neighbor_device"] == "sw-access-02"
        assert access["neighbor_port"] == "GigabitEthernet1/0/2"
        assert access["neighbor_platform"] == "5130 24G 4SFP+ EI Switch"
        assert access["neighbor_software_version"] == "7.1.070 Release 3208P08"
        assert access["neighbor_ip"] == "192.0.2.12"
        assert access["neighbor_capabilities"] == "Bridge,Router,Customer Bridge"

        assert core["local_port"] == "Ten-GigabitEthernet1/0/25"
        assert core["neighbor_port"] == "Te1/0/48"
        assert core["neighbor_platform"] == "C2960X"
        assert core["neighbor_software_version"] == "15.2(7)E2"

    def test_comware5_two_neighbours_on_one_port(self):
        s = HPComwareScanner("h", "u", "p")
        switch, ap = s._parse_lldp_neighbors(COMWARE5_DETAIL)

        assert switch["local_port"] == ap["local_port"] == "GigabitEthernet1/0/3"
        assert switch["neighbor_device"] == "sw-old-01"
        assert switch["neighbor_port"] == "GigabitEthernet1/0/24"
        assert switch["neighbor_software_version"] == "5.20.99 Release 2222P02"
        assert switch["neighbor_platform"] == (
            "A5120-24G EI Switch with 2 Interface Slots"
        )

        assert ap["neighbor_device"] == "ap-hall-01"
        assert ap["neighbor_port"] == "5"
        # Generic "Version X" match; no model in this description.
        assert ap["neighbor_software_version"] == "8.10.0.2"
        assert ap["neighbor_platform"] == "ArubaOS Version 8.10.0.2"

    def test_block_without_description(self):
        s = HPComwareScanner("h", "u", "p")
        output = (
            "LLDP neighbor-information of port 7[GigabitEthernet1/0/7]:\n"
            " LLDP neighbor index : 1\n"
            " ChassisID/subtype   : 0011-2233-4455/MAC address\n"
            " PortID/subtype      : 0011-2233-4455/MAC address\n"
        )
        [n] = s._parse_lldp_neighbors(output)
        assert n["neighbor_device"] == "0011-2233-4455"
        assert n["neighbor_port"] == "0011-2233-4455"
        assert n["neighbor_platform"] is None
        assert n["neighbor_software_version"] is None

    def test_table_output_still_parses(self):
        s = HPComwareScanner("h", "u", "p")
        [n] = s._parse_lldp_neighbors(COMWARE_TABLE)
        assert n["local_port"] == "GE1/0/1"
        assert n["neighbor_device"] == "Switch-02"
        assert n["neighbor_port"] == "GigabitEthernet1/0/2"

    def test_empty_output(self):
        s = HPComwareScanner("h", "u", "p")
        assert s._parse_lldp_neighbors("") == []
        assert s._parse_lldp_neighbors(None) == []  # type: ignore[arg-type]
