"""LLDP neighbours from the SSH vendor scanners.

Covers Cisco IOS / IOS-XE, Cisco NX-OS, Juniper Junos, Aruba AOS-CX, Aruba
AOS-Switch and HP ProCurve (shared parser), Dell OS10 and Extreme EXOS:

* the detail parser of each vendor: local port, remote chassis ID, remote
  port ID / description, system name, system description (also over
  several lines), management address and capabilities,
* several neighbours on one port,
* empty output and "LLDP is off" output,
* platform and software version parsed from the system description,
* the commands each scanner sends (one LLDP command for most vendors),
* that neighbours reach the ``neighbors`` table through ``scan()`` and
  ``POST /scan``.

All sample outputs in this file are written by hand from the documented
command formats of each vendor. They are not captured from real devices,
so the parsers still need a check on real images.
"""

from __future__ import annotations

from typing import Dict, List
from unittest.mock import patch

import pytest

from netmapper.database import Neighbor, Switch
from netmapper.scanners import lldp_text
from netmapper.scanners.aruba_aos import ArubaAOSScanner
from netmapper.scanners.aruba_aoscx import ArubaAOSCXScanner
from netmapper.scanners.cisco_ios import CiscoIOSScanner
from netmapper.scanners.cisco_nxos import CiscoNXOSScanner
from netmapper.scanners.dell_os10 import DellOS10Scanner
from netmapper.scanners.extreme_exos import ExtremeEXOSScanner
from netmapper.scanners.hp_procurve import HPProcurveScanner
from netmapper.scanners.juniper_junos import JuniperJunosScanner

# --------------------------------------------------------------- samples

IOS_DETAIL = """\
Capability codes:
    (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device
    (W) WLAN Access Point, (P) Repeater, (S) Station, (O) Other

------------------------------------------------
Local Intf: Gi1/0/1
Chassis id: 0012.3456.7890
Port id: Gi0/1
Port Description: GigabitEthernet0/1
System Name: sw-core-01

System Description:
Cisco IOS Software, C3750E Software (C3750E-UNIVERSALK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)
Technical Support: http://www.cisco.com/techsupport
Copyright (c) 1986-2017 by Cisco Systems, Inc.
Compiled Sat 19-Aug-17 09:34 by prod_rel_team

Time remaining: 113 seconds
System Capabilities: B,R
Enabled Capabilities: B,R
Management Addresses:
    IP: 10.0.0.1
    IPV6: fe80::1
Auto Negotiation - supported, enabled
Physical media capabilities:
    1000baseT(FD)
Media Attachment Unit type: 30
Vlan ID: 1

------------------------------------------------
Local Intf: Gi1/0/24
Chassis id: 00aa.bbcc.0001
Port id: 00aa.bbcc.0001
Port Description: eth0
System Name: phone-101

System Description:
SIP75.8-5-3SR1S

Time remaining: 97 seconds
System Capabilities: B,T
Enabled Capabilities: B,T
Management Addresses:
    IP: 10.0.10.51

------------------------------------------------
Local Intf: Gi1/0/24
Chassis id: 00aa.bbcc.0002
Port id: 00aa.bbcc.0002
Port Description - not advertised
System Name - not advertised
System Description - not advertised

Time remaining: 90 seconds

Total entries displayed: 3
"""

NXOS_DETAIL = """\
Capability codes:
  (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device
  (W) WLAN Access Point, (P) Repeater, (S) Station, (O) Other
Device ID            Local Intf      Hold-time  Capability  Port ID

Chassis id: 5254.0012.3456
Port id: Ethernet1/49
Local Port id: Eth1/1
Port Description: Ethernet1/49
System Name: nx-spine-01
System Description: Cisco Nexus Operating System (NX-OS) Software 9.3(8)
TAC support: http://www.cisco.com/tac
Copyright (c) 2002-2021, Cisco Systems, Inc. All rights reserved.
Time remaining: 109 seconds
System Capabilities: B, R
Enabled Capabilities: B, R
Management Address: 10.1.1.2
Management Address IPV6: not advertised
Vlan ID: 1


Chassis id: 5254.0012.9999
Port id: Ethernet1/49
Local Port id: Eth1/2
Port Description: Ethernet1/49
System Name: nx-spine-02
System Description: Cisco Nexus Operating System (NX-OS) Software 9.3(8)
Time remaining: 101 seconds
System Capabilities: B, R
Enabled Capabilities: B, R
Management Address: not advertised
Management Address IPV6: not advertised
Vlan ID: not advertised

Total entries displayed: 2
"""

JUNOS_TABLE = """\
Local Interface    Parent Interface    Chassis Id          Port info          System Name
ge-0/0/0           -                   00:05:86:71:e1:c0   ge-0/0/1           ex-sw2
xe-0/1/0           ae0                 00:05:86:71:e1:c0   xe-0/1/0           ex-sw2
ge-0/0/5           -                   00:11:22:33:44:55   514                ap-lobby
"""

JUNOS_TABLE_OLD = """\
Local Interface    Chassis Id          Port info          System Name
ge-0/0/0.0         00:05:86:71:e1:c0   ge-0/0/1.0         ex-sw2
"""

JUNOS_DETAIL_GE0 = """\
LLDP Neighbor Information:
Local Information:
Index: 2 Time to live: 120 Time mark: Fri Oct  9 10:00:00 2020 Age: 21 secs
Local Interface    : ge-0/0/0
Parent Interface   : -
Local Port ID      : 513
Ageout Count       : 0

Neighbour Information:
Chassis type       : Mac address
Chassis ID         : 00:05:86:71:e1:c0
Port type          : Locally assigned
Port ID            : 514
Port description   : ge-0/0/1
System name        : ex-sw2

System Description : Juniper Networks, Inc. ex2300-24p Ethernet Switch, kernel JUNOS 20.4R3-S2.6, Build date: 2021-11-02 20:24:23 UTC Copyright (c) 1996-2021 Juniper Networks, Inc.

System capabilities
        Supported: Bridge Router
        Enabled  : Bridge Router

Management Info
        Type              : IPv4
        Address           : 10.0.0.2
        Port ID           : 1
        Subtype           : 2
        Interface Subtype : ifIndex(2)
        OID               : 1.3.6.1.2.1.31.1.1.1.1.2
"""

JUNOS_DETAIL_XE0 = JUNOS_DETAIL_GE0.replace("ge-0/0/0", "xe-0/1/0").replace(
    "ge-0/0/1", "xe-0/1/0"
)

AOSCX_DETAIL = """\
Port                           : 1/1/1
Neighbor Entries               : 1
Neighbor Entries Deleted       : 0
Neighbor Entries Dropped       : 0
Neighbor Entries Aged-Out      : 0
Neighbor System-Name           : sw-core
Neighbor System-Description    : Aruba JL658A 6300M 24SR5 CL6 PoE 4SFP56 Swch FL.10.06.0001
Neighbor Chassis-ID            : 88:3a:30:aa:bb:cc
Neighbor Management-Address    : 10.0.0.2
Chassis Capabilities Available : Bridge, Router
Chassis Capabilities Enabled   : Bridge, Router
Neighbor Port-ID               : 1/1/49
Neighbor Port-Desc             : 1/1/49
Neighbor Port VLAN ID          : 1
TTL                            : 120
-----------------------------------------------------------------------
Port                           : 1/1/2
Neighbor Entries               : 0
-----------------------------------------------------------------------
Port                           : 1/1/10
Neighbor Entries               : 2
Neighbor System-Name           : ap-01
Neighbor System-Description    : ArubaOS (MODEL: 515), Version 8.10.0.1
Neighbor Chassis-ID            : 20:4c:03:00:00:01
Neighbor Management-Address    : 10.0.20.11
Chassis Capabilities Available : Bridge, WLAN
Chassis Capabilities Enabled   : WLAN
Neighbor Port-ID               : 20:4c:03:00:00:01
Neighbor Port-Desc             : eth0
TTL                            : 120
Neighbor System-Name           : ap-02
Neighbor System-Description    : ArubaOS (MODEL: 515), Version 8.10.0.1
Neighbor Chassis-ID            : 20:4c:03:00:00:02
Neighbor Management-Address    : 10.0.20.12
Neighbor Port-ID               : 20:4c:03:00:00:02
Neighbor Port-Desc             : eth0
TTL                            : 120
"""

AOS_TABLE = """\

 LLDP Remote Devices Information

  LocalPort | ChassisId                 PortId PortDescr SysName
  --------- + ------------------------- ------ --------- ----------------------
  1         | 00 1a 1e 00 11 22         25     25        sw-core-01
  A2        | 001a1e-001122             26     26        sw-core-01
  A2        | 00 0b 86 aa bb cc         00...  eth0      ap-lobby
"""

AOS_DETAIL = """\

 LLDP Remote Device Information Detail

  Local Port   : 1
  ChassisType  : mac-address
  ChassisId    : 00 1a 1e 00 11 22
  PortType     : local
  PortId       : 25
  SysName      : sw-core-01
  System Descr : Aruba JL256A 2930F-48G-PoE+-4SFP+ Switch, revision
                 WC.16.10.0009, ROM WC.16.01.0008
  PortDescr    : 25

  System Capabilities Supported  : bridge, router
  System Capabilities Enabled    : bridge

  Remote Management Address
     Type    : ipv4
     Address : 10.0.0.1

------------------------------------------------------------------------------
  Local Port   : A2
  ChassisType  : mac-address
  ChassisId    : 001a1e-001122
  PortType     : local
  PortId       : 26
  SysName      : sw-core-01
  System Descr : Aruba JL256A 2930F-48G-PoE+-4SFP+ Switch, revision WC.16.10.0009, ROM WC.16.01.0008
  PortDescr    : 26

------------------------------------------------------------------------------
  Local Port   : A2
  ChassisType  : mac-address
  ChassisId    : 00 0b 86 aa bb cc
  PortType     : mac-address
  PortId       : 00 0b 86 aa bb cc
  SysName      : ap-lobby
  System Descr : ArubaOS (MODEL: 303H), Version 8.6.0.4
  PortDescr    : eth0

  System Capabilities Supported  : bridge, wlan-access-point
  System Capabilities Enabled    : wlan-access-point

  Remote Management Address
     Type    : ipv4
     Address : 10.0.20.30
"""

DELL_DETAIL = """\
Remote Chassis ID Subtype: Mac address (4)
Remote Chassis ID: 90:b1:1c:f4:a5:23
Remote Port Subtype: Interface name (5)
Remote Port ID: ethernet1/1/3
Remote Port Description: ethernet1/1/3
Local Port ID: ethernet1/1/1
Locally assigned remote Neighbor Index: 1
Remote TTL: 120
Information valid for next 99 seconds
Time since last information change of this neighbor: 00:47:38
Remote System Name: os10-leaf-02
Remote Max Frame Size: 9236
Remote System Desc: Dell EMC Networking OS10-Enterprise.
Copyright (c) 1999-2020 by Dell Inc. All Rights Reserved.
System Description: OS10 Enterprise.
OS Version: 10.5.1.0.
System Type: S4148F-ON
Remote System Capabilities: Router, Bridge
Remote Management Address (IPv4): 10.11.69.22
---------------------------------------------------------------------------
Remote Chassis ID Subtype: Mac address (4)
Remote Chassis ID: 14:18:77:00:00:01
Remote Port Subtype: Mac address (3)
Remote Port ID: 14:18:77:00:00:01
Remote Port Description: eno1
Local Port ID: ethernet1/1/10
Remote TTL: 120
Remote System Name: server-01
Remote System Desc: Ubuntu 24.04 LTS Linux 6.8.0-45-generic
Remote Management Address (IPv4): 10.11.70.5
---------------------------------------------------------------------------
"""

EXOS_DETAIL = """\
-----------------------------------------------------------------------------
LLDP Port 1 detected 1 neighbor
  Neighbor: 00:04:96:51:EB:6E/1, age 21 seconds
    - Chassis ID type: MAC address (4); Chassis ID: 00:04:96:51:EB:6E
    - Port ID type: ifName (5); Port ID: "1:1"
    - Time To Live: 120 seconds
    - Port Description: "X460G2-48t Port 1"
    - System Name: "exos-core"
    - System Description: "ExtremeXOS (X460G2-48t-10G4) version 30.2.1.8 30.2.1.8
      by release-manager on Mon Jan 1 00:00:00 EST 2020"
    - System Capabilities : "Bridge, Router"
      Enabled Capabilities: "Bridge, Router"
    - Management Address Subtype: IPv4 (1)
      Management Address        : 10.0.0.1
      Interface Number Subtype  : ifIndex (2)
      Interface Number          : 1001
      Object ID String          : "1.3.6.1.4.1.1916.2.155"
    - IEEE802.1 Port VLAN ID: 1
-----------------------------------------------------------------------------
LLDP Port 2:5 detected 2 neighbors
  Neighbor: 00:1b:4f:00:00:01/00:1b:4f:00:00:01, age 5 seconds
    - Chassis ID type: MAC address (4); Chassis ID: 00:1b:4f:00:00:01
    - Port ID type: MAC address (3); Port ID: 00:1b:4f:00:00:01
    - System Name: "phone-201"
  Neighbor: 00:1b:4f:00:00:02/00:1b:4f:00:00:02, age 7 seconds
    - Chassis ID type: MAC address (4); Chassis ID: 00:1b:4f:00:00:02
    - Port ID type: MAC address (3); Port ID: 00:1b:4f:00:00:02
    - System Name: "phone-202"
"""


def _scanner(cls):
    return cls("10.0.0.99", "admin", "pw")


def _by_port(neighbors: List[Dict]) -> Dict[str, List[Dict]]:
    out: Dict[str, List[Dict]] = {}
    for n in neighbors:
        out.setdefault(n["local_port"], []).append(n)
    return out


class _FakeConnection:
    """send_command answers from a command -> output map, records calls."""

    def __init__(self, outputs: Dict[str, str]):
        self.outputs = outputs
        self.commands: List[str] = []

    def send_command(self, command: str, **kwargs) -> str:
        self.commands.append(command)
        if command in self.outputs:
            return self.outputs[command]
        return ""

    def disconnect(self) -> None:
        pass


# --------------------------------------------------------------- parsers


@pytest.mark.unit
class TestCiscoIOS:
    def test_detail(self):
        neighbors = _scanner(CiscoIOSScanner)._parse_lldp_detail(IOS_DETAIL)
        assert len(neighbors) == 3
        core = neighbors[0]
        assert core["local_port"] == "Gi1/0/1"
        assert core["neighbor_device"] == "sw-core-01"
        assert core["neighbor_port"] == "Gi0/1"
        assert core["neighbor_ip"] == "10.0.0.1"
        assert core["neighbor_capabilities"] == "B,R"
        assert core["neighbor_platform"] == "C3750E"
        assert core["neighbor_software_version"] == "15.0(2)SE11"
        assert core["neighbor_chassis_mac"] == "00:12:34:56:78:90"

    def test_several_neighbours_on_one_port(self):
        neighbors = _scanner(CiscoIOSScanner)._parse_lldp_detail(IOS_DETAIL)
        port = _by_port(neighbors)["Gi1/0/24"]
        assert [n["neighbor_device"] for n in port] == [
            "phone-101",
            "00:aa:bb:cc:00:02",
        ]
        # A MAC port ID gives way to the port description.
        assert port[0]["neighbor_port"] == "eth0"
        assert port[0]["neighbor_platform"] == "SIP75.8-5-3SR1S"
        assert port[1]["neighbor_ip"] is None

    @pytest.mark.parametrize("output", ["", "% LLDP is not enabled\n", None])
    def test_empty(self, output):
        assert _scanner(CiscoIOSScanner)._parse_lldp_detail(output) == []


@pytest.mark.unit
class TestCiscoNXOS:
    def test_detail_without_separators(self):
        neighbors = _scanner(CiscoNXOSScanner)._parse_lldp_detail(NXOS_DETAIL)
        assert [n["local_port"] for n in neighbors] == ["Eth1/1", "Eth1/2"]
        first, second = neighbors
        assert first["neighbor_device"] == "nx-spine-01"
        assert first["neighbor_port"] == "Ethernet1/49"
        assert first["neighbor_ip"] == "10.1.1.2"
        assert first["neighbor_capabilities"] == "B, R"
        # The multi-line description is kept as the platform text.
        assert "NX-OS" in first["neighbor_platform"]
        assert "TAC support" in first["neighbor_platform"]
        assert second["neighbor_ip"] is None

    def test_empty(self):
        assert _scanner(CiscoNXOSScanner)._parse_lldp_detail("") == []


@pytest.mark.unit
class TestJuniper:
    def test_table_with_parent_column(self):
        rows = _scanner(JuniperJunosScanner)._parse_lldp_table(JUNOS_TABLE)
        assert [r["local_port"] for r in rows] == ["ge-0/0/0", "xe-0/1/0", "ge-0/0/5"]
        assert rows[1]["chassis_id"] == "00:05:86:71:e1:c0"
        assert rows[2]["system_name"] == "ap-lobby"

    def test_table_without_parent_column(self):
        rows = _scanner(JuniperJunosScanner)._parse_lldp_table(JUNOS_TABLE_OLD)
        assert rows == [
            {
                "local_port": "ge-0/0/0.0",
                "chassis_id": "00:05:86:71:e1:c0",
                "port_id": "ge-0/0/1.0",
                "system_name": "ex-sw2",
            }
        ]

    def test_detail(self):
        (n,) = _scanner(JuniperJunosScanner)._parse_lldp_detail(JUNOS_DETAIL_GE0)
        assert n["local_port"] == "ge-0/0/0"
        assert n["neighbor_device"] == "ex-sw2"
        # Locally assigned numeric port ID -> port description.
        assert n["neighbor_port"] == "ge-0/0/1"
        assert n["neighbor_ip"] == "10.0.0.2"
        assert n["neighbor_capabilities"] == "Bridge Router"
        assert n["neighbor_platform"] == "ex2300-24p"
        assert n["neighbor_software_version"] == "20.4R3-S2.6"

    def test_get_lldp_neighbors_reads_detail_per_port_with_a_neighbour(self):
        s = _scanner(JuniperJunosScanner)
        s.connection = _FakeConnection(
            {
                "show lldp neighbors": JUNOS_TABLE,
                "show lldp neighbors interface ge-0/0/0": JUNOS_DETAIL_GE0,
                "show lldp neighbors interface xe-0/1/0": JUNOS_DETAIL_XE0,
                # ge-0/0/5 answers nothing: the table row stays.
            }
        )
        neighbors = s.get_lldp_neighbors()
        assert s.connection.commands == [
            "show lldp neighbors",
            "show lldp neighbors interface ge-0/0/0",
            "show lldp neighbors interface xe-0/1/0",
            "show lldp neighbors interface ge-0/0/5",
        ]
        ports = _by_port(neighbors)
        assert ports["xe-0/1/0"][0]["neighbor_ip"] == "10.0.0.2"
        fallback = ports["ge-0/0/5"][0]
        assert fallback["neighbor_device"] == "ap-lobby"
        assert fallback["neighbor_ip"] is None

    def test_detail_reads_are_capped(self, monkeypatch):
        from netmapper.scanners import juniper_junos

        monkeypatch.setattr(juniper_junos, "MAX_LLDP_DETAIL_INTERFACES", 1)
        s = _scanner(JuniperJunosScanner)
        s.connection = _FakeConnection({"show lldp neighbors": JUNOS_TABLE})
        neighbors = s.get_lldp_neighbors()
        assert len(s.connection.commands) == 2
        assert len(neighbors) == 3

    def test_empty(self):
        s = _scanner(JuniperJunosScanner)
        s.connection = _FakeConnection({"show lldp neighbors": ""})
        assert s.get_lldp_neighbors() == []
        assert s.connection.commands == ["show lldp neighbors"]


@pytest.mark.unit
class TestArubaAOSCX:
    def test_detail(self):
        neighbors = _scanner(ArubaAOSCXScanner)._parse_lldp_detail(AOSCX_DETAIL)
        ports = _by_port(neighbors)
        assert set(ports) == {"1/1/1", "1/1/10"}
        core = ports["1/1/1"][0]
        assert core["neighbor_device"] == "sw-core"
        assert core["neighbor_port"] == "1/1/49"
        assert core["neighbor_ip"] == "10.0.0.2"
        assert core["neighbor_capabilities"] == "Bridge, Router"
        assert core["neighbor_software_version"] == "FL.10.06.0001"

    def test_several_neighbours_on_one_port(self):
        neighbors = _scanner(ArubaAOSCXScanner)._parse_lldp_detail(AOSCX_DETAIL)
        aps = _by_port(neighbors)["1/1/10"]
        assert [n["neighbor_device"] for n in aps] == ["ap-01", "ap-02"]
        assert [n["neighbor_ip"] for n in aps] == ["10.0.20.11", "10.0.20.12"]
        assert aps[0]["neighbor_port"] == "eth0"
        assert aps[0]["neighbor_software_version"] == "8.10.0.1"

    def test_empty(self):
        assert _scanner(ArubaAOSCXScanner)._parse_lldp_detail("") == []


@pytest.mark.unit
class TestAosSwitch:
    def test_table(self):
        rows = lldp_text.parse_aos_switch_table(AOS_TABLE)
        assert [r["local_port"] for r in rows] == ["1", "A2", "A2"]
        assert rows[0]["chassis_id"] == "00 1a 1e 00 11 22"
        assert rows[0]["system_name"] == "sw-core-01"

    def test_detail(self):
        neighbors = lldp_text.parse_aos_switch_detail(AOS_DETAIL)
        assert [n["local_port"] for n in neighbors] == ["1", "A2", "A2"]
        core = neighbors[0]
        assert core["neighbor_device"] == "sw-core-01"
        assert core["neighbor_port"] == "25"
        assert core["neighbor_ip"] == "10.0.0.1"
        assert core["neighbor_capabilities"] == "bridge"
        assert core["neighbor_chassis_mac"] == "00:1a:1e:00:11:22"
        # The description went on over two lines.
        assert core["neighbor_software_version"] == "WC.16.10.0009"
        assert core["neighbor_platform"] == "JL256A 2930F-48G-PoE+-4SFP+ Switch"
        ap = neighbors[2]
        assert ap["neighbor_device"] == "ap-lobby"
        assert ap["neighbor_port"] == "eth0"
        assert ap["neighbor_ip"] == "10.0.20.30"
        assert ap["neighbor_software_version"] == "8.6.0.4"

    @pytest.mark.parametrize("cls", [ArubaAOSScanner, HPProcurveScanner])
    def test_both_scanners_use_table_then_port_list(self, cls):
        s = _scanner(cls)
        s.connection = _FakeConnection(
            {
                "show lldp info remote-device": AOS_TABLE,
                "show lldp info remote-device 1,A2": AOS_DETAIL,
            }
        )
        neighbors = s.get_lldp_neighbors()
        assert s.connection.commands == [
            "show lldp info remote-device",
            "show lldp info remote-device 1,A2",
        ]
        assert len(neighbors) == 3

    def test_port_list_is_split_into_chunks(self, monkeypatch):
        monkeypatch.setattr(lldp_text, "AOS_PORTS_PER_COMMAND", 1)
        conn = _FakeConnection({"show lldp info remote-device": AOS_TABLE})
        lldp_text.aos_switch_lldp_neighbors(conn, "h")
        assert conn.commands[1:] == [
            "show lldp info remote-device 1",
            "show lldp info remote-device A2",
        ]

    def test_table_rows_when_detail_gives_nothing(self):
        conn = _FakeConnection({"show lldp info remote-device": AOS_TABLE})
        neighbors = lldp_text.aos_switch_lldp_neighbors(conn, "h")
        assert [n["neighbor_device"] for n in neighbors] == [
            "sw-core-01",
            "sw-core-01",
            "ap-lobby",
        ]
        assert neighbors[0]["neighbor_port"] == "25"

    def test_empty(self):
        conn = _FakeConnection({})
        assert lldp_text.aos_switch_lldp_neighbors(conn, "h") == []
        assert conn.commands == ["show lldp info remote-device"]


@pytest.mark.unit
class TestDellOS10:
    def test_detail(self):
        neighbors = _scanner(DellOS10Scanner)._parse_lldp_detail(DELL_DETAIL)
        assert [n["local_port"] for n in neighbors] == [
            "ethernet1/1/1",
            "ethernet1/1/10",
        ]
        leaf, server = neighbors
        assert leaf["neighbor_device"] == "os10-leaf-02"
        assert leaf["neighbor_port"] == "ethernet1/1/3"
        assert leaf["neighbor_ip"] == "10.11.69.22"
        assert leaf["neighbor_capabilities"] == "Router, Bridge"
        # Multi-line description with "Key: value" looking lines.
        assert leaf["neighbor_platform"] == "S4148F-ON"
        assert leaf["neighbor_software_version"] == "10.5.1.0"
        assert server["neighbor_port"] == "eno1"
        assert server["neighbor_ip"] == "10.11.70.5"

    def test_empty(self):
        assert _scanner(DellOS10Scanner)._parse_lldp_detail("") == []


@pytest.mark.unit
class TestExtremeEXOS:
    def test_detail(self):
        neighbors = _scanner(ExtremeEXOSScanner)._parse_lldp_detail(EXOS_DETAIL)
        core = neighbors[0]
        assert core["local_port"] == "1"
        assert core["neighbor_device"] == "exos-core"
        assert core["neighbor_port"] == "1:1"
        assert core["neighbor_ip"] == "10.0.0.1"
        assert core["neighbor_capabilities"] == "Bridge, Router"
        assert core["neighbor_platform"] == "X460G2-48t-10G4"
        assert core["neighbor_software_version"] == "30.2.1.8"
        assert core["neighbor_chassis_mac"] == "00:04:96:51:eb:6e"

    def test_several_neighbours_on_one_port(self):
        neighbors = _scanner(ExtremeEXOSScanner)._parse_lldp_detail(EXOS_DETAIL)
        phones = _by_port(neighbors)["2:5"]
        assert [n["neighbor_device"] for n in phones] == ["phone-201", "phone-202"]
        assert phones[0]["neighbor_port"] == "00:1b:4f:00:00:01"

    def test_empty(self):
        assert _scanner(ExtremeEXOSScanner)._parse_lldp_detail("") == []


# ----------------------------------------------------- commands, no session

ONE_COMMAND = [
    (CiscoIOSScanner, "show lldp neighbors detail", IOS_DETAIL, 3),
    (CiscoNXOSScanner, "show lldp neighbors detail", NXOS_DETAIL, 2),
    (ArubaAOSCXScanner, "show lldp neighbor-info detail", AOSCX_DETAIL, 3),
    (DellOS10Scanner, "show lldp neighbors detail", DELL_DETAIL, 2),
    (ExtremeEXOSScanner, "show lldp neighbors detailed", EXOS_DETAIL, 3),
]


@pytest.mark.unit
class TestCommands:
    @pytest.mark.parametrize("cls,command,output,count", ONE_COMMAND)
    def test_one_command_per_scan(self, cls, command, output, count):
        s = _scanner(cls)
        s.connection = _FakeConnection({command: output})
        assert len(s.get_lldp_neighbors()) == count
        assert s.connection.commands == [command]

    @pytest.mark.parametrize(
        "cls",
        [c[0] for c in ONE_COMMAND]
        + [JuniperJunosScanner, ArubaAOSScanner, HPProcurveScanner],
    )
    def test_no_session_gives_nothing(self, cls):
        assert _scanner(cls).get_lldp_neighbors() == []

    @pytest.mark.parametrize(
        "cls",
        [c[0] for c in ONE_COMMAND]
        + [JuniperJunosScanner, ArubaAOSScanner, HPProcurveScanner],
    )
    def test_a_failing_command_does_not_raise(self, cls):
        class Broken(_FakeConnection):
            def send_command(self, command, **kwargs):
                raise OSError("session closed")

        s = _scanner(cls)
        s.connection = Broken({})
        assert s.get_lldp_neighbors() == []

    def test_long_read_timeout_is_passed(self):
        seen = {}

        class Conn(_FakeConnection):
            def send_command(self, command, **kwargs):
                seen.update(kwargs)
                return ""

        s = _scanner(CiscoIOSScanner)
        s.connection = Conn({})
        s.get_lldp_neighbors()
        assert seen["read_timeout"] == lldp_text.LLDP_READ_TIMEOUT


@pytest.mark.unit
class TestHelpers:
    def test_build_neighbor_needs_an_id(self):
        assert lldp_text.build_neighbor("Gi1/0/1") is None
        assert lldp_text.build_neighbor(None, system_name="x") is None

    def test_first_ipv4(self):
        assert lldp_text.first_ipv4("fe80::1 10.0.0.300 10.0.0.3") == "10.0.0.3"
        assert lldp_text.first_ipv4("not advertised") is None

    @pytest.mark.parametrize(
        "value",
        ["00 1a 1e 00 11 22", "001a1e-001122", "001a.1e00.1122", "00:1a:1e:00:11:22"],
    )
    def test_chassis_notations(self, value):
        assert lldp_text.chassis_text(value) == "00:1a:1e:00:11:22"


# ------------------------------------------------------- scan() to storage


@pytest.mark.unit
def test_scan_stashes_the_neighbours():
    s = _scanner(CiscoIOSScanner)
    conn = _FakeConnection({"show lldp neighbors detail": IOS_DETAIL})
    with patch("netmapper.scanners.cisco_ios.open_netmiko", return_value=conn):
        s.scan()
    assert len(s._last_neighbors) == 3
    assert "show lldp neighbors detail" in conn.commands


@pytest.mark.integration
@patch("netmapper.main.ScannerFactory")
def test_neighbours_reach_the_neighbors_table(
    mock_factory, client, test_db, auth_headers
):
    scanner = _scanner(ArubaAOSCXScanner)
    conn = _FakeConnection({"show lldp neighbor-info detail": AOSCX_DETAIL})
    mock_factory.create.return_value = scanner
    sw = Switch(
        name="CX1",
        ip_address="10.0.0.99",
        username="admin",
        password="pw",
        device_type="aruba_aoscx",
        is_active=True,
    )
    test_db.add(sw)
    test_db.commit()
    sw_id = sw.id

    with (
        patch("netmapper.scanners.aruba_aoscx.open_netmiko", return_value=conn),
        patch("netmapper.main.SessionLocal", return_value=test_db),
    ):
        resp = client.post("/scan", headers=auth_headers)
    assert resp.status_code == 202, resp.text
    test_db.expire_all()

    rows = test_db.query(Neighbor).filter(Neighbor.switch_id == sw_id).all()
    by_device = {r.neighbor_device: r for r in rows}
    assert set(by_device) == {"sw-core", "ap-01", "ap-02"}
    core = by_device["sw-core"]
    assert (core.local_port, core.neighbor_port, core.neighbor_ip) == (
        "1/1/1",
        "1/1/49",
        "10.0.0.2",
    )
    assert core.neighbor_software_version == "FL.10.06.0001"
    assert core.neighbor_capabilities == "Bridge, Router"
