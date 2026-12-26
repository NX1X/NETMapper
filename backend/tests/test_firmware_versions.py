"""Firmware and OS versions for switches, neighbours and end devices.

Covers:
* ``firmware.parse_sys_descr`` on sysDescr / LLDP system descriptions of
  every vendor NETMapper scans.
* The ``show version`` style parsers of each SSH vendor scanner.
* BaseScanner.scan() reads device info after connect() (it ran before
  connect() before, so SSH switches never got a model or version).
* SNMP get_device_info() from sysDescr, with the raw text kept.
* The SONiC LLDP parser keeps the neighbour software version and the
  LLDP-MED software revision.
* Storage through POST /scan: switch model / version / sys_descr,
  neighbour software version, end-device os_version from LLDP-MED.
"""

from __future__ import annotations

from typing import Dict, List
from unittest.mock import MagicMock, patch

import pytest

from netmapper import firmware
from netmapper.database import Device, Neighbor, Switch
from netmapper.scanners.aruba_aos import ArubaAOSScanner
from netmapper.scanners.aruba_aoscx import ArubaAOSCXScanner
from netmapper.scanners.base_scanner import BaseScanner
from netmapper.scanners.cisco_ios import CiscoIOSScanner
from netmapper.scanners.cisco_nxos import CiscoNXOSScanner
from netmapper.scanners.dell_os10 import DellOS10Scanner
from netmapper.scanners.extreme_exos import ExtremeEXOSScanner
from netmapper.scanners.hp_comware import HPComwareScanner
from netmapper.scanners.hp_procurve import HPProcurveScanner
from netmapper.scanners.juniper_junos import JuniperJunosScanner
from netmapper.scanners.mock_scanner import MockScanner
from netmapper.scanners.mock_snmp_scanner import MOCK_SYS_DESCR, MockSNMPScanner
from netmapper.scanners.nokia_srl import NokiaSRLScanner
from netmapper.scanners.sonic import SonicScanner

# ---------------------------------------------------------------------------
# Sample outputs
# ---------------------------------------------------------------------------

CISCO_IOS_SHOW_VERSION = """\
Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E2, RELEASE SOFTWARE (fc3)
Technical Support: http://www.cisco.com/techsupport
Copyright (c) 1986-2020 by Cisco Systems, Inc.

ROM: Bootstrap program is C2960X boot loader
BOOTLDR: C2960X Boot Loader (C2960X-HBOOT-M) Version 15.2(3r)E1, RELEASE SOFTWARE (fc1)

sw-access-01 uptime is 2 weeks, 3 days, 1 hour, 5 minutes
System returned to ROM by power-on
cisco WS-C2960X-48FPD-L (APM86XXX) processor (revision B0) with 524288K bytes of memory.
Model number                    : WS-C2960X-48FPD-L
"""

CISCO_IOSXE_SHOW_VERSION = """\
Cisco IOS XE Software, Version 17.03.04
Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.3.4, RELEASE SOFTWARE (fc3)
core-9300 uptime is 1 year, 2 weeks
cisco C9300-48P (X86) processor with 1338934K/6147K bytes of memory.
"""

NXOS_SHOW_VERSION = """\
Cisco Nexus Operating System (NX-OS) Software
Software
  BIOS: version 07.69
  NXOS: version 9.3(8)
  NXOS image file is: bootflash:///nxos.9.3.8.bin
Hardware
  cisco Nexus9000 C93180YC-EX chassis
  Intel(R) Xeon(R) CPU  @ 1.80GHz with 24569968 kB of memory.
  Device name: n9k-leaf-01
"""

JUNOS_SHOW_VERSION = """\
fpc0:
--------------------------------------------------------------------------
Hostname: ex2300-01
Model: ex2300-24p
Junos: 20.4R3-S2.6
JUNOS OS Kernel 64-bit  [20210607.4c9e8b0_builder_stable_11]
"""

JUNOS_OLD_SHOW_VERSION = """\
Hostname: ex4200-old
Model: ex4200-48t
JUNOS Base OS boot [15.1R7.9]
"""

AOS_S_SHOW_SYSTEM_AND_MODULES = """\
 Status and Counters - General System Information

  System Name        : core-sw-01
  System Contact     :
  Software revision  : WC.16.10.0009        Base MAC Addr      : 70106f-c0ffee
  ROM Version        : WC.16.01.0008        Serial Number      : CN80HKW0Q8

 Status and Counters - Module Information

  Chassis: 2930F-48G-PoE+-4SFP+ JL256A        Serial Number:   CN80HKW0Q8
"""

AOS_CX_SHOW_SYSTEM = """\
Hostname                    : cx-sw-01
System Description          : FL.10.06.0001
Vendor                      : Aruba
Product Name                : JL658A 6300M 24SR5 CL6 PoE 4SFP56 Swch
Chassis Serial Nbr          : SG9ZKMS0RP
ArubaOS-CX Version          : FL.10.06.0001
"""

EXOS_SHOW_SWITCH = """\
SysName:          sw-exos-01
SysLocation:
System Type:      X440G2-48p-10G4
Image Selected:   secondary
Image Booted:     secondary
Primary ver:      30.2.1.8
Secondary ver:    30.1.1.4
"""

DELL_OS10_SHOW_VERSION = """\
Dell EMC Networking OS10-Enterprise
Copyright (c) 1999-2020 by Dell Inc. All Rights Reserved.
OS Version: 10.5.1.0
Build Version: 10.5.1.0.124
System Type: S4148F-ON
Architecture: x86_64
"""

COMWARE7_DISPLAY_VERSION = """\
HPE Comware Software, Version 7.1.070, Release 3208P08
Copyright (c) 2010-2017 Hewlett Packard Enterprise Development LP
HPE 5130-24G-4SFP+ EI Switch uptime is 0 weeks, 0 days, 1 hour, 7 minutes
Last reboot reason : Cold reboot
"""

COMWARE5_DISPLAY_VERSION = """\
HP Comware Platform Software
Comware Software, Version 5.20.99, Release 2222P06
Copyright (c) 2010-2014 Hewlett-Packard Development Company, L.P.
HP A5120-24G EI Switch with 2 Interface Slots
"""

SRL_SHOW_VERSION = """\
--------------------------------------------------------------------
Hostname             : srl1
Chassis Type         : 7220 IXR-D2L
Part Number          : Sim Part No.
OS                   : SR Linux
Software Version     : v24.10.1
Build Number         : 492-gf8858c5836
--------------------------------------------------------------------
"""

SONIC_LLDP_WITH_MED = """\
lldp.Ethernet8.via=LLDP
lldp.Ethernet8.rid=3
lldp.Ethernet8.chassis.mac=00:1b:4f:12:34:56
lldp.Ethernet8.chassis.name=phone-101
lldp.Ethernet8.chassis.descr=Desk phone SIP firmware
lldp.Ethernet8.port.mac=00:1b:4f:12:34:56
lldp.Ethernet8.lldp-med.device-type=Communication Device Endpoint (Class III)
lldp.Ethernet8.lldp-med.inventory.software=sip-12.4.2
lldp.Ethernet8.lldp-med.inventory.firmware=boot-3.1
lldp.Ethernet12.via=LLDP
lldp.Ethernet12.rid=4
lldp.Ethernet12.chassis.mac=1a:2d:01:ff:00:00
lldp.Ethernet12.chassis.name=nokia-switch
lldp.Ethernet12.chassis.descr=SRLinux-v26.3.2 nokia-switch Linux x86_64
lldp.Ethernet12.port.ifname=ethernet-1/1
"""


# ---------------------------------------------------------------------------
# parse_sys_descr
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestParseSysDescr:
    @pytest.mark.parametrize(
        "descr,model,version",
        [
            (
                "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), "
                "Version 15.2(7)E2, RELEASE SOFTWARE (fc3)\r\nTechnical Support: "
                "http://www.cisco.com/techsupport",
                "C2960X",
                "15.2(7)E2",
            ),
            (
                "Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software "
                "(CAT9K_IOSXE), Version 17.3.4, RELEASE SOFTWARE (fc3)",
                None,
                "17.3.4",
            ),
            (
                "Cisco NX-OS(tm) n9000, Software (n9000-dk9), Version 9.3(8), "
                "RELEASE SOFTWARE Copyright (c) 2002-2021 by Cisco Systems, Inc.",
                "n9000",
                "9.3(8)",
            ),
            (
                "Juniper Networks, Inc. ex2300-24p Ethernet Switch, kernel "
                "JUNOS 20.4R3-S2.6, Build date: 2021-06-08 00:00:00 UTC",
                "ex2300-24p",
                "20.4R3-S2.6",
            ),
            (
                "Aruba JL256A 2930F-48G-PoE+-4SFP+ Switch, revision WC.16.10.0009, "
                "ROM WC.16.01.0008 (/ws/swbuildm/rel_tacoma_qaoff/code/build/btm)",
                "JL256A 2930F-48G-PoE+-4SFP+ Switch",
                "WC.16.10.0009",
            ),
            (
                "ProCurve J4900B Switch 2626, revision H.10.83, ROM H.08.02 "
                "(/sw/code/build/fish(mkfs))",
                "J4900B Switch 2626",
                "H.10.83",
            ),
            (
                "Aruba JL658A 6300M 24SR5 CL6 PoE 4SFP56 Swch FL.10.06.0001",
                "JL658A 6300M 24SR5 CL6 PoE 4SFP56 Swch",
                "FL.10.06.0001",
            ),
            (
                "HPE Comware Platform Software, Software Version 7.1.070, "
                "Release 3208P08\r\nHPE 5130 24G 4SFP+ EI Switch\r\nCopyright (c) "
                "2010-2017 Hewlett Packard Enterprise Development LP",
                "5130 24G 4SFP+ EI Switch",
                "7.1.070 Release 3208P08",
            ),
            (
                "Dell EMC Networking OS10-Enterprise.\r\nCopyright (c) 1999-2020 "
                "by Dell Inc. All Rights Reserved.\r\nSystem Description: "
                "OS10-Enterprise 10.5.1.0.\r\nOS Version: 10.5.1.0.\r\n"
                "System Type: S4148F-ON",
                "S4148F-ON",
                "10.5.1.0",
            ),
            (
                "ExtremeXOS (X440G2-48p-10G4) version 30.2.1.8 30.2.1.8 by "
                "release-manager on Tue Apr 2 12:00:00 EDT 2019",
                "X440G2-48p-10G4",
                "30.2.1.8",
            ),
            (
                "SRLinux-v23.10.1-218-ga3fc1bea5a 7220 IXR-D2L Copyright (c) "
                "2000-2020 Nokia. Kernel 5.4.236",
                "7220 IXR-D2L",
                "v23.10.1-218-ga3fc1bea5a",
            ),
            (
                "SONiC Software Version: SONiC.4.0.0 - HwSku: Accton-AS7326-56X "
                "- Distribution: Debian 10.13 - Kernel: 4.19.0-12-2-amd64",
                "Accton-AS7326-56X",
                "SONiC.4.0.0",
            ),
            ("Some appliance, firmware version 2.4.1-b7", None, "2.4.1-b7"),
        ],
    )
    def test_vendor_shapes(self, descr, model, version):
        assert firmware.parse_sys_descr(descr) == (model, version)

    @pytest.mark.parametrize("descr", [None, "", "   ", "Alpine Linux x86_64"])
    def test_unreadable_gives_none(self, descr):
        assert firmware.parse_sys_descr(descr) == (None, None)

    def test_clean_drops_placeholders(self):
        assert firmware.clean("unknown") is None
        assert firmware.clean("  ") is None
        assert firmware.clean(" 15.2(7)E2 ") == "15.2(7)E2"
        assert len(firmware.clean("x" * 1000)) == 255


# ---------------------------------------------------------------------------
# SSH vendor parsers
# ---------------------------------------------------------------------------


def _info(hostname, model, version) -> Dict:
    return {"hostname": hostname, "model": model, "version": version}


@pytest.mark.unit
class TestVendorParsers:
    def test_cisco_ios(self):
        s = CiscoIOSScanner("h", "u", "p")
        assert s._parse_show_version(CISCO_IOS_SHOW_VERSION) == _info(
            "sw-access-01", "WS-C2960X-48FPD-L", "15.2(7)E2"
        )

    def test_cisco_iosxe(self):
        s = CiscoIOSScanner("h", "u", "p")
        assert s._parse_show_version(CISCO_IOSXE_SHOW_VERSION) == _info(
            "core-9300", "C9300-48P", "17.03.04"
        )

    def test_cisco_nxos(self):
        s = CiscoNXOSScanner("h", "u", "p")
        assert s._parse_show_version(NXOS_SHOW_VERSION) == _info(
            "n9k-leaf-01", "Nexus9000 C93180YC-EX", "9.3(8)"
        )

    def test_juniper(self):
        s = JuniperJunosScanner("h", "u", "p")
        assert s._parse_show_version(JUNOS_SHOW_VERSION) == _info(
            "ex2300-01", "ex2300-24p", "20.4R3-S2.6"
        )
        assert s._parse_show_version(JUNOS_OLD_SHOW_VERSION) == _info(
            "ex4200-old", "ex4200-48t", "15.1R7.9"
        )

    def test_aos_s_and_procurve_share_the_parser(self):
        expected = _info("core-sw-01", "2930F-48G-PoE+-4SFP+ JL256A", "WC.16.10.0009")
        assert firmware.parse_aos_switch_info(AOS_S_SHOW_SYSTEM_AND_MODULES) == (
            expected
        )

    def test_aos_cx(self):
        s = ArubaAOSCXScanner("h", "u", "p")
        assert s._parse_show_system(AOS_CX_SHOW_SYSTEM) == _info(
            "cx-sw-01", "JL658A 6300M 24SR5 CL6 PoE 4SFP56 Swch", "FL.10.06.0001"
        )

    def test_extreme_uses_the_booted_image(self):
        s = ExtremeEXOSScanner("h", "u", "p")
        assert s._parse_show_switch(EXOS_SHOW_SWITCH) == _info(
            "sw-exos-01", "X440G2-48p-10G4", "30.1.1.4"
        )
        primary = EXOS_SHOW_SWITCH.replace("Booted:     secondary", "Booted: primary")
        assert s._parse_show_switch(primary)["version"] == "30.2.1.8"

    def test_dell_os10_has_no_hostname(self):
        s = DellOS10Scanner("h", "u", "p")
        assert s._parse_show_version(DELL_OS10_SHOW_VERSION) == _info(
            None, "S4148F-ON", "10.5.1.0"
        )

    def test_comware7_model_from_uptime_line(self):
        s = HPComwareScanner("h", "u", "p")
        assert s._parse_version(COMWARE7_DISPLAY_VERSION) == (
            "5130-24G-4SFP+ EI Switch",
            "7.1.070 Release 3208P08",
        )

    def test_comware5_falls_back_to_a_series_line(self):
        s = HPComwareScanner("h", "u", "p")
        model, version = s._parse_version(COMWARE5_DISPLAY_VERSION)
        assert model.startswith("HP A5120-24G")
        assert version == "5.20.99 Release 2222P06"

    def test_nokia_srl_show_version(self):
        s = NokiaSRLScanner("h", "u", "p")
        assert s._parse_device_info(SRL_SHOW_VERSION) == (
            "srl1",
            "7220 IXR-D2L",
            "v24.10.1",
        )

    @pytest.mark.parametrize(
        "cls,commands",
        [
            (CiscoIOSScanner, ["show version"]),
            (CiscoNXOSScanner, ["show version"]),
            (JuniperJunosScanner, ["show version"]),
            (ArubaAOSScanner, ["show system", "show modules"]),
            (HPProcurveScanner, ["show system", "show modules"]),
            (ArubaAOSCXScanner, ["show system"]),
            (ExtremeEXOSScanner, ["show switch"]),
            (DellOS10Scanner, ["show version"]),
        ],
    )
    def test_get_device_info_runs_the_vendor_commands(self, cls, commands):
        s = cls("h", "u", "p")
        s.connection = MagicMock()
        s.connection.send_command.return_value = ""
        assert isinstance(s.get_device_info(), dict)
        sent = [c.args[0] for c in s.connection.send_command.call_args_list]
        assert sent == commands

    def test_get_device_info_without_session_is_empty(self):
        assert CiscoIOSScanner("h", "u", "p").get_device_info() == {}

    def test_a_failing_command_does_not_raise(self):
        s = JuniperJunosScanner("h", "u", "p")
        s.connection = MagicMock()
        s.connection.send_command.side_effect = OSError("channel closed")
        assert s.get_device_info() == {}


# ---------------------------------------------------------------------------
# Scanner plumbing
# ---------------------------------------------------------------------------


class _FakeScanner(BaseScanner):
    """Records whether get_device_info ran with an open session."""

    def connect(self) -> bool:
        self.connection = object()
        return True

    def disconnect(self) -> None:
        self.connection = None

    def get_mac_address_table(self) -> List[Dict]:
        return []

    def get_arp_table(self) -> List[Dict]:
        return []

    def get_device_info(self) -> Dict:
        return {"model": "M1", "version": "V1" if self.connection else None}


@pytest.mark.unit
class TestScannerPlumbing:
    def test_scan_reads_device_info_while_connected(self):
        s = _FakeScanner("h", "u", "p")
        s.scan()
        assert s._last_device_info == {"model": "M1", "version": "V1"}

    def test_scan_survives_a_device_info_failure(self):
        s = _FakeScanner("h", "u", "p")
        s.get_device_info = MagicMock(side_effect=RuntimeError("boom"))
        assert s.scan() == []
        assert s._last_device_info == {}

    def test_mock_scanner_reports_model_and_version(self):
        s = MockScanner("10.20.1.10", "u", "p")
        s.scan()
        assert s._last_device_info["model"] == "NETMapper mock switch"
        assert s._last_device_info["version"]
        assert s.get_lldp_neighbors()[0]["neighbor_software_version"]

    def test_snmp_device_info_from_sys_descr(self):
        s = MockSNMPScanner("10.0.0.1", "u", "p")
        info = s.get_device_info()
        assert info == {
            "model": "JL256A 2930F-48G-PoE+-4SFP+ Switch",
            "version": "WC.16.10.0009",
            "sys_descr": MOCK_SYS_DESCR,
        }

    def test_snmp_without_sys_descr_is_empty(self):
        s = MockSNMPScanner("10.0.0.1", "u", "p")

        async def _none():
            return None

        s._get_sys_descr = _none
        assert s.get_device_info() == {}

    def test_sonic_lldp_keeps_software_and_med(self):
        s = SonicScanner("h", "u", "p")
        phone, peer = s._parse_lldp_keyvalue(SONIC_LLDP_WITH_MED)
        assert phone["med_software_revision"] == "sip-12.4.2"
        # LLDP-MED wins over the description parse.
        assert phone["neighbor_software_version"] == "sip-12.4.2"
        assert phone["neighbor_chassis_mac"] == "00:1b:4f:12:34:56"
        assert peer["neighbor_software_version"] == "v26.3.2"
        assert peer["med_software_revision"] is None


@pytest.mark.unit
class TestApplyDeviceInfo:
    def test_missing_and_placeholder_values_keep_the_stored_ones(self):
        sw = Switch(name="s", ip_address="1.1.1.1", username="u", password="p")
        sw.hostname, sw.model, sw.version = "old-host", "old-model", "1.0"
        assert firmware.apply_device_info(
            sw, {"hostname": None, "model": "unknown", "version": "2.0"}
        )
        assert (sw.hostname, sw.model, sw.version) == ("old-host", "old-model", "2.0")
        assert sw.sys_descr is None

    def test_non_dict_is_ignored(self):
        sw = Switch(name="s", ip_address="1.1.1.1", username="u", password="p")
        assert firmware.apply_device_info(sw, None) is False
        assert firmware.apply_device_info(sw, MagicMock()) is False

    def test_normalize_mac(self):
        assert firmware.normalize_mac("001B.4F12.3456") == "00:1b:4f:12:34:56"
        assert firmware.normalize_mac("nope") is None
        assert firmware.normalize_mac(None) is None


# ---------------------------------------------------------------------------
# Storage through POST /scan
# ---------------------------------------------------------------------------

PHONE_MAC = "00:1b:4f:12:34:56"


def _add_switch(db, device_type="cisco_ios") -> int:
    sw = Switch(
        name="SW1",
        ip_address="10.0.0.1",
        username="admin",
        password="pw",
        device_type=device_type,
        is_active=True,
    )
    db.add(sw)
    db.commit()
    return sw.id


def _run_scan(client, test_db, headers):
    with patch("netmapper.main.SessionLocal", return_value=test_db):
        resp = client.post("/scan", headers=headers)
    assert resp.status_code == 202, resp.text
    test_db.expire_all()


@pytest.mark.integration
class TestStorage:
    @patch("netmapper.main.ScannerFactory")
    def test_scan_stores_versions(self, mock_factory, client, test_db, auth_headers):
        scanner = mock_factory.create.return_value
        scanner.scan.return_value = [
            {"mac_address": PHONE_MAC, "ip_address": None, "port": "Gi1/0/8"}
        ]
        scanner._last_arp_count = 0
        scanner._last_device_info = {
            "hostname": "sw-access-01",
            "model": "WS-C2960X-48FPD-L",
            "version": "15.2(7)E2",
        }
        scanner._last_neighbors = [
            {
                "local_port": "Gi1/0/8",
                "neighbor_device": "phone-101",
                "neighbor_software_version": "sip-12.4.2",
                "neighbor_chassis_mac": "001b.4f12.3456",
                "med_software_revision": "sip-12.4.2",
            }
        ]
        sw_id = _add_switch(test_db)

        _run_scan(client, test_db, auth_headers)

        sw = test_db.get(Switch, sw_id)
        assert (sw.hostname, sw.model, sw.version) == (
            "sw-access-01",
            "WS-C2960X-48FPD-L",
            "15.2(7)E2",
        )
        scanner.get_device_info.assert_not_called()
        n = test_db.query(Neighbor).filter(Neighbor.switch_id == sw_id).one()
        assert n.neighbor_software_version == "sip-12.4.2"
        dev = test_db.query(Device).filter(Device.mac_address == PHONE_MAC).one()
        assert dev.os_version == "sip-12.4.2"

        resp = client.get("/switches", headers=auth_headers)
        assert resp.status_code == 200
        body = next(s for s in resp.json() if s["id"] == sw_id)
        assert body["model"] == "WS-C2960X-48FPD-L"
        assert body["version"] == "15.2(7)E2"
        assert "sys_descr" in body
        resp = client.get("/neighbors", headers=auth_headers)
        assert resp.json()[0]["neighbor_software_version"] == "sip-12.4.2"

    @patch("netmapper.main.ScannerFactory")
    def test_snmp_style_scanner_is_asked_after_scan(
        self, mock_factory, client, test_db, auth_headers
    ):
        scanner = mock_factory.create.return_value
        scanner.scan.return_value = []
        scanner._last_arp_count = 0
        scanner._last_neighbors = []
        scanner._last_device_info = None  # SNMP does not stash it
        scanner.get_device_info.return_value = {
            "model": "JL256A 2930F-48G-PoE+-4SFP+ Switch",
            "version": "WC.16.10.0009",
            "sys_descr": MOCK_SYS_DESCR,
        }
        sw_id = _add_switch(test_db, device_type="snmp")

        _run_scan(client, test_db, auth_headers)

        sw = test_db.get(Switch, sw_id)
        assert sw.version == "WC.16.10.0009"
        assert sw.sys_descr == MOCK_SYS_DESCR
        scanner.get_device_info.assert_called_once()
