"""Unit tests for ``get_interface_details`` / ``_parse_interface_status``.

These tests exercise the per-vendor parsers against realistic captured CLI
output. We don't open SSH; we feed canned output straight into
``_parse_interface_status`` and assert the returned dict shape.

The contract every parser must honour:
    {<port-name>: {"status": "up"|"down", "speed": str, "duplex": str,
                    "description": str|None}}

Coverage:
    * cisco_ios          - ``show interfaces status``
    * cisco_nxos         - ``show interface status`` (singular, "notconnec")
    * hp_procurve        - ``show interfaces brief`` (1000FDx format)
    * aruba_aoscx        - ``show interface brief`` (blank Reason on up rows)
    * aruba_aos          - legacy ProCurve-style ``show interfaces brief``
    * juniper_junos      - ``show interfaces terse`` + descriptions
    * dell_os10          - ``show interface status`` ("Eth 1/1/1" port names)
    * extreme_exos       - ``show ports no-refresh``
    * mock_scanner       - generated from cached MAC-table ports
"""

from __future__ import annotations

import pytest

from netmapper.scanners.cisco_ios import CiscoIOSScanner
from netmapper.scanners.cisco_nxos import CiscoNXOSScanner
from netmapper.scanners.hp_procurve import HPProcurveScanner
from netmapper.scanners.aruba_aoscx import ArubaAOSCXScanner
from netmapper.scanners.aruba_aos import ArubaAOSScanner
from netmapper.scanners.juniper_junos import JuniperJunosScanner
from netmapper.scanners.dell_os10 import DellOS10Scanner
from netmapper.scanners.extreme_exos import ExtremeEXOSScanner
from netmapper.scanners.mock_scanner import MockScanner, CiscoMockScanner


def _build(scanner_cls):
    """Instantiate a scanner without opening SSH."""
    return scanner_cls(host="10.0.0.1", username="u", password="p", port=22)


# ============================================================ Cisco IOS / XE


CISCO_IOS_OUTPUT = """\
Port      Name               Status       Vlan       Duplex  Speed Type
Gi1/0/1   server-uplink      connected    10         a-full  a-1000 10/100/1000BaseTX
Gi1/0/2                      notconnect   1          auto    auto   10/100/1000BaseTX
Gi1/0/3   to switch B        connected    trunk      a-full  a-1000 10/100/1000BaseTX
Gi1/0/4   disabled-port      disabled     1          auto    auto   10/100/1000BaseTX
"""


class TestCiscoIOS:
    def test_parses_connected_and_notconnect(self):
        s = _build(CiscoIOSScanner)
        result = s._parse_interface_status(CISCO_IOS_OUTPUT)
        assert result["Gi1/0/1"]["status"] == "up"
        assert result["Gi1/0/1"]["speed"] == "1000"  # a- prefix stripped
        assert result["Gi1/0/1"]["duplex"] == "full"
        assert result["Gi1/0/1"]["description"] == "server-uplink"
        assert result["Gi1/0/2"]["status"] == "down"
        assert result["Gi1/0/2"]["description"] is None

    def test_multi_word_description(self):
        """A description with a space ('to switch B') survives."""
        s = _build(CiscoIOSScanner)
        result = s._parse_interface_status(CISCO_IOS_OUTPUT)
        assert result["Gi1/0/3"]["description"] == "to switch B"
        assert result["Gi1/0/3"]["status"] == "up"

    def test_disabled_treated_as_down(self):
        s = _build(CiscoIOSScanner)
        result = s._parse_interface_status(CISCO_IOS_OUTPUT)
        assert result["Gi1/0/4"]["status"] == "down"


# ============================================================ Cisco NX-OS


CISCO_NXOS_OUTPUT = """\
Port      Name               Status     Vlan    Duplex  Speed   Type
Eth1/1    db-server          connected  10      full    10000   10g
Eth1/2                       notconnec  1       auto    auto    --
Eth1/3    --                 disabled   1       auto    auto    --
"""


class TestCiscoNXOS:
    def test_basic_parse(self):
        s = _build(CiscoNXOSScanner)
        result = s._parse_interface_status(CISCO_NXOS_OUTPUT)
        assert result["Eth1/1"]["status"] == "up"
        assert result["Eth1/1"]["speed"] == "10000"
        assert result["Eth1/1"]["duplex"] == "full"
        assert result["Eth1/1"]["description"] == "db-server"

    def test_notconnec_truncation_recognised(self):
        """NX-OS 7.x truncates 'notconnect' to 'notconnec'; must still parse."""
        s = _build(CiscoNXOSScanner)
        result = s._parse_interface_status(CISCO_NXOS_OUTPUT)
        assert "Eth1/2" in result
        assert result["Eth1/2"]["status"] == "down"


# ============================================================ HP ProCurve


HP_PROCURVE_OUTPUT = """\
 Port      Type        | Intrusion Enabled Status     Mode        MDI-mode  Flow
                         Alert                                              Ctrl
 --------- ----------- + --------- ------- ---------- ----------- --------- ----
 1         100/1000T   | No        Yes     Up         1000FDx     MDIX      off
 2         100/1000T   | No        Yes     Down       1000FDx     Auto      off
 3         100/1000T   | No        Yes     Up         100HDx      MDIX      off
"""


class TestHPProcurve:
    def test_basic_parse(self):
        s = _build(HPProcurveScanner)
        result = s._parse_interface_status(HP_PROCURVE_OUTPUT)
        # Port 1: Up 1000FDx -> up, 1000, full
        assert result["1"]["status"] == "up"
        assert result["1"]["speed"] == "1000"
        assert result["1"]["duplex"] == "full"

    def test_down_status(self):
        s = _build(HPProcurveScanner)
        result = s._parse_interface_status(HP_PROCURVE_OUTPUT)
        assert result["2"]["status"] == "down"

    def test_half_duplex(self):
        """ProCurve reports HDx for half duplex."""
        s = _build(HPProcurveScanner)
        result = s._parse_interface_status(HP_PROCURVE_OUTPUT)
        assert result["3"]["duplex"] == "half"
        assert result["3"]["speed"] == "100"


# ============================================================ Aruba AOS-CX


# CX leaves Reason empty when the port is up, which shifts column alignment.
ARUBA_AOSCX_OUTPUT = """\
Port      VLAN         Mode    Type    Enabled  Status                 Reason   Speed (Mb/s)   Description
--------- ------------ ------- ------- -------- ---------------------- -------- -------------- -----------
1/1/1     1            access  1GbT    yes      up                              1000           server-1
1/1/2     1            access  1GbT    yes      down                   waiting  auto           lab-port
1/1/3     trunk        trunk   1GbT    yes      up                              10000          uplink-A
"""


class TestArubaAOSCX:
    def test_up_with_blank_reason(self):
        s = _build(ArubaAOSCXScanner)
        result = s._parse_interface_status(ARUBA_AOSCX_OUTPUT)
        assert "1/1/1" in result
        assert result["1/1/1"]["status"] == "up"

    def test_down_with_reason(self):
        s = _build(ArubaAOSCXScanner)
        result = s._parse_interface_status(ARUBA_AOSCX_OUTPUT)
        assert result["1/1/2"]["status"] == "down"


# ============================================================ Aruba AOS legacy


ARUBA_AOS_OUTPUT = """\
 Port      Type        | Intrusion Enabled Status     Mode        MDI-mode  Flow Bcast
                         Alert                                              Ctrl Limit
 --------- ----------- + --------- ------- ---------- ----------- --------- ---- -----
 1         100/1000T   | No        Yes     Up         1000FDx     MDIX      off  0
 2         100/1000T   | No        Yes     Down       1000FDx     Auto      off  0
"""


class TestArubaAOSLegacy:
    def test_basic_parse(self):
        s = _build(ArubaAOSScanner)
        result = s._parse_interface_status(ARUBA_AOS_OUTPUT)
        assert result["1"]["status"] == "up"
        assert result["1"]["speed"] == "1000"
        assert result["1"]["duplex"] == "full"
        assert result["2"]["status"] == "down"


# ============================================================ Juniper Junos


JUNOS_TERSE_OUTPUT = """\
Interface               Admin Link Proto    Local                 Remote
ge-0/0/0                up    up
ge-0/0/0.0              up    up   inet     10.0.0.1/24
ge-0/0/1                up    down
ge-0/0/1.0              up    down inet     10.0.0.2/24
xe-1/1/0                down  down
"""

JUNOS_DESCRIPTIONS_OUTPUT = """\
Interface       Admin Link Description
ge-0/0/0        up    up   uplink-to-core
ge-0/0/1        up    down server-1
"""


class TestJuniperJunos:
    def test_terse_skips_sub_units(self):
        """Logical sub-units like ge-0/0/0.0 must NOT appear in the output."""
        s = _build(JuniperJunosScanner)
        result = s._parse_interface_status(JUNOS_TERSE_OUTPUT)
        assert "ge-0/0/0" in result
        assert "ge-0/0/0.0" not in result

    def test_link_state(self):
        s = _build(JuniperJunosScanner)
        result = s._parse_interface_status(JUNOS_TERSE_OUTPUT)
        assert result["ge-0/0/0"]["status"] == "up"
        assert result["ge-0/0/1"]["status"] == "down"  # admin up, link down
        assert result["xe-1/1/0"]["status"] == "down"

    def test_description_merge(self):
        s = _build(JuniperJunosScanner)
        descs = s._parse_interface_descriptions(JUNOS_DESCRIPTIONS_OUTPUT)
        assert descs["ge-0/0/0"] == "uplink-to-core"
        assert descs["ge-0/0/1"] == "server-1"


# ============================================================ Dell OS10


DELL_OS10_OUTPUT = """\
Port           Description                Status    Speed     Duplex    Vlan
Eth 1/1/1      uplink-A                   up        1000      full      1
Eth 1/1/2                                 down      auto      auto      1
Eth 1/1/3      lab port                   up        10000     full      1
"""


class TestDellOS10:
    def test_eth_space_port_name(self):
        """Dell ports are 'Eth 1/1/1' with an internal space - the parser
        must re-stitch the 'Eth' prefix onto the port number."""
        s = _build(DellOS10Scanner)
        result = s._parse_interface_status(DELL_OS10_OUTPUT)
        assert "Eth 1/1/1" in result
        assert result["Eth 1/1/1"]["status"] == "up"
        assert result["Eth 1/1/1"]["speed"] == "1000"

    def test_down_port(self):
        s = _build(DellOS10Scanner)
        result = s._parse_interface_status(DELL_OS10_OUTPUT)
        assert result["Eth 1/1/2"]["status"] == "down"


# ============================================================ Extreme EXOS


EXTREME_EXOS_OUTPUT = """\
Port      Display-String        VLAN-Name       Port-State  Link-State  Speed Duplex
========= ===================== =============== =========== =========== ===== ======
1         srv-uplink            server          ENA         ACTIVE      1000  FULL
2         lab-port              lab             ENA         READY       auto  auto
3                               default         ENA         NOTPRESENT  auto  auto
4         shutdown-port         default         DIS         DISABLED    auto  auto
"""


class TestExtremeEXOS:
    def test_active_is_up(self):
        s = _build(ExtremeEXOSScanner)
        result = s._parse_interface_status(EXTREME_EXOS_OUTPUT)
        assert result["1"]["status"] == "up"
        assert result["1"]["speed"] == "1000"
        assert result["1"]["duplex"] == "full"

    def test_ready_is_down(self):
        """READY = link not up yet."""
        s = _build(ExtremeEXOSScanner)
        result = s._parse_interface_status(EXTREME_EXOS_OUTPUT)
        assert result["2"]["status"] == "down"

    def test_notpresent_is_down(self):
        s = _build(ExtremeEXOSScanner)
        result = s._parse_interface_status(EXTREME_EXOS_OUTPUT)
        assert "3" in result
        assert result["3"]["status"] == "down"


# ============================================================ Mock scanner


class TestMockScanner:
    def test_returns_empty_before_mac_table_call(self):
        """Mock contract: no cached devices -> empty interface dict."""
        s = _build(MockScanner)
        assert s.get_interface_details() == {}

    def test_keys_match_mac_table_ports(self):
        """get_interface_details must return one entry per unique port from
        the most recent get_mac_address_table call."""
        s = _build(MockScanner)
        devices = s.get_mac_address_table()
        unique_ports = {d["port"] for d in devices}
        details = s.get_interface_details()
        assert set(details.keys()) == unique_ports
        # Each entry has the required four fields.
        for entry in details.values():
            assert entry.keys() == {"status", "speed", "duplex", "description"}
            assert entry["status"] in ("up", "down")

    def test_subclass_port_rewrite_propagates(self):
        """CiscoMockScanner rewrites every device port to FastEthernet0/N
        after calling super().get_mac_address_table. The MockScanner cache
        holds the SAME dict objects, so get_interface_details must reflect
        the rewritten ports - not the original 'GigabitEthernet1/0/N' ones."""
        s = _build(CiscoMockScanner)
        devices = s.get_mac_address_table()
        rewritten = {d["port"] for d in devices}
        # Sanity: every rewritten port matches FastEthernet0/N.
        assert all(p.startswith("FastEthernet0/") for p in rewritten)
        details = s.get_interface_details()
        assert set(details.keys()) == rewritten


# ============================================================ Shape contract


SCANNERS_WITH_FIXTURES = [
    (CiscoIOSScanner, CISCO_IOS_OUTPUT),
    (CiscoNXOSScanner, CISCO_NXOS_OUTPUT),
    (HPProcurveScanner, HP_PROCURVE_OUTPUT),
    (ArubaAOSCXScanner, ARUBA_AOSCX_OUTPUT),
    (ArubaAOSScanner, ARUBA_AOS_OUTPUT),
    (JuniperJunosScanner, JUNOS_TERSE_OUTPUT),
    (DellOS10Scanner, DELL_OS10_OUTPUT),
    (ExtremeEXOSScanner, EXTREME_EXOS_OUTPUT),
]


@pytest.mark.parametrize("scanner_cls,fixture", SCANNERS_WITH_FIXTURES)
def test_shape_contract(scanner_cls, fixture):
    """Every vendor parser must return a dict whose values carry the four
    contract keys: status, speed, duplex, description."""
    s = _build(scanner_cls)
    result = s._parse_interface_status(fixture)
    assert isinstance(result, dict)
    assert len(result) > 0, f"{scanner_cls.__name__} returned no interfaces"
    for port, info in result.items():
        assert isinstance(port, str)
        assert isinstance(info, dict)
        assert info.keys() == {"status", "speed", "duplex", "description"}
        assert info["status"] in ("up", "down")


def test_disconnected_returns_empty():
    """Every vendor scanner must return {} from get_interface_details when
    no SSH connection is open. This guards against AttributeError on
    self.connection.send_command in a disconnected state."""
    for scanner_cls, _ in SCANNERS_WITH_FIXTURES:
        s = _build(scanner_cls)
        assert s.connection is None
        assert s.get_interface_details() == {}
