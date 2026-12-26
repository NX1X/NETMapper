"""Unit tests for the SONiC scanner plugin.

These mock out `netmiko.ConnectHandler` so the tests do not need a real
SONiC device. They exercise:

* construction + factory registration,
* the three netmiko failure modes (timeout, auth, generic),
* the four parsers (`show mac`, `show arp`, `show lldp table`,
  `show interfaces status`) against realistic captured-output fixtures,
* `show version` parsing for hostname / platform / sonic-version,
* the `not connected` early-return paths so an aborted connect does not
  raise inside the data-retrieval helpers.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from netmiko.exceptions import (
    NetmikoAuthenticationException,
    NetmikoTimeoutException,
)

from netmapper.scanners.scanner_factory import ScannerFactory
from netmapper.scanners.sonic import SonicScanner, _strip_speed_unit

# ---------------------------------------------------------------- fixtures


SHOW_MAC_OUTPUT = """\
  No.    Vlan    MacAddress         Port           Type
-----  ------  -----------------  -------------  -------
    1   1000   00:e0:ec:00:00:01  Ethernet0      Dynamic
    2   1000   00:11:22:33:44:55  Ethernet4      Dynamic
    3    100   aa:bb:cc:dd:ee:ff  Ethernet8      Dynamic
Total number of entries: 3
"""


SHOW_ARP_OUTPUT = """\
Address         MacAddress         Iface                  Vlan
--------------  -----------------  ---------------------  ------
10.0.0.1        00:11:22:33:44:55  Vlan1000               1000
10.0.0.2        aa:bb:cc:dd:ee:ff  Vlan100                100
Total number of entries 2
"""


LLDPCLI_KEYVALUE_OUTPUT = """\
lldp.Ethernet0.via=LLDP
lldp.Ethernet0.rid=1
lldp.Ethernet0.age=0 day, 00:01:23
lldp.Ethernet0.chassis.mac=1a:2d:01:ff:00:00
lldp.Ethernet0.chassis.name=nokia-switch
lldp.Ethernet0.chassis.descr=SRLinux-v26.3.2 nokia-switch Linux x86_64
lldp.Ethernet0.chassis.mgmt-ip=172.20.20.2
lldp.Ethernet0.chassis.Router.enabled=on
lldp.Ethernet0.port.ifname=ethernet-1/1
lldp.Ethernet0.port.descr=sr-port-1
lldp.Ethernet0.port.ttl=120
lldp.Ethernet1.via=LLDP
lldp.Ethernet1.rid=2
lldp.Ethernet1.chassis.mac=7a:f5:9b:a5:4c:80
lldp.Ethernet1.chassis.name=frr-switch
lldp.Ethernet1.chassis.descr=Alpine Linux v3.16 Linux x86_64
lldp.Ethernet1.chassis.mgmt-ip=172.20.20.3
lldp.Ethernet1.chassis.mgmt-ip=fe80::a8c1:abff:fec2:1d50
lldp.Ethernet1.chassis.Bridge.enabled=off
lldp.Ethernet1.chassis.Router.enabled=on
lldp.Ethernet1.port.mac=7a:f5:9b:a5:4c:80
lldp.Ethernet1.port.descr=eth2
lldp.Ethernet1.port.ttl=120
"""


SHOW_INTERFACES_STATUS_OUTPUT = """\
  Interface    Lanes        Speed    MTU    FEC    Alias       Vlan       Oper    Admin    Type
-----------  -----------  -------  -----  -----  ----------  ---------  ------  -------  ------
Ethernet0    25,26,27,28  100G     9100   rs     etp1        trunk      up      up       SFP/SFP+
Ethernet4    29,30,31,32  100G     9100   rs     etp2        access     down    up       SFP/SFP+
Ethernet8    33,34,35,36  1000M    9100   rs     etp3        access     up      up       N/A
"""


SHOW_VERSION_OUTPUT = """\
SONiC Software Version: SONiC.master.0-dirty-20260519
Distribution: Debian 12.5
Kernel: 6.1.0-13-amd64
Build commit: db77756ba6
Build date: Mon May 19 15:54:16 UTC 2026
Built by: AzDevOps

Platform: x86_64-kvm_x86_64-r0
HwSKU: Force10-S6000
ASIC: vs
ASIC Count: 1
Serial Number: N/A
Model Number: N/A
Hardware Revision: N/A
Uptime: 14:32:01 up 5 min,  0 users,  load average: 0.04, 0.07, 0.03
Date: Wed 20 May 2026 02:32:01 PM UTC

Host Name: sonic-switch
Network Interfaces:
  ...
"""


# ----------------------------------------------------------- construction


@pytest.mark.unit
class TestSonicScannerConstruction:
    """Construction and factory wiring."""

    def test_init_defaults(self):
        s = SonicScanner("10.0.0.10", "admin", "YourPaSsWoRd")
        assert s.host == "10.0.0.10"
        assert s.username == "admin"
        assert s.password == "YourPaSsWoRd"
        assert s.port == 22
        assert s.connection is None

    def test_init_custom_port(self):
        s = SonicScanner("10.0.0.10", "admin", "x", port=50024)
        assert s.port == 50024

    def test_factory_registers_sonic(self):
        # ScannerFactory must expose `sonic` as a valid device_type and
        # produce a SonicScanner instance from it.
        assert ScannerFactory.is_supported("sonic")
        assert "sonic" in ScannerFactory.get_supported_types()

        scanner = ScannerFactory.create(
            device_type="sonic",
            host="10.0.0.10",
            username="admin",
            password="YourPaSsWoRd",
            port=50024,
        )
        assert isinstance(scanner, SonicScanner)
        assert scanner.host == "10.0.0.10"
        assert scanner.port == 50024


# -------------------------------------------------------------- connection


@pytest.mark.unit
class TestSonicScannerConnection:
    """SSH connection lifecycle - mocked netmiko."""

    @patch("netmapper.scanners.sonic.ConnectHandler")
    def test_connect_success(self, mock_ch):
        mock_conn = MagicMock()
        mock_ch.return_value = mock_conn

        s = SonicScanner("10.0.0.10", "admin", "x")
        assert s.connect() is True
        assert s.connection is mock_conn

        # Verify we pass device_type='linux' (the explicit design choice).
        kwargs = mock_ch.call_args.kwargs
        assert kwargs["device_type"] == "linux"
        assert kwargs["host"] == "10.0.0.10"
        assert kwargs["username"] == "admin"

    @patch("netmapper.scanners.sonic.ConnectHandler")
    def test_connect_timeout(self, mock_ch):
        mock_ch.side_effect = NetmikoTimeoutException("timeout")
        s = SonicScanner("10.0.0.10", "admin", "x")
        assert s.connect() is False
        assert s.connection is None

    @patch("netmapper.scanners.sonic.ConnectHandler")
    def test_connect_auth_failure(self, mock_ch):
        mock_ch.side_effect = NetmikoAuthenticationException("auth")
        s = SonicScanner("10.0.0.10", "admin", "x")
        assert s.connect() is False
        assert s.connection is None

    @patch("netmapper.scanners.sonic.ConnectHandler")
    def test_connect_generic_exception(self, mock_ch):
        mock_ch.side_effect = RuntimeError("boom")
        s = SonicScanner("10.0.0.10", "admin", "x")
        assert s.connect() is False
        assert s.connection is None

    def test_disconnect_no_connection_is_safe(self):
        s = SonicScanner("10.0.0.10", "admin", "x")
        s.disconnect()  # should not raise

    def test_disconnect_calls_underlying(self):
        s = SonicScanner("10.0.0.10", "admin", "x")
        s.connection = MagicMock()
        s.disconnect()
        s.connection.disconnect.assert_called_once()


# ---------------------------------------------------------------- parsers


@pytest.mark.unit
class TestSonicMacParsing:
    """`show mac` parser."""

    def test_parses_three_entries(self):
        s = SonicScanner("h", "u", "p")
        entries = s._parse_mac_table(SHOW_MAC_OUTPUT)
        assert len(entries) == 3

        assert entries[0]["mac_address"] == "00:e0:ec:00:00:01"
        assert entries[0]["vlan"] == "1000"
        assert entries[0]["port"] == "Ethernet0"

        assert entries[2]["mac_address"] == "aa:bb:cc:dd:ee:ff"
        assert entries[2]["vlan"] == "100"
        assert entries[2]["port"] == "Ethernet8"

    def test_empty_output(self):
        s = SonicScanner("h", "u", "p")
        assert s._parse_mac_table("") == []

    def test_header_only_output(self):
        s = SonicScanner("h", "u", "p")
        out = "  No.    Vlan    MacAddress         Port           Type\n"
        assert s._parse_mac_table(out) == []

    def test_get_mac_address_table_no_connection(self):
        s = SonicScanner("h", "u", "p")
        assert s.get_mac_address_table() == []


@pytest.mark.unit
class TestSonicArpParsing:
    """`show arp` parser."""

    def test_parses_two_entries(self):
        s = SonicScanner("h", "u", "p")
        entries = s._parse_arp_table(SHOW_ARP_OUTPUT)
        assert len(entries) == 2

        assert entries[0]["ip_address"] == "10.0.0.1"
        assert entries[0]["mac_address"] == "00:11:22:33:44:55"
        assert entries[1]["ip_address"] == "10.0.0.2"
        assert entries[1]["mac_address"] == "aa:bb:cc:dd:ee:ff"

    def test_empty_output(self):
        s = SonicScanner("h", "u", "p")
        assert s._parse_arp_table("") == []

    def test_get_arp_table_no_connection(self):
        s = SonicScanner("h", "u", "p")
        assert s.get_arp_table() == []


@pytest.mark.unit
class TestSonicLldpParsing:
    """`lldpcli -f keyvalue show neighbors` parser."""

    def test_parses_two_neighbors(self):
        s = SonicScanner("h", "u", "p")
        neighbors = s._parse_lldp_keyvalue(LLDPCLI_KEYVALUE_OUTPUT)
        assert len(neighbors) == 2

        n0 = neighbors[0]
        assert n0["local_port"] == "Ethernet0"
        assert n0["neighbor_device"] == "nokia-switch"
        # port.ifname wins over port.descr per the documented preference
        assert n0["neighbor_port"] == "ethernet-1/1"
        # mgmt-ip wins over chassis.mac for neighbor_ip
        assert n0["neighbor_ip"] == "172.20.20.2"
        assert n0["neighbor_capabilities"] == "Router"
        assert "SRLinux" in n0["neighbor_platform"]

        n1 = neighbors[1]
        assert n1["local_port"] == "Ethernet1"
        assert n1["neighbor_device"] == "frr-switch"
        # No ifname here, falls back to descr
        assert n1["neighbor_port"] == "eth2"
        # First mgmt-ip is IPv4; the IPv6 one is skipped
        assert n1["neighbor_ip"] == "172.20.20.3"
        # Capabilities: Bridge.enabled=off, Router.enabled=on -> only Router
        assert n1["neighbor_capabilities"] == "Router"

    def test_empty_output(self):
        s = SonicScanner("h", "u", "p")
        assert s._parse_lldp_keyvalue("") == []

    def test_get_lldp_neighbors_no_connection(self):
        s = SonicScanner("h", "u", "p")
        assert s.get_lldp_neighbors() == []


@pytest.mark.unit
class TestSonicInterfacesParsing:
    """`show interfaces status` parser."""

    def test_parses_three_interfaces(self):
        s = SonicScanner("h", "u", "p")
        ifaces = s._parse_interfaces_status(SHOW_INTERFACES_STATUS_OUTPUT)
        assert set(ifaces.keys()) == {"Ethernet0", "Ethernet4", "Ethernet8"}

        # Ethernet0: oper=up, 100G -> 100000 Mbps
        assert ifaces["Ethernet0"]["status"] == "up"
        assert ifaces["Ethernet0"]["speed"] == "100000"
        assert ifaces["Ethernet0"]["description"] == "etp1"

        # Ethernet4: oper=down
        assert ifaces["Ethernet4"]["status"] == "down"

        # Ethernet8: 1000M -> 1000 Mbps
        assert ifaces["Ethernet8"]["speed"] == "1000"

    def test_speed_unit_helper(self):
        # Public-ish helper - ensure no surprises on edge cases.
        assert _strip_speed_unit("100G") == "100000"
        assert _strip_speed_unit("25G") == "25000"
        assert _strip_speed_unit("1000M") == "1000"
        assert _strip_speed_unit("") == "auto"
        assert _strip_speed_unit("xyz") == "xyz"  # passthrough


# -------------------------------------------------------------- show version


@pytest.mark.unit
class TestSonicShowVersionParsing:
    """`show version` parser."""

    def test_parses_hostname_platform_version(self):
        s = SonicScanner("h", "u", "p")
        hostname, model, version = s._parse_show_version(SHOW_VERSION_OUTPUT)
        assert hostname == "sonic-switch"
        assert model == "x86_64-kvm_x86_64-r0"
        assert version == "SONiC.master.0-dirty-20260519"

    def test_missing_fields_fall_back_to_defaults(self):
        s = SonicScanner("h", "u", "p")
        hostname, model, version = s._parse_show_version("garbage\nstill garbage\n")
        assert hostname == "unknown"
        assert model == "SONiC"
        assert version == "unknown"

    def test_get_device_info_no_connection(self):
        s = SonicScanner("h", "u", "p")
        assert s.get_device_info() == {}


# ----------------------------------------------------- end-to-end (mocked)


@pytest.mark.unit
class TestSonicFullScanWorkflow:
    """`BaseScanner.scan()` invoked through a fully mocked netmiko."""

    @patch("netmapper.scanners.sonic.ConnectHandler")
    def test_scan_returns_merged_devices(self, mock_ch):
        mock_conn = MagicMock()
        # The BaseScanner.scan() pipeline calls (in order):
        #   0. get_device_info       -> `show version`
        #   1. get_mac_address_table -> `show mac`
        #   2. get_arp_table         -> `show arp`
        #   3. get_interface_details -> `show interfaces status`
        # ARP IPs should land on the matching MAC entries; the third
        # MAC has no ARP entry and should come back ip=None.
        mock_conn.send_command_timing.side_effect = [
            SHOW_VERSION_OUTPUT,
            SHOW_MAC_OUTPUT,
            SHOW_ARP_OUTPUT,
            SHOW_INTERFACES_STATUS_OUTPUT,
        ]
        mock_ch.return_value = mock_conn

        s = SonicScanner("10.0.0.10", "admin", "x")
        devices = s.scan()

        assert len(devices) == 3
        by_mac = {d["mac_address"]: d for d in devices}

        # 00:11:22:33:44:55 was in ARP at 10.0.0.1
        assert by_mac["00:11:22:33:44:55"]["ip_address"] == "10.0.0.1"
        # aa:bb:cc:dd:ee:ff was in ARP at 10.0.0.2
        assert by_mac["aa:bb:cc:dd:ee:ff"]["ip_address"] == "10.0.0.2"
        # First MAC (00:e0:ec:00:00:01) has no ARP -> ip is None.
        assert by_mac["00:e0:ec:00:00:01"]["ip_address"] is None

        # Interface details should have been merged onto the device row
        # whose port is Ethernet0 (the first MAC entry).
        assert by_mac["00:e0:ec:00:00:01"]["port"] == "Ethernet0"
        assert by_mac["00:e0:ec:00:00:01"]["port_status"] == "up"

        # And disconnect was called once at the end.
        mock_conn.disconnect.assert_called_once()
