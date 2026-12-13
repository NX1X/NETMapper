"""Mock devices must get an IP address in the switch's own subnet.

Before this, the mock ARP table invented MACs that were not in the mock MAC
table, so BaseScanner.scan never joined them and every mock device showed an
empty IP Address column.
"""

from __future__ import annotations

import ipaddress

import pytest

from netmapper.scanners.mock_scanner import (
    ArubaMockScanner,
    CiscoMockScanner,
    MockScanner,
)


def _scanner(cls, host):
    return cls(host=host, username="lab", password="lab")


@pytest.mark.unit
class TestMockScanIps:
    @pytest.mark.parametrize("cls", [MockScanner, CiscoMockScanner, ArubaMockScanner])
    def test_every_device_gets_an_ip_in_the_switch_subnet(self, cls):
        devices = _scanner(cls, "10.20.1.10").scan()
        assert devices
        subnet = ipaddress.ip_network("10.20.1.0/24")
        for d in devices:
            assert d["ip_address"], d
            assert ipaddress.ip_address(d["ip_address"]) in subnet

    def test_ips_are_unique_and_skip_gateway_and_switch(self):
        for _ in range(20):
            devices = _scanner(MockScanner, "10.20.2.11").scan()
            ips = [d["ip_address"] for d in devices]
            assert len(ips) == len(set(ips))
            assert "10.20.2.1" not in ips
            assert "10.20.2.11" not in ips

    def test_arp_macs_match_mac_table(self):
        s = _scanner(MockScanner, "10.20.0.1")
        macs = {d["mac_address"] for d in s.get_mac_address_table()}
        assert {e["mac_address"] for e in s.get_arp_table()} == macs

    @pytest.mark.parametrize("host", ["mock-switch", "8.8.8.8", "300.1.1.1"])
    def test_non_private_host_falls_back_to_demo_range(self, host):
        for d in _scanner(MockScanner, host).scan():
            assert d["ip_address"].startswith("192.168.1.")
