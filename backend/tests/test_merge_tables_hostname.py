"""BaseScanner._merge_tables keeps a hostname the scanner supplies.

The mock lab puts a hostname on each MAC entry so the classifier gets a
second signal next to the vendor. The merge step used to drop it, so every
mock device showed no hostname.
"""

import pytest

from netmapper.scanners.mock_scanner import MockScanner


@pytest.fixture
def scanner():
    return MockScanner("10.20.1.10", "admin", "x")


@pytest.mark.unit
class TestMergeTablesHostname:
    def test_hostname_from_mac_entry_is_kept(self, scanner):
        merged = scanner._merge_tables(
            [
                {
                    "mac_address": "00:14:22:aa:bb:cc",
                    "port": "Gi1/0/1",
                    "vlan": "10",
                    "hostname": "dell-pc-12",
                }
            ],
            [{"mac_address": "00:14:22:aa:bb:cc", "ip_address": "10.20.1.50"}],
        )
        assert merged[0]["hostname"] == "dell-pc-12"
        assert merged[0]["ip_address"] == "10.20.1.50"

    def test_no_hostname_key_when_scanner_gives_none(self, scanner):
        merged = scanner._merge_tables(
            [{"mac_address": "00:14:22:aa:bb:cc", "port": "Gi1/0/1", "vlan": "10"}],
            [],
        )
        assert "hostname" not in merged[0]

    def test_mock_scan_devices_have_hostnames(self, scanner):
        scanner.connect()
        devices = scanner.scan()
        assert devices
        assert any(d.get("hostname") for d in devices)
