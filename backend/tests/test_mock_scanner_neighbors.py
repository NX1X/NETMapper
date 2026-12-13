"""The mock scanners must draw a topology, not an empty graph.

Before this, every mock scanner fell through to BaseScanner.get_lldp_neighbors,
which logs "not implemented" and returns nothing, so anyone evaluating
NETMapper against the bundled mocks saw a Topology page with no edges.
"""

from __future__ import annotations

import pytest

from netmapper.scanners.mock_scanner import (
    ArubaMockScanner,
    CiscoMockScanner,
    MockScanner,
)


def _scanner(cls, host):
    return cls(host=host, username="lab", password="lab")


@pytest.mark.unit
class TestMockLldpNeighbors:
    def test_access_switch_uplinks_to_its_subnet_gateway(self):
        n = _scanner(MockScanner, "10.20.1.11").get_lldp_neighbors()
        assert len(n) == 1
        assert n[0]["neighbor_ip"] == "10.20.1.1"
        assert n[0]["local_port"] == "Uplink1"

    def test_subnet_gateway_uplinks_to_the_core(self):
        n = _scanner(MockScanner, "10.20.1.1").get_lldp_neighbors()
        assert len(n) == 1
        assert n[0]["neighbor_ip"] == "10.20.0.1"

    def test_core_has_no_uplink(self):
        assert _scanner(MockScanner, "10.20.0.1").get_lldp_neighbors() == []

    def test_result_is_stable_across_calls(self):
        """A random topology would redraw the graph on every scan."""
        s = _scanner(CiscoMockScanner, "10.20.1.10")
        assert s.get_lldp_neighbors() == s.get_lldp_neighbors()

    def test_every_mock_subclass_inherits_it(self):
        for cls in (CiscoMockScanner, ArubaMockScanner):
            n = _scanner(cls, "10.20.2.5").get_lldp_neighbors()
            assert n and n[0]["neighbor_ip"] == "10.20.2.1"

    @pytest.mark.parametrize("host", ["", "not-an-ip", "10.20.0", "::1", None])
    def test_a_non_ipv4_host_yields_no_neighbours_instead_of_raising(self, host):
        assert _scanner(MockScanner, host).get_lldp_neighbors() == []

    def test_every_entry_has_the_fields_the_base_class_documents(self):
        n = _scanner(MockScanner, "10.20.1.11").get_lldp_neighbors()[0]
        for key in (
            "local_port",
            "neighbor_device",
            "neighbor_port",
            "neighbor_platform",
            "neighbor_ip",
            "neighbor_capabilities",
        ):
            assert n.get(key), f"missing {key}"
