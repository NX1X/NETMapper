"""Property-based + error-path tests for the pure parsing/validation helpers.

Targets:
  * network_tools._parse_ports  - port spec string -> sorted unique int list
  * network_tools._validate_target - hostname/IP validation
  * oui_lookup.get_vendor_from_mac - MAC -> vendor, separator-insensitive

Hypothesis is already a dev dependency (requirements-dev.in). Deadlines are
disabled because the first OUI-cache load can touch disk on the first call.
"""

from __future__ import annotations

import pytest
from hypothesis import given, settings, strategies as st

from netmapper.network_tools import _parse_ports, _validate_target, _MAX_PORTS
from netmapper.oui_lookup import get_vendor_from_mac

pytestmark = [pytest.mark.unit]


# ---------------------------------------------------------------------------
# _parse_ports
# ---------------------------------------------------------------------------


class TestParsePortsConcrete:
    def test_comma_list(self):
        assert _parse_ports("22,80,443") == [22, 80, 443]

    def test_range_expands(self):
        assert _parse_ports("1-5") == [1, 2, 3, 4, 5]

    def test_dedupes_and_sorts(self):
        assert _parse_ports("443,80,80,22") == [22, 80, 443]

    def test_mixed_single_and_range(self):
        assert _parse_ports("22,100-102") == [22, 100, 101, 102]

    def test_invalid_chars_raise(self):
        with pytest.raises(ValueError):
            _parse_ports("22;80")

    def test_reversed_range_raises(self):
        with pytest.raises(ValueError):
            _parse_ports("100-1")

    def test_range_too_wide_raises(self):
        with pytest.raises(ValueError):
            _parse_ports("1-200")  # spans > _MAX_PORTS

    def test_too_many_unique_raises(self):
        with pytest.raises(ValueError):
            _parse_ports("1-100,200")  # 101 unique > _MAX_PORTS

    def test_port_zero_out_of_range(self):
        with pytest.raises(ValueError):
            _parse_ports("0")

    def test_port_above_max_out_of_range(self):
        with pytest.raises(ValueError):
            _parse_ports("70000")


class TestParsePortsProperties:
    @settings(max_examples=100, deadline=None)
    @given(
        st.lists(
            st.integers(min_value=1, max_value=65535), min_size=1, max_size=_MAX_PORTS
        )
    )
    def test_output_is_sorted_unique_and_in_range(self, ports):
        spec = ",".join(str(p) for p in ports)
        out = _parse_ports(spec)
        # sorted
        assert out == sorted(out)
        # unique
        assert len(out) == len(set(out))
        # every output in range and was requested
        assert set(out) == set(ports)
        assert all(1 <= p <= 65535 for p in out)

    @settings(max_examples=100, deadline=None)
    @given(st.text(alphabet="abcdefghXYZ!@# ", min_size=1, max_size=10))
    def test_non_numeric_specs_raise(self, junk):
        # Strings with no digit/comma/hyphen never match the spec regex.
        with pytest.raises(ValueError):
            _parse_ports(junk)


# ---------------------------------------------------------------------------
# _validate_target
# ---------------------------------------------------------------------------


class TestValidateTargetConcrete:
    def test_ipv4_passthrough(self):
        assert _validate_target("192.168.1.1") == "192.168.1.1"

    def test_hostname_passthrough(self):
        assert _validate_target("switch-01.lab.example.com") == (
            "switch-01.lab.example.com"
        )

    def test_strips_whitespace(self):
        assert _validate_target("  example.com  ") == "example.com"

    def test_empty_raises(self):
        with pytest.raises(ValueError):
            _validate_target("   ")

    def test_too_long_raises(self):
        with pytest.raises(ValueError):
            _validate_target("a" * 254)

    def test_spaces_inside_raise(self):
        with pytest.raises(ValueError):
            _validate_target("bad host")

    def test_shell_metachars_raise(self):
        for bad in ("a;b", "a|b", "$(x)", "a&b", "a`b`"):
            with pytest.raises(ValueError):
                _validate_target(bad)

    @settings(max_examples=50, deadline=None)
    @given(st.tuples(*[st.integers(min_value=0, max_value=255) for _ in range(4)]))
    def test_valid_ipv4_octets_pass(self, octets):
        ip = ".".join(str(o) for o in octets)
        assert _validate_target(ip) == ip


# ---------------------------------------------------------------------------
# get_vendor_from_mac
# ---------------------------------------------------------------------------


class TestMacVendorConcrete:
    def test_empty_is_unknown(self):
        assert get_vendor_from_mac("") == "Unknown"

    def test_too_short_is_unknown(self):
        assert get_vendor_from_mac("AA:BB") == "Unknown"

    def test_returns_string(self):
        assert isinstance(get_vendor_from_mac("00:1A:A0:12:34:56"), str)


class TestMacVendorProperties:
    @settings(max_examples=150, deadline=None)
    @given(st.text(max_size=40))
    def test_never_raises_returns_str(self, s):
        result = get_vendor_from_mac(s)
        assert isinstance(result, str)

    @settings(max_examples=100, deadline=None)
    @given(st.lists(st.integers(min_value=0, max_value=255), min_size=6, max_size=6))
    def test_separator_insensitivity(self, octets):
        """The same 6 bytes in different textual formats resolve identically."""
        hexes = [f"{b:02x}" for b in octets]
        colon = ":".join(hexes)
        hyphen = "-".join(hexes)
        nosep = "".join(hexes)
        dotted = f"{hexes[0]}{hexes[1]}.{hexes[2]}{hexes[3]}.{hexes[4]}{hexes[5]}"
        vendors = {
            get_vendor_from_mac(colon),
            get_vendor_from_mac(hyphen),
            get_vendor_from_mac(nosep),
            get_vendor_from_mac(dotted),
        }
        # All four formats must map to a single vendor answer.
        assert len(vendors) == 1
