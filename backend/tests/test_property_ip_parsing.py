"""tests/test_property_ip_parsing.py - Hypothesis property tests for IP parsing.

Properties tested:
  1. Round-trip: str -> ipaddress.ip_address -> str returns the original (canonical form).
  2. Every valid IPv4 address that scanners might produce round-trips unchanged.
  3. ARP parse output: every ip_address field from _parse_arp_table is a valid
     dotted-decimal IPv4 string.
  4. Invalid inputs: functions that accept IP strings degrade gracefully (no crash).
  5. Canonical form: str(ip_address(x)).count('.') == 3 for all valid IPv4.

Uses hypothesis.strategies.ip_addresses(v=4) + from_regex for IPv4 generation.
"""

from __future__ import annotations

import ipaddress
import sys
import os

import pytest

_BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

from hypothesis import given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

# ---------------------------------------------------------------------------
# Strategy helpers
# ---------------------------------------------------------------------------

# Generate valid IPv4 addresses as strings via hypothesis built-in strategy
ipv4_strategy = st.ip_addresses(v=4).map(str)

# Also generate via integers (avoids leading-zero pitfalls in regex) for a
# different distribution to complement the ip_addresses(v=4) strategy.
# Build a valid IPv4 string from four 0-255 integers - no leading zeros.
ipv4_regex_strategy = st.builds(
    lambda a, b, c, d: f"{a}.{b}.{c}.{d}",
    st.integers(0, 255),
    st.integers(0, 255),
    st.integers(0, 255),
    st.integers(0, 255),
)


# ---------------------------------------------------------------------------
# Property 1: Round-trip str -> ipaddress.ip_address -> str
# ---------------------------------------------------------------------------


@given(ipv4_strategy)
@settings(max_examples=500)
def test_ipv4_string_round_trips(ip_str: str):
    """str(ip_address(ip_str)) == ip_str for any valid IPv4 string from hypothesis."""
    parsed = ipaddress.ip_address(ip_str)
    result = str(parsed)
    assert (
        result == ip_str
    ), f"Round-trip failed: original={ip_str!r}, parsed+str={result!r}"


@given(ipv4_regex_strategy)
@settings(max_examples=300)
def test_ipv4_regex_round_trips(ip_str: str):
    """Valid IPv4 from regex strategy also round-trips through ipaddress."""
    parsed = ipaddress.ip_address(ip_str)
    result = str(parsed)
    assert (
        result == ip_str
    ), f"Round-trip failed: original={ip_str!r}, parsed+str={result!r}"


# ---------------------------------------------------------------------------
# Property 2: Canonical IPv4 form always has exactly 3 dots
# ---------------------------------------------------------------------------


@given(ipv4_strategy)
@settings(max_examples=500)
def test_ipv4_always_has_three_dots(ip_str: str):
    """Every str(IPv4Address) has exactly 3 dots."""
    parsed = ipaddress.ip_address(ip_str)
    result = str(parsed)
    assert result.count(".") == 3, f"Expected 3 dots in {result!r} for input {ip_str!r}"


@given(ipv4_strategy)
@settings(max_examples=500)
def test_ipv4_has_four_octets(ip_str: str):
    """Every valid IPv4 string splits into exactly 4 octet parts."""
    parsed = ipaddress.ip_address(ip_str)
    result = str(parsed)
    parts = result.split(".")
    assert len(parts) == 4, f"Expected 4 parts in {result!r}"
    for p in parts:
        assert p.isdigit(), f"Octet {p!r} is not all digits in {result!r}"
        assert 0 <= int(p) <= 255, f"Octet {p!r} out of range in {result!r}"


# ---------------------------------------------------------------------------
# Property 3: ARP parse output from CiscoIOS scanner has valid IPv4 strings
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "arp_output",
    [
        # Standard Cisco ARP output lines
        (
            "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n"
            "Internet  192.168.1.1            73   0011.2233.4455  ARPA   Vlan1\n"
            "Internet  10.0.0.254              0   aabb.ccdd.eeff  ARPA   Vlan1\n"
            "Internet  172.16.100.50           5   1122.3344.5566  ARPA   Vlan10\n"
        ),
        # Edge: empty output
        "",
        # Edge: header only
        "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n",
        # Edge: multiline with some invalid lines
        (
            "Internet  10.10.10.1             10   0000.1111.2222  ARPA   Vlan5\n"
            "some garbage line here\n"
            "Internet  192.168.100.200         2   aaaa.bbbb.cccc  ARPA   Vlan100\n"
        ),
    ],
)
def test_cisco_arp_parse_ip_fields_are_valid(arp_output: str):
    """Every ip_address in CiscoIOSScanner._parse_arp_table output is a valid IPv4."""
    from netmapper.scanners.cisco_ios import CiscoIOSScanner

    scanner = CiscoIOSScanner("127.0.0.1", "u", "p")
    entries = scanner._parse_arp_table(arp_output)

    for entry in entries:
        ip = entry.get("ip_address", "")
        assert ip, f"Empty ip_address in ARP entry: {entry}"
        try:
            addr = ipaddress.ip_address(ip)
            assert (
                addr.version == 4
            ), f"Expected IPv4, got version {addr.version} for {ip!r}"
        except ValueError:
            pytest.fail(f"Invalid IPv4 address in ARP output: {ip!r}, entry={entry}")


# ---------------------------------------------------------------------------
# Property 4: HP Comware ARP parse yields valid IPv4 strings
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "arp_output",
    [
        (
            "IP Address      MAC Address     VLAN ID  Interface          Aging\n"
            "192.168.1.10    0011-2233-4455  1        Vlan-interface1    20\n"
            "10.20.30.40     aabb-ccdd-eeff  2        Vlan-interface2    15\n"
        ),
        "",
        "garbage line\nanother garbage\n",
    ],
)
def test_hp_comware_arp_parse_ip_fields_are_valid(arp_output: str):
    """Every ip_address in HPComwareScanner._parse_arp_table output is a valid IPv4."""
    from netmapper.scanners.hp_comware import HPComwareScanner

    scanner = HPComwareScanner("127.0.0.1", "u", "p")
    entries = scanner._parse_arp_table(arp_output)

    for entry in entries:
        ip = entry.get("ip_address", "")
        if ip:
            try:
                addr = ipaddress.ip_address(ip)
                assert addr.version == 4
            except ValueError:
                pytest.fail(f"Invalid IPv4 in HP Comware ARP output: {ip!r}")


# ---------------------------------------------------------------------------
# Property 5: ipaddress.ip_address never raises on valid hypothesis inputs
# ---------------------------------------------------------------------------


@given(ipv4_strategy)
@settings(max_examples=300)
def test_valid_ipv4_never_raises(ip_str: str):
    """ipaddress.ip_address(x) never raises on hypothesis-generated valid IPv4."""
    try:
        ipaddress.ip_address(ip_str)
    except Exception as exc:  # pragma: no cover
        pytest.fail(f"ip_address({ip_str!r}) raised {type(exc).__name__}: {exc}")


# ---------------------------------------------------------------------------
# Property 6: Invalid IP strings gracefully handled (no crash in parse functions)
# ---------------------------------------------------------------------------


@given(st.text(max_size=30))
@settings(max_examples=300)
def test_cisco_arp_parse_never_raises_on_garbage(garbage_line: str):
    """CiscoIOS _parse_arp_table never raises even on garbage input strings."""
    from netmapper.scanners.cisco_ios import CiscoIOSScanner

    scanner = CiscoIOSScanner("127.0.0.1", "u", "p")
    try:
        entries = scanner._parse_arp_table(garbage_line)
    except Exception as exc:  # pragma: no cover
        pytest.fail(
            f"_parse_arp_table raised {type(exc).__name__}: {exc} "
            f"on input {garbage_line!r}"
        )
    # Result should be a list (possibly empty)
    assert isinstance(
        entries, list
    ), f"Expected list, got {type(entries)} for input {garbage_line!r}"


# ---------------------------------------------------------------------------
# Table-driven: known valid and invalid IPv4 addresses
# ---------------------------------------------------------------------------


class TestIPv4TableDriven:
    """Concrete table-driven regression cases for IPv4 string handling."""

    _VALID_IPV4 = [
        "0.0.0.0",
        "1.2.3.4",
        "10.0.0.1",
        "127.0.0.1",
        "192.168.1.100",
        "172.16.0.1",
        "255.255.255.255",
        "10.255.255.254",
        "100.64.0.1",
    ]

    # Strings that are NOT valid IPv4 addresses. Note: "::1" is a valid IPv6
    # address so it does not raise; the list below contains strings that are
    # invalid for BOTH ip_address() and ip_network() entirely.
    _INVALID_FOR_IPv4 = [
        "",
        "not-an-ip",
        "256.1.1.1",
        "1.2.3",
        "1.2.3.4.5",
        "192.168.1.",
        "192.168..1",
    ]

    def test_valid_ips_round_trip(self):
        for ip_str in self._VALID_IPV4:
            parsed = ipaddress.ip_address(ip_str)
            assert (
                str(parsed) == ip_str
            ), f"Round-trip failed for {ip_str!r}: got {str(parsed)!r}"

    def test_invalid_ipv4_strings_raise_value_error(self):
        """Strings that are not valid IPv4 (and not valid IPv6) raise ValueError."""
        for ip_str in self._INVALID_FOR_IPv4:
            with pytest.raises(ValueError):
                ipaddress.ip_address(ip_str)

    def test_ipv6_is_not_ipv4(self):
        """IPv6 addresses parse as IPv6, not IPv4."""
        ipv6_addrs = ["::1", "::ffff:192.0.2.1", "2001:db8::1"]
        for addr_str in ipv6_addrs:
            parsed = ipaddress.ip_address(addr_str)
            assert parsed.version == 6, f"Expected IPv6 version for {addr_str!r}"
