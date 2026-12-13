"""tests/test_property_scanner_output.py - Hypothesis property tests for scanner parse methods.

These tests exercise the _parse_* methods of vendor scanners WITHOUT establishing
any live SSH connection. The target property is:

  For every vendor scanner that has a _parse_mac_table / _parse_arp_table /
  _parse_interface_status method, passing arbitrary string input never raises an
  unhandled exception, and always returns the expected container type (list or dict).

This is a "never-crash" / "resilient parser" property, which is important because
these methods parse SSH command output that can be arbitrarily malformed on real
hardware.

Live-SSH methods (connect, get_mac_address_table, etc.) are NOT tested here
because they require a real device.
"""

from __future__ import annotations

import sys
import os
from typing import List, Tuple

import pytest

_BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

from hypothesis import given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

# ---------------------------------------------------------------------------
# Build list of (scanner_class, method_name, return_container_type) triples.
# We discover parse methods automatically so new scanners are covered for free.
# ---------------------------------------------------------------------------


def _collect_parse_targets() -> List[Tuple[type, str, type]]:
    """Collect (cls, method_name, expected_return_type) for all scanner parse methods."""
    from netmapper.scanners.cisco_ios import CiscoIOSScanner
    from netmapper.scanners.cisco_nxos import CiscoNXOSScanner
    from netmapper.scanners.aruba_aoscx import ArubaAOSCXScanner
    from netmapper.scanners.aruba_aos import ArubaAOSScanner
    from netmapper.scanners.hp_comware import HPComwareScanner
    from netmapper.scanners.hp_procurve import HPProcurveScanner
    from netmapper.scanners.juniper_junos import JuniperJunosScanner
    from netmapper.scanners.dell_os10 import DellOS10Scanner
    from netmapper.scanners.extreme_exos import ExtremeEXOSScanner
    from netmapper.scanners.nokia_srl import NokiaSRLScanner
    from netmapper.scanners.sonic import SonicScanner

    scanner_classes = [
        CiscoIOSScanner,
        CiscoNXOSScanner,
        ArubaAOSCXScanner,
        ArubaAOSScanner,
        HPComwareScanner,
        HPProcurveScanner,
        JuniperJunosScanner,
        DellOS10Scanner,
        ExtremeEXOSScanner,
        NokiaSRLScanner,
        SonicScanner,
    ]

    targets: List[Tuple[type, str, type]] = []
    for cls in scanner_classes:
        for attr in dir(cls):
            if not attr.startswith("_parse_"):
                continue
            method = getattr(cls, attr)
            if not callable(method):
                continue
            # Determine expected return type from method name conventions:
            # _parse_mac_table / _parse_arp_table / _parse_lldp_* -> list
            # _parse_interface_status / _parse_interface_brief / _parse_interface_details_* -> dict
            # _parse_hostname / _parse_version -> other (skip)
            name_lower = attr.lower()
            if any(
                kw in name_lower
                for kw in (
                    "mac_table",
                    "arp_table",
                    "lldp",
                    "mac_table_alt",
                    "keyvalue",
                    "neighbors",
                )
            ):
                targets.append((cls, attr, list))
            elif any(
                kw in name_lower
                for kw in (
                    "interface_status",
                    "interface_brief",
                    "interface_details",
                    "interfaces_status",
                )
            ):
                targets.append((cls, attr, dict))
            # Excluded from parametrization:
            # - _parse_interface_descriptions -> Dict[str, str] (str values, not dicts)
            # - _parse_hostname -> str
            # - _parse_version / _parse_show_version -> tuple
            # - _parse_device_info -> tuple
    return targets


_PARSE_TARGETS = _collect_parse_targets()

# Build parametrize IDs
_PARSE_IDS = [f"{cls.__name__}.{method}" for cls, method, _ in _PARSE_TARGETS]


# ---------------------------------------------------------------------------
# Property: _parse_* never raises on arbitrary string input
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cls,method_name,expected_type", _PARSE_TARGETS, ids=_PARSE_IDS
)
@given(output=st.text(max_size=500))
@settings(max_examples=100)
def test_parse_method_never_raises(cls, method_name, expected_type, output: str):
    """_parse_* methods never raise on arbitrary string input.

    The return value must be the expected container type (list or dict).
    """
    # Instantiate scanner with dummy credentials (no SSH connection is opened).
    scanner = cls("127.0.0.1", "user", "pass")
    method = getattr(scanner, method_name)

    try:
        result = method(output)
    except Exception as exc:  # pragma: no cover
        pytest.fail(
            f"{cls.__name__}.{method_name}({output[:80]!r}...) raised "
            f"{type(exc).__name__}: {exc}"
        )

    assert isinstance(result, expected_type), (
        f"{cls.__name__}.{method_name} returned {type(result).__name__}, "
        f"expected {expected_type.__name__}"
    )


# ---------------------------------------------------------------------------
# Property: _parse_* returns empty container on empty input
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cls,method_name,expected_type", _PARSE_TARGETS, ids=_PARSE_IDS
)
def test_parse_method_empty_string_returns_empty_container(
    cls, method_name, expected_type
):
    """_parse_* methods return an empty container for empty string input."""
    scanner = cls("127.0.0.1", "user", "pass")
    method = getattr(scanner, method_name)

    try:
        result = method("")
    except Exception as exc:  # pragma: no cover
        pytest.fail(
            f"{cls.__name__}.{method_name}('') raised {type(exc).__name__}: {exc}"
        )

    assert isinstance(
        result, expected_type
    ), f"{cls.__name__}.{method_name}('') returned {type(result).__name__}"
    # Empty input should yield an empty container
    assert not result, f"{cls.__name__}.{method_name}('') returned non-empty {result!r}"


# ---------------------------------------------------------------------------
# Property: _parse_mac_table output entries always have mac_address key
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cls,method_name,expected_type",
    [(c, m, t) for c, m, t in _PARSE_TARGETS if "mac_table" in m and t is list],
    ids=[
        f"{c.__name__}.{m}"
        for c, m, t in _PARSE_TARGETS
        if "mac_table" in m and t is list
    ],
)
@given(output=st.text(max_size=1000))
@settings(max_examples=50)
def test_mac_table_entries_always_have_mac_address_key(
    cls, method_name, expected_type, output: str
):
    """Every entry returned by _parse_mac_table has a 'mac_address' key."""
    scanner = cls("127.0.0.1", "user", "pass")
    method = getattr(scanner, method_name)

    try:
        entries = method(output)
    except Exception as exc:  # pragma: no cover
        pytest.fail(f"{cls.__name__}.{method_name} raised: {exc}")

    for entry in entries:
        assert (
            "mac_address" in entry
        ), f"{cls.__name__}.{method_name}: entry missing 'mac_address': {entry!r}"
        mac = entry["mac_address"]
        # MAC address must be in canonical aa:bb:cc:dd:ee:ff form
        assert (
            mac.count(":") == 5 and len(mac) == 17
        ), f"{cls.__name__}.{method_name}: mac_address {mac!r} not in canonical form"


# ---------------------------------------------------------------------------
# Property: _parse_arp_table output entries always have ip_address + mac_address keys
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cls,method_name,expected_type",
    [(c, m, t) for c, m, t in _PARSE_TARGETS if "arp_table" in m and t is list],
    ids=[
        f"{c.__name__}.{m}"
        for c, m, t in _PARSE_TARGETS
        if "arp_table" in m and t is list
    ],
)
@given(output=st.text(max_size=1000))
@settings(max_examples=50)
def test_arp_table_entries_have_required_keys(
    cls, method_name, expected_type, output: str
):
    """Every non-empty entry from _parse_arp_table has both ip_address and mac_address."""
    scanner = cls("127.0.0.1", "user", "pass")
    method = getattr(scanner, method_name)

    try:
        entries = method(output)
    except Exception as exc:  # pragma: no cover
        pytest.fail(f"{cls.__name__}.{method_name} raised: {exc}")

    for entry in entries:
        assert (
            "ip_address" in entry
        ), f"{cls.__name__}.{method_name}: entry missing 'ip_address': {entry!r}"
        assert (
            "mac_address" in entry
        ), f"{cls.__name__}.{method_name}: entry missing 'mac_address': {entry!r}"


# ---------------------------------------------------------------------------
# Property: _parse_interface_* output dict values are always dicts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cls,method_name,expected_type",
    [(c, m, t) for c, m, t in _PARSE_TARGETS if t is dict],
    ids=[f"{c.__name__}.{m}" for c, m, t in _PARSE_TARGETS if t is dict],
)
@given(output=st.text(max_size=1000))
@settings(max_examples=50)
def test_interface_parse_values_are_dicts(cls, method_name, expected_type, output: str):
    """Every value in the dict returned by _parse_interface_* is itself a dict."""
    scanner = cls("127.0.0.1", "user", "pass")
    method = getattr(scanner, method_name)

    try:
        result = method(output)
    except Exception as exc:  # pragma: no cover
        pytest.fail(f"{cls.__name__}.{method_name} raised: {exc}")

    for key, value in result.items():
        assert isinstance(
            value, dict
        ), f"{cls.__name__}.{method_name}: value for key {key!r} is not a dict: {value!r}"


# ---------------------------------------------------------------------------
# Concrete regression: known good output -> known good parse result
# ---------------------------------------------------------------------------


class TestCiscoIOSParseRegression:
    """Regression table for CiscoIOSScanner._parse_mac_table and _parse_arp_table."""

    def test_parse_mac_table_known_good(self):
        from netmapper.scanners.cisco_ios import CiscoIOSScanner

        scanner = CiscoIOSScanner("127.0.0.1", "u", "p")
        output = (
            "Mac Address Table\n"
            "-------------------------------------------\n"
            "Vlan    Mac Address       Type        Ports\n"
            "----    -----------       --------    -----\n"
            "   1     0011.2233.4455    DYNAMIC     Gi1/0/1\n"
            "   1     aabb.ccdd.eeff    DYNAMIC     Gi1/0/2\n"
        )
        entries = scanner._parse_mac_table(output)
        assert len(entries) == 2
        macs = {e["mac_address"] for e in entries}
        assert "00:11:22:33:44:55" in macs
        assert "aa:bb:cc:dd:ee:ff" in macs

    def test_parse_arp_table_known_good(self):
        from netmapper.scanners.cisco_ios import CiscoIOSScanner

        scanner = CiscoIOSScanner("127.0.0.1", "u", "p")
        output = (
            "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n"
            "Internet  192.168.1.1            73   0011.2233.4455  ARPA   Vlan1\n"
            "Internet  192.168.1.10            0   aabb.ccdd.eeff  ARPA   Vlan1\n"
        )
        entries = scanner._parse_arp_table(output)
        assert len(entries) == 2
        ips = {e["ip_address"] for e in entries}
        assert "192.168.1.1" in ips
        assert "192.168.1.10" in ips


class TestHPComwareParseRegression:
    """Regression table for HPComwareScanner parse methods."""

    def test_parse_mac_table_known_good(self):
        from netmapper.scanners.hp_comware import HPComwareScanner

        scanner = HPComwareScanner("127.0.0.1", "u", "p")
        output = (
            "MAC Address      VLAN ID   State          Port/Nickname        Aging\n"
            "0011-2233-4455   1         Learned        GE1/0/1              Y\n"
            "aabb-ccdd-eeff   2         Learned        GE1/0/2              Y\n"
        )
        entries = scanner._parse_mac_table(output)
        assert len(entries) == 2
        macs = {e["mac_address"] for e in entries}
        assert "00:11:22:33:44:55" in macs
        assert "aa:bb:cc:dd:ee:ff" in macs

    def test_parse_mac_table_empty(self):
        from netmapper.scanners.hp_comware import HPComwareScanner

        scanner = HPComwareScanner("127.0.0.1", "u", "p")
        entries = scanner._parse_mac_table("")
        assert entries == []
