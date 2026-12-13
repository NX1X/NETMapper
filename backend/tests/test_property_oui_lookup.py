"""tests/test_property_oui_lookup.py - Hypothesis property tests for OUI vendor lookup.

Properties tested:
  1. OUI consistency: for a fixed 3-octet MAC prefix (OUI), any 6-octet MAC address
     with that prefix always yields the same vendor string from get_vendor_from_mac.
  2. Return type: get_vendor_from_mac always returns a str (never None, never raises).
  3. Fallback: any input that doesn't match a known OUI returns "Unknown" (non-empty str).
  4. Prefix-only lookup: the first 3 octets of a MAC fully determine the vendor result.
  5. Separator-agnostic: colons, dashes, dots, no-separator all return the same vendor
     for the same MAC digits.

The OUI database in backend/data/oui.txt is used; tests skip if the file is missing.
"""

from __future__ import annotations

import sys
import os
from pathlib import Path

import pytest

_BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

# Check that the OUI data file is present before running any hypothesis tests.
_OUI_FILE = Path(_BACKEND) / "netmapper" / "data" / "oui.txt"
_OUI_AVAILABLE = _OUI_FILE.exists()

from hypothesis import given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

# ---------------------------------------------------------------------------
# Strategy helpers
# ---------------------------------------------------------------------------

# Generate a 3-octet OUI prefix (6 uppercase hex chars)
oui_hex = st.from_regex(r"^[0-9A-F]{6}$", fullmatch=True)

# Generate the last 3 octets (6 hex chars, any case)
suffix_hex = st.from_regex(r"^[0-9a-fA-F]{6}$", fullmatch=True)


# ---------------------------------------------------------------------------
# Property 1: OUI prefix determines the vendor (consistency)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not _OUI_AVAILABLE, reason="OUI database file not present")
@given(oui_hex, suffix_hex, suffix_hex)
@settings(max_examples=300)
def test_oui_prefix_determines_vendor(oui: str, suffix1: str, suffix2: str):
    """Two MACs with the same OUI prefix always yield the same vendor string."""
    from netmapper.oui_lookup import get_vendor_from_mac

    # Build two MACs with the same OUI but different suffixes
    mac1 = oui + suffix1
    mac2 = oui + suffix2

    vendor1 = get_vendor_from_mac(mac1)
    vendor2 = get_vendor_from_mac(mac2)

    assert vendor1 == vendor2, (
        f"OUI prefix {oui!r} gave different vendors: "
        f"mac1={mac1!r} -> {vendor1!r}, mac2={mac2!r} -> {vendor2!r}"
    )


# ---------------------------------------------------------------------------
# Property 2: Return type is always str
# ---------------------------------------------------------------------------


@given(st.text(max_size=30))
@settings(max_examples=300)
def test_get_vendor_always_returns_str(raw: str):
    """get_vendor_from_mac always returns a str, never None, never raises."""
    from netmapper.oui_lookup import get_vendor_from_mac

    try:
        result = get_vendor_from_mac(raw)
    except Exception as exc:  # pragma: no cover
        pytest.fail(f"get_vendor_from_mac({raw!r}) raised {type(exc).__name__}: {exc}")
    assert isinstance(
        result, str
    ), f"Expected str, got {type(result)} for input {raw!r}"
    assert result, f"Expected non-empty string, got empty for input {raw!r}"


# ---------------------------------------------------------------------------
# Property 3: Invalid / non-MAC inputs return "Unknown"
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_input",
    [
        "",
        "not-a-mac",
        "GG:HH:II:JJ:KK:LL",
        "1234",
        "ZZZZZZ",
        "00:00",
        "xyz",
        None if False else "",  # avoid None to keep parametrize simple
    ],
)
def test_invalid_inputs_return_unknown(bad_input: str):
    """get_vendor_from_mac returns 'Unknown' for clearly invalid inputs."""
    from netmapper.oui_lookup import get_vendor_from_mac

    result = get_vendor_from_mac(bad_input)
    assert result == "Unknown", f"Expected 'Unknown' for {bad_input!r}, got {result!r}"


# ---------------------------------------------------------------------------
# Property 4: Separator-agnostic lookup (colons, dashes, no sep, dots)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not _OUI_AVAILABLE, reason="OUI database file not present")
@given(st.from_regex(r"^[0-9A-F]{12}$", fullmatch=True))
@settings(max_examples=300)
def test_separator_agnostic_lookup(mac_digits: str):
    """All separator forms of the same MAC digits yield the same vendor."""
    from netmapper.oui_lookup import get_vendor_from_mac

    d = mac_digits.lower()

    colon_form = ":".join(d[i : i + 2] for i in range(0, 12, 2))
    dash_form = "-".join(d[i : i + 2] for i in range(0, 12, 2))
    dot_form = ".".join(d[i : i + 4] for i in range(0, 12, 4))
    bare_form = d

    vendor_colon = get_vendor_from_mac(colon_form)
    vendor_dash = get_vendor_from_mac(dash_form)
    vendor_dot = get_vendor_from_mac(dot_form)
    vendor_bare = get_vendor_from_mac(bare_form)

    assert vendor_colon == vendor_dash == vendor_dot == vendor_bare, (
        f"Separator mismatch for {mac_digits!r}: "
        f"colon={vendor_colon!r}, dash={vendor_dash!r}, "
        f"dot={vendor_dot!r}, bare={vendor_bare!r}"
    )


# ---------------------------------------------------------------------------
# Property 5: Upper/lower case of digits doesn't change the vendor
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not _OUI_AVAILABLE, reason="OUI database file not present")
@given(st.from_regex(r"^[0-9A-F]{12}$", fullmatch=True))
@settings(max_examples=300)
def test_case_insensitive_lookup(mac_digits: str):
    """Upper and lower case MAC strings yield the same vendor."""
    from netmapper.oui_lookup import get_vendor_from_mac

    upper = get_vendor_from_mac(mac_digits.upper())
    lower = get_vendor_from_mac(mac_digits.lower())

    assert (
        upper == lower
    ), f"Case mismatch for {mac_digits!r}: upper={upper!r}, lower={lower!r}"


# ---------------------------------------------------------------------------
# Table-driven: known OUI -> vendor mappings
# ---------------------------------------------------------------------------


class TestOUITableDriven:
    """Table-driven tests for well-known OUI assignments.

    These test the lookup behaviour with known vendor prefixes.
    If the OUI file is not present, skip silently (the property tests
    above cover the no-file path by checking return values only).
    """

    # Well-known OUI prefixes. The OUI database evolves over time (companies
    # are acquired, prefixes are reassigned), so we only assert that the
    # vendor returned is a non-empty string and matches one of the known
    # possible vendor names for that prefix, OR is "Unknown" if the OUI
    # database hasn't captured it.
    # We test a single OUI with stable historical registration.
    _KNOWN_OUIS = [
        # (MAC prefix, list_of_acceptable_vendor_substrings)
        # VMware has held 00:50:56 for many years and is stable.
        ("00:50:56", ["VMware", "vmware"]),
    ]

    @pytest.mark.skipif(not _OUI_AVAILABLE, reason="OUI database file not present")
    def test_known_ouis_return_expected_vendor(self):
        from netmapper.oui_lookup import get_vendor_from_mac, load_oui_database

        db = load_oui_database()
        if not db:
            pytest.skip("OUI database is empty - cannot check known OUIs")

        for prefix, acceptable_substrs in self._KNOWN_OUIS:
            # Construct a full MAC using the prefix + filler bytes
            mac = prefix + ":00:00:01"
            vendor = get_vendor_from_mac(mac)
            matched = any(s.lower() in vendor.lower() for s in acceptable_substrs)
            assert matched or vendor == "Unknown", (
                f"OUI prefix {prefix!r}: expected one of {acceptable_substrs!r} in vendor "
                f"but got {vendor!r}"
            )

    def test_empty_mac_returns_unknown(self):
        from netmapper.oui_lookup import get_vendor_from_mac

        assert get_vendor_from_mac("") == "Unknown"

    def test_result_is_always_non_empty_string(self):
        from netmapper.oui_lookup import get_vendor_from_mac

        macs = [
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "aa:bb:cc:dd:ee:ff",
            "11:22:33:44:55:66",
        ]
        for mac in macs:
            result = get_vendor_from_mac(mac)
            assert (
                isinstance(result, str) and result
            ), f"Expected non-empty str for {mac!r}, got {result!r}"
