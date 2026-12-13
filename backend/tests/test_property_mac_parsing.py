"""tests/test_property_mac_parsing.py - Hypothesis property tests for MAC parsing.

Properties tested:
  1. Idempotence: normalize_mac(normalize_mac(x)) == normalize_mac(x) for any input.
  2. Canonical form: any 12 hex chars (with any separator pattern) yields the 17-char
     aa:bb:cc:dd:ee:ff lowercase-colon format.
  3. Round-trip stability: the output is always either empty string (invalid) or exactly
     17 chars with 5 colons and lowercase hex.
  4. Separator-agnostic: colon, dash, dot, or no separator all produce the same result
     for the same underlying 12 hex chars.

Uses hypothesis.strategies to fuzz beyond a fixed table.
"""

from __future__ import annotations

import sys
import os

import pytest

# ---------------------------------------------------------------------------
# Add backend/ to sys.path so scanner imports resolve without a package install.
# ---------------------------------------------------------------------------
_BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

from hypothesis import given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from netmapper.scanners.base_scanner import BaseScanner  # noqa: E402

# ---------------------------------------------------------------------------
# Create a minimal concrete scanner for calling normalize_mac via an instance.
# BaseScanner is abstract; we need a concrete subclass or can call the method
# via any real subclass since normalize_mac lives on BaseScanner.
# ---------------------------------------------------------------------------


class _ConcreteScanner(BaseScanner):
    """Minimal concrete subclass of BaseScanner for testing normalize_mac."""

    def connect(self) -> bool:  # pragma: no cover
        return False

    def disconnect(self) -> None:  # pragma: no cover
        pass

    def get_mac_address_table(self):  # pragma: no cover
        return []

    def get_arp_table(self):  # pragma: no cover
        return []


_scanner = _ConcreteScanner("127.0.0.1", "user", "pass")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

HEX_CHARS = "0123456789abcdefABCDEF"


def _is_canonical(result: str) -> bool:
    """Return True if result looks like aa:bb:cc:dd:ee:ff."""
    if len(result) != 17:
        return False
    if result.count(":") != 5:
        return False
    if result != result.lower():
        return False
    parts = result.split(":")
    if len(parts) != 6:
        return False
    return all(len(p) == 2 and all(c in "0123456789abcdef" for c in p) for p in parts)


# ---------------------------------------------------------------------------
# Strategy: 12 hex chars (no separator) -- generates "pure" MAC digits
# ---------------------------------------------------------------------------
hex12 = st.from_regex(r"^[0-9a-fA-F]{12}$", fullmatch=True)


# ---------------------------------------------------------------------------
# Property 1: Idempotence
# ---------------------------------------------------------------------------


@given(hex12)
@settings(max_examples=500)
def test_normalize_mac_idempotent_no_separator(raw: str):
    """normalize_mac(normalize_mac(x)) == normalize_mac(x) for 12 bare hex chars."""
    first = _scanner.normalize_mac(raw)
    second = _scanner.normalize_mac(first)
    assert first == second, (
        f"Idempotence failed: normalize_mac({raw!r}) = {first!r}, "
        f"then normalize_mac({first!r}) = {second!r}"
    )


@given(hex12)
@settings(max_examples=200)
def test_normalize_mac_idempotent_colon_separated(raw: str):
    """Colon-separated input is still idempotent."""
    colon_form = ":".join(raw[i : i + 2] for i in range(0, 12, 2))
    first = _scanner.normalize_mac(colon_form)
    second = _scanner.normalize_mac(first)
    assert first == second


@given(hex12)
@settings(max_examples=200)
def test_normalize_mac_idempotent_dash_separated(raw: str):
    """Dash-separated input is still idempotent."""
    dash_form = "-".join(raw[i : i + 2] for i in range(0, 12, 2))
    first = _scanner.normalize_mac(dash_form)
    second = _scanner.normalize_mac(first)
    assert first == second


@given(hex12)
@settings(max_examples=200)
def test_normalize_mac_idempotent_dot_separated(raw: str):
    """Cisco dot-notation (xxxx.xxxx.xxxx) is still idempotent."""
    dot_form = ".".join(raw[i : i + 4] for i in range(0, 12, 4))
    first = _scanner.normalize_mac(dot_form)
    second = _scanner.normalize_mac(first)
    assert first == second


# ---------------------------------------------------------------------------
# Property 2: Canonical form for valid 12-hex-char inputs
# ---------------------------------------------------------------------------


@given(hex12)
@settings(max_examples=500)
def test_normalize_mac_canonical_form(raw: str):
    """12 bare hex chars always produce the canonical aa:bb:cc:dd:ee:ff form."""
    result = _scanner.normalize_mac(raw)
    assert _is_canonical(
        result
    ), f"normalize_mac({raw!r}) = {result!r} is not canonical aa:bb:cc:dd:ee:ff"


@given(hex12)
@settings(max_examples=300)
def test_normalize_mac_colon_input_canonical(raw: str):
    """Colon-separated hex always produces canonical form."""
    colon_form = ":".join(raw[i : i + 2] for i in range(0, 12, 2))
    result = _scanner.normalize_mac(colon_form)
    assert _is_canonical(
        result
    ), f"normalize_mac({colon_form!r}) = {result!r} is not canonical"


@given(hex12)
@settings(max_examples=300)
def test_normalize_mac_dash_input_canonical(raw: str):
    """Dash-separated hex always produces canonical form."""
    dash_form = "-".join(raw[i : i + 2] for i in range(0, 12, 2))
    result = _scanner.normalize_mac(dash_form)
    assert _is_canonical(
        result
    ), f"normalize_mac({dash_form!r}) = {result!r} is not canonical"


# ---------------------------------------------------------------------------
# Property 3: Separator-agnostic (same underlying bits, different separators)
# ---------------------------------------------------------------------------


@given(hex12)
@settings(max_examples=500)
def test_normalize_mac_separator_agnostic(raw: str):
    """All separator styles of the same 12 hex chars produce the same result."""
    raw_lower = raw.lower()
    no_sep = _scanner.normalize_mac(raw_lower)
    colon = _scanner.normalize_mac(
        ":".join(raw_lower[i : i + 2] for i in range(0, 12, 2))
    )
    dash = _scanner.normalize_mac(
        "-".join(raw_lower[i : i + 2] for i in range(0, 12, 2))
    )
    dot = _scanner.normalize_mac(
        ".".join(raw_lower[i : i + 4] for i in range(0, 12, 4))
    )

    assert no_sep == colon == dash, (
        f"Separator mismatch for {raw!r}: "
        f"no_sep={no_sep!r}, colon={colon!r}, dash={dash!r}"
    )
    # Dot-notation AAAA.BBBB.CCCC uses 4-char groups; after stripping '.'
    # we get the same 12 hex chars, so normalize_mac should also agree.
    assert (
        no_sep == dot
    ), f"Dot-notation mismatch for {raw!r}: no_sep={no_sep!r}, dot={dot!r}"


# ---------------------------------------------------------------------------
# Property 4: Invalid inputs return empty string (never raise)
# ---------------------------------------------------------------------------


@given(st.text(max_size=50))
@settings(max_examples=500)
def test_normalize_mac_never_raises(garbage: str):
    """normalize_mac never raises on arbitrary string input - returns '' or valid MAC."""
    try:
        result = _scanner.normalize_mac(garbage)
    except Exception as exc:  # pragma: no cover
        pytest.fail(f"normalize_mac({garbage!r}) raised {type(exc).__name__}: {exc}")
    # Result is either empty string (invalid input) or a canonical MAC
    assert result == "" or _is_canonical(
        result
    ), f"normalize_mac({garbage!r}) = {result!r} is neither '' nor canonical"


# ---------------------------------------------------------------------------
# Property 5: Case-insensitivity (upper == lower == mixed for same digits)
# ---------------------------------------------------------------------------


@given(hex12)
@settings(max_examples=300)
def test_normalize_mac_case_insensitive(raw: str):
    """Upper, lower, and mixed-case variants of the same MAC normalize identically."""
    result_upper = _scanner.normalize_mac(raw.upper())
    result_lower = _scanner.normalize_mac(raw.lower())
    # Mixed: alternate chars between upper and lower
    mixed = "".join(c.upper() if i % 2 == 0 else c.lower() for i, c in enumerate(raw))
    result_mixed = _scanner.normalize_mac(mixed)

    assert (
        result_upper == result_lower
    ), f"Case insensitivity fail: upper={result_upper!r}, lower={result_lower!r}"
    assert (
        result_upper == result_mixed
    ), f"Case insensitivity fail: upper={result_upper!r}, mixed={result_mixed!r}"


# ---------------------------------------------------------------------------
# Table-driven regression cases (complement hypothesis with known format examples)
# ---------------------------------------------------------------------------


class TestMacParsingTableDriven:
    """Concrete regression table for known MAC formats and edge cases."""

    _VALID = [
        # (input, expected_output)
        ("aabbccddeeff", "aa:bb:cc:dd:ee:ff"),
        ("AABBCCDDEEFF", "aa:bb:cc:dd:ee:ff"),
        ("aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff"),
        ("AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff"),
        ("aa-bb-cc-dd-ee-ff", "aa:bb:cc:dd:ee:ff"),
        ("AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff"),
        ("aabb.ccdd.eeff", "aa:bb:cc:dd:ee:ff"),
        ("AABB.CCDD.EEFF", "aa:bb:cc:dd:ee:ff"),
        ("0011.2233.4455", "00:11:22:33:44:55"),
        ("ff:ff:ff:ff:ff:ff", "ff:ff:ff:ff:ff:ff"),
        ("00:00:00:00:00:00", "00:00:00:00:00:00"),
        ("01:23:45:67:89:ab", "01:23:45:67:89:ab"),
    ]

    _INVALID = [
        "",
        "not-a-mac",
        "GG:HH:II:JJ:KK:LL",  # invalid hex chars
        "aa:bb:cc:dd:ee",  # too short (5 octets only)
        "aa:bb:cc:dd:ee:ff:00",  # too long (7 octets)
        "gg:hh:ii:jj:kk:ll",  # invalid hex chars
    ]

    def test_valid_macs_normalize_correctly(self):
        for mac_in, expected in self._VALID:
            result = _scanner.normalize_mac(mac_in)
            assert (
                result == expected
            ), f"normalize_mac({mac_in!r}) = {result!r}, expected {expected!r}"

    def test_invalid_macs_return_empty_string(self):
        for mac_in in self._INVALID:
            result = _scanner.normalize_mac(mac_in)
            assert result == "", f"normalize_mac({mac_in!r}) = {result!r}, expected ''"
