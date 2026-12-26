"""The mock lab MAC pool must use real OUIs of acceptable vendors.

Mock device vendors show up in screenshots and demos, so the pool must not
name vendors from the banned-origin list, and every prefix must resolve to a
vendor through the bundled IEEE OUI database.

The rule covers demo data only. NETMapper is a discovery tool, and real
networks contain devices from every vendor, so the real OUI lookup must keep
naming them. TestRealLookupIsNotFiltered guards that.

The full IEEE table (oui.txt) is not in git: the app downloads it after
startup. These tests load a committed subset of real IEEE lines instead, so
they pass on a fresh checkout with no network.
"""

import shutil
from pathlib import Path

import pytest

from netmapper import oui_lookup
from netmapper.oui_lookup import get_vendor_from_mac
from netmapper.scanners.mock_scanner import _HOSTNAME_POOL, _REAL_OUI_POOL

_OUI_SUBSET = Path(__file__).parent / "fixtures" / "oui" / "oui-subset.txt"


@pytest.fixture(autouse=True)
def _oui_subset_table(monkeypatch, tmp_path):
    shutil.copyfile(_OUI_SUBSET, tmp_path / "oui.txt")
    monkeypatch.setattr(oui_lookup, "OUI_CACHE_DIR", tmp_path)
    monkeypatch.setattr(oui_lookup, "OUI_BUNDLED_DIR", tmp_path / "no-bundle")
    monkeypatch.setattr(oui_lookup, "_tables", {})
    monkeypatch.setattr(oui_lookup, "_cache_loaded", False)


_BANNED_VENDOR_WORDS = (
    "hikvision",
    "yealink",
    "huawei",
    "zte",
    "dahua",
    "tp-link",
    "lenovo",
    "lexmark",
)


@pytest.mark.unit
class TestMockOuiPool:
    def test_every_prefix_resolves_to_a_vendor(self):
        for prefix in _REAL_OUI_POOL:
            vendor = get_vendor_from_mac(prefix + ":12:34:56")
            assert vendor != "Unknown", prefix

    def test_no_banned_vendor_in_pool(self):
        for prefix in _REAL_OUI_POOL:
            vendor = get_vendor_from_mac(prefix + ":12:34:56").lower()
            assert not any(w in vendor for w in _BANNED_VENDOR_WORDS), (prefix, vendor)

    def test_no_banned_vendor_in_hostnames(self):
        for templates in _HOSTNAME_POOL.values():
            for template in templates:
                assert not any(w in template for w in _BANNED_VENDOR_WORDS), template

    def test_replacement_vendors(self):
        assert "Avaya" in get_vendor_from_mac("00:1b:4f:00:00:01")
        assert "Axis" in get_vendor_from_mac("b8:a4:4f:00:00:01")
        assert "Bosch" in get_vendor_from_mac("00:04:63:00:00:01")
        assert "Microsoft" in get_vendor_from_mac("70:f8:ae:00:00:01")
        assert "Microsoft" in get_vendor_from_mac("20:16:42:00:00:01")
        assert "RICOH" in get_vendor_from_mac("00:26:73:00:00:01")

    def test_hostname_pool_keys_are_in_oui_pool(self):
        assert set(_HOSTNAME_POOL) <= set(_REAL_OUI_POOL)


@pytest.mark.unit
class TestRealLookupIsNotFiltered:
    @pytest.mark.parametrize(
        "mac, word",
        [
            ("0c:75:d2:00:00:01", "hikvision"),
            ("e0:06:30:00:00:01", "huawei"),
            ("50:16:f4:00:00:01", "lenovo"),
        ],
    )
    def test_lookup_names_vendors_left_out_of_the_mock_pool(self, mac, word):
        assert word in get_vendor_from_mac(mac).lower()
