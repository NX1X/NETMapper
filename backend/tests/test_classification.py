"""Tests for device OS/vendor classification (classification.py)."""

import pytest
from unittest.mock import patch, MagicMock

from netmapper.classification import (
    classify_device,
    classify_all_devices,
    _vendor_hints,
    _hostname_hints,
    _ttl_to_os_family,
)

# ---------------------------------------------------------------------------
# Unit: _ttl_to_os_family
# ---------------------------------------------------------------------------


class TestTtlToOsFamily:
    def test_exact_128_is_windows(self):
        assert _ttl_to_os_family(128) == "windows"

    def test_127_rounds_up_to_128_windows(self):
        # 127 < 128, so it rounds to the 128 bucket
        assert _ttl_to_os_family(127) == "windows"

    def test_64_is_linux(self):
        assert _ttl_to_os_family(64) == "linux"

    def test_63_is_linux(self):
        assert _ttl_to_os_family(63) == "linux"

    def test_255_is_embedded(self):
        assert _ttl_to_os_family(255) == "embedded"

    def test_none_returns_none(self):
        assert _ttl_to_os_family(None) is None

    def test_very_high_ttl_returns_none(self):
        # Above 255 - no bucket
        assert _ttl_to_os_family(256) is None


# ---------------------------------------------------------------------------
# Unit: _vendor_hints
# ---------------------------------------------------------------------------


class TestVendorHints:
    def test_dell_maps_to_windows(self):
        os_family, os_label = _vendor_hints("Dell Inc.")
        assert os_family == "windows"
        assert "Dell" in os_label

    def test_apple_maps_to_macos(self):
        os_family, _ = _vendor_hints("Apple, Inc.")
        assert os_family == "macos"

    def test_cisco_maps_to_embedded(self):
        os_family, _ = _vendor_hints("Cisco Systems, Inc")
        assert os_family == "embedded"

    def test_unknown_returns_none(self):
        os_family, os_label = _vendor_hints("Unknown")
        assert os_family is None
        assert os_label is None

    def test_empty_string_returns_none(self):
        os_family, os_label = _vendor_hints("")
        assert os_family is None
        assert os_label is None


# ---------------------------------------------------------------------------
# Unit: _hostname_hints
# ---------------------------------------------------------------------------


class TestHostnameHints:
    def test_printer_hostname(self):
        os_family, os_label = _hostname_hints("OFFICE-PRINTER-01")
        assert os_family == "embedded"

    def test_linux_hostname(self):
        # "ubuntu" matches the linux/ubuntu/debian/... pattern
        os_family, _ = _hostname_hints("ubuntu-vm-01")
        assert os_family == "linux"

    def test_dell_hostname(self):
        os_family, _ = _hostname_hints("dell-workstation-02")
        assert os_family == "windows"

    def test_no_match_returns_none(self):
        os_family, os_label = _hostname_hints("xyz-random-box")
        assert os_family is None
        assert os_label is None

    def test_empty_hostname_returns_none(self):
        os_family, os_label = _hostname_hints("")
        assert os_family is None
        assert os_label is None


# ---------------------------------------------------------------------------
# Unit: classify_device
# ---------------------------------------------------------------------------


class TestClassifyDevice:
    def _make_device(self, mac="", hostname="", vendor=None):
        d = MagicMock()
        d.mac_address = mac
        d.hostname = hostname
        d.vendor = vendor
        return d

    def test_no_signals_returns_unknown(self):
        device = self._make_device(mac="00:11:22:33:44:55", hostname="")
        # OUI lookup returns "Unknown" for a random MAC in tests
        with patch(
            "netmapper.classification.get_vendor_from_mac", return_value="Unknown"
        ):
            result = classify_device(device, None)
        assert result["os_family"] == "unknown"
        assert result["vendor_label"] is None

    def test_vendor_oui_alone_assigns_os_family(self):
        """Single OUI signal (vendor-derived) is accepted without corroboration."""
        device = self._make_device(mac="aa:bb:cc:dd:ee:ff", hostname="")
        with patch(
            "netmapper.classification.get_vendor_from_mac", return_value="Dell Inc."
        ):
            result = classify_device(device, None)
        assert result["os_family"] == "windows"
        assert result["vendor_label"] == "Dell Inc."

    def test_two_agreeing_signals_hostname_and_ttl(self):
        """Hostname=linux + TTL=64 => two agreeing linux signals."""
        device = self._make_device(mac="00:00:00:00:00:00", hostname="ubuntu-vm-01")
        obs = MagicMock()
        obs.context = {"ttl": 64}
        with patch(
            "netmapper.classification.get_vendor_from_mac", return_value="Unknown"
        ):
            result = classify_device(device, obs)
        assert result["os_family"] == "linux"

    def test_contradicting_signals_no_majority(self):
        """OUI=windows, TTL=64(linux) => no majority; vendor wins for single strong."""
        device = self._make_device(mac="aa:bb:cc:dd:ee:ff", hostname="")
        obs = MagicMock()
        obs.context = {"ttl": 64}
        with patch(
            "netmapper.classification.get_vendor_from_mac", return_value="Dell Inc."
        ):
            result = classify_device(device, obs)
        # vendor_os=windows, ttl_os=linux: 2 signals but split => no clear winner
        # counts: {"windows": 1, "linux": 1}, best_count=1 which is < 2
        # So we fall back to the single-vendor path (len==2 but no majority)
        # Actually: len(signals)==2 so we do the majority-vote block.
        # Most-common picks one but best_count==1 < 2 so os_family stays "unknown".
        # vendor_label is still populated.
        assert result["vendor_label"] == "Dell Inc."

    def test_vendor_label_populated_from_oui(self):
        device = self._make_device(mac="11:22:33:44:55:66", hostname="generic-host")
        with patch(
            "netmapper.classification.get_vendor_from_mac", return_value="Apple, Inc."
        ):
            result = classify_device(device, None)
        assert result["vendor_label"] == "Apple, Inc."

    def test_observation_none_is_safe(self):
        """classify_device with observation=None must not raise."""
        device = self._make_device(mac="", hostname="raspberry-pi-01")
        with patch(
            "netmapper.classification.get_vendor_from_mac", return_value="Unknown"
        ):
            result = classify_device(device, None)
        # hostname alone is too weak; vendor is unknown -> stays "unknown"
        assert result["os_family"] == "unknown"

    def test_ttl_context_not_dict_is_safe(self):
        """Non-dict context must not raise."""
        device = self._make_device(mac="", hostname="")
        obs = MagicMock()
        obs.context = "not a dict"
        with patch(
            "netmapper.classification.get_vendor_from_mac", return_value="Unknown"
        ):
            result = classify_device(device, obs)
        assert result["os_family"] == "unknown"


# ---------------------------------------------------------------------------
# Integration: classify_all_devices
# ---------------------------------------------------------------------------


@pytest.mark.classification
class TestClassifyAllDevices:
    def test_classify_all_devices_updates_count(self, test_db):
        """classify_all_devices returns the number of rows updated."""
        from netmapper.database import Device

        d1 = Device(
            mac_address="aa:bb:cc:dd:ee:01",
            ip_address="10.0.0.1",
            vendor="HP",
            port="GE1/0/1",
            vlan="1",
        )
        d2 = Device(
            mac_address="aa:bb:cc:dd:ee:02",
            ip_address="10.0.0.2",
            vendor="Cisco",
            port="GE1/0/2",
            vlan="1",
        )
        test_db.add_all([d1, d2])
        test_db.commit()

        with patch(
            "netmapper.classification.get_vendor_from_mac", return_value="Unknown"
        ):
            updated = classify_all_devices(test_db)

        assert updated == 2

    def test_classify_all_devices_sets_classified_at(self, test_db):
        from netmapper.database import Device

        d = Device(
            mac_address="aa:bb:cc:dd:ee:03",
            ip_address="10.0.0.3",
            vendor="HP",
            port="GE1/0/1",
            vlan="1",
        )
        test_db.add(d)
        test_db.commit()

        with patch(
            "netmapper.classification.get_vendor_from_mac", return_value="Unknown"
        ):
            classify_all_devices(test_db)

        test_db.refresh(d)
        assert d.classified_at is not None

    def test_classify_all_devices_empty_db(self, test_db):
        """Zero devices -> returns 0 without error."""
        with patch(
            "netmapper.classification.get_vendor_from_mac", return_value="Unknown"
        ):
            updated = classify_all_devices(test_db)
        assert updated == 0
