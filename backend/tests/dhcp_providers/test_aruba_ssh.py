"""Tests for the Aruba Instant / ArubaOS SSH DHCP provider.

Parser + factory-registration coverage. The paramiko SSH path itself is
exercised in a monkeypatched happy-path test; deep SSH mocking is
already covered by the mikrotik_ssh test suite so this file focuses on
the parser branches specific to Aruba's ``show ip dhcp-binding`` output.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from netmapper.dhcp_providers.aruba_ssh import (
    ArubaSshProvider,
    _normalize_mac,
    _parse_lease_time,
    _parse_show_ip_dhcp_binding,
)
from netmapper.dhcp_providers.base import ProviderError
from netmapper.dhcp_providers.factory import DhcpProviderFactory

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

_SAMPLE_OUTPUT = """\
IP address        Client Info            Lease Expiration           Type       VLAN
10.0.20.15        aa:bb:cc:dd:ee:ff      Wed May 27 18:22:35 2026   automatic  20
10.0.20.16        11:22:33:44:55:66      Wed May 27 19:00:00        automatic  30
10.0.30.99        Aa-Bb-Cc-Dd-Ee-00      -                          manual     10
Malformed row without an IP or MAC that should just be ignored.
"""


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


class TestParseShowIpDhcpBinding:
    def test_returns_row_per_valid_line(self):
        leases = _parse_show_ip_dhcp_binding(_SAMPLE_OUTPUT)
        assert len(leases) == 3

    def test_ip_and_mac_are_normalised(self):
        leases = _parse_show_ip_dhcp_binding(_SAMPLE_OUTPUT)
        assert leases[0]["ip_address"] == "10.0.20.15"
        assert leases[0]["mac_address"] == "aa:bb:cc:dd:ee:ff"
        # Dashes -> colons + lowercase.
        assert leases[2]["mac_address"] == "aa:bb:cc:dd:ee:00"

    def test_vlan_is_captured_when_present(self):
        leases = _parse_show_ip_dhcp_binding(_SAMPLE_OUTPUT)
        assert leases[0]["subnet_id"] == 20
        assert leases[1]["subnet_id"] == 30
        assert leases[2]["subnet_id"] == 10

    def test_expiration_is_parsed_with_year(self):
        leases = _parse_show_ip_dhcp_binding(_SAMPLE_OUTPUT)
        assert leases[0]["expires_at"] is not None
        assert leases[0]["expires_at"].year == 2026

    def test_expiration_without_year_defaults_to_current_year(self):
        leases = _parse_show_ip_dhcp_binding(_SAMPLE_OUTPUT)
        assert leases[1]["expires_at"] is not None
        # No year in the source line -> parser fills in the current year.
        from datetime import datetime, timezone

        assert leases[1]["expires_at"].year == datetime.now(timezone.utc).year

    def test_expiration_absent_returns_none(self):
        leases = _parse_show_ip_dhcp_binding(_SAMPLE_OUTPUT)
        assert leases[2]["expires_at"] is None

    def test_state_is_active_by_default(self):
        leases = _parse_show_ip_dhcp_binding(_SAMPLE_OUTPUT)
        assert all(lease["state"] == "active" for lease in leases)

    def test_source_field_stamped(self):
        leases = _parse_show_ip_dhcp_binding(_SAMPLE_OUTPUT)
        assert all(lease["source"] == "aruba_ssh" for lease in leases)

    def test_empty_input_returns_empty_list(self):
        assert _parse_show_ip_dhcp_binding("") == []

    def test_malformed_rows_dropped_silently(self):
        # Only header + malformed lines - nothing parseable.
        text = (
            "IP address        Client Info            Lease Expiration\n"
            "-----------------------------------------------------\n"
            "no-ip-here                aa:bb:cc:dd:ee:ff       -\n"
        )
        assert _parse_show_ip_dhcp_binding(text) == []


class TestHelpers:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff"),
            ("AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff"),
            ("00:11:22:33:44:55", "00:11:22:33:44:55"),
        ],
    )
    def test_normalize_mac(self, raw, expected):
        assert _normalize_mac(raw) == expected

    def test_parse_lease_time_none_on_empty(self):
        assert _parse_lease_time("") is None

    def test_parse_lease_time_none_on_unparseable(self):
        assert _parse_lease_time("not a date") is None


# ---------------------------------------------------------------------------
# Provider surface
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
class TestArubaSshProviderSurface:
    def _make_source(self, **overrides):
        src = MagicMock()
        src.hostname = overrides.get("hostname", "aruba.example")
        src.port = overrides.get("port", 22)
        src.username = overrides.get("username", "admin")
        src.password_enc = overrides.get("password_enc", "secret")
        src.extra_json = overrides.get("extra_json", None)
        return src

    async def test_missing_creds_raises_provider_error(self):
        provider = ArubaSshProvider()
        with pytest.raises(ProviderError):
            await provider.fetch_leases(self._make_source(hostname=""))
        with pytest.raises(ProviderError):
            await provider.fetch_leases(self._make_source(username=""))
        with pytest.raises(ProviderError):
            await provider.fetch_leases(self._make_source(password_enc=""))

    async def test_happy_path_returns_parsed_leases(self):
        provider = ArubaSshProvider()

        with patch("paramiko.SSHClient") as MockClient:
            client = MockClient.return_value
            client.set_missing_host_key_policy = MagicMock()
            client.connect = MagicMock()

            stdout = MagicMock()
            stdout.channel.recv_exit_status.return_value = 0
            stdout.read.return_value = _SAMPLE_OUTPUT.encode()
            stderr = MagicMock()
            stderr.read.return_value = b""
            client.exec_command.return_value = (MagicMock(), stdout, stderr)

            leases = await provider.fetch_leases(self._make_source())

        assert len(leases) == 3
        assert leases[0]["source"] == "aruba_ssh"

    async def test_test_connection_reports_lease_count(self):
        provider = ArubaSshProvider()

        with patch("paramiko.SSHClient") as MockClient:
            client = MockClient.return_value
            stdout = MagicMock()
            stdout.channel.recv_exit_status.return_value = 0
            stdout.read.return_value = _SAMPLE_OUTPUT.encode()
            stderr = MagicMock()
            stderr.read.return_value = b""
            client.exec_command.return_value = (MagicMock(), stdout, stderr)

            result = await provider.test_connection(self._make_source())

        assert result["ok"] is True
        assert "3 lease" in result["detail"]

    async def test_test_connection_reports_failure_reason(self):
        provider = ArubaSshProvider()

        with patch("paramiko.SSHClient") as MockClient:
            client = MockClient.return_value
            client.connect.side_effect = Exception("connection refused")

            result = await provider.test_connection(self._make_source())

        assert result["ok"] is False
        assert "connection refused" in result["detail"]


class TestFactoryRegistration:
    def test_aruba_ssh_is_registered(self):
        assert "aruba_ssh" in DhcpProviderFactory.known_kinds()

    def test_factory_create_returns_aruba_provider(self):
        provider = DhcpProviderFactory.create("aruba_ssh")
        assert isinstance(provider, ArubaSshProvider)
