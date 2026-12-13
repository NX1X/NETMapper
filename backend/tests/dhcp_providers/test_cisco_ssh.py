"""Tests for the Cisco IOS / NX-OS SSH DHCP provider.

Parser + factory-registration coverage. Cisco emits the client-id in
either the long "01xx.yyyy.yyyy.zz" form (IOS) or the dotted MAC form
(NX-OS); both branches are exercised.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from netmapper.dhcp_providers.cisco_ssh import (
    CiscoSshProvider,
    _mac_from_cid,
    _parse_lease_expiration,
    _parse_show_ip_dhcp_binding,
)
from netmapper.dhcp_providers.base import ProviderError
from netmapper.dhcp_providers.factory import DhcpProviderFactory

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

_SAMPLE_OUTPUT = """\
Bindings from all pools not associated with VRF:
IP address        Client-ID/                Lease expiration          Type       State      Interface
                  Hardware address/
                  User name
10.0.20.15        0100.5079.6675.8b         May 27 2026 06:22 PM      Automatic  Active     Vlan20
10.0.20.42        aabb.ccdd.eeff            Infinite                  Manual     Active     Vlan20
10.0.30.1         0100.1122.3344.55         Jun 03 2026 10:15 AM      Automatic  Active     Vlan30
"""

_EXPIRED_ROW_OUTPUT = """\
IP address        Client-ID/                Lease expiration      Type       State      Interface
10.0.20.99        0100.5079.6675.aa         May 01 2020 06:22 PM  Automatic  Expired    Vlan20
"""


# ---------------------------------------------------------------------------
# Client-ID parser
# ---------------------------------------------------------------------------


class TestMacFromCid:
    def test_long_client_id_extracts_mac(self):
        assert _mac_from_cid("0100.5079.6675.8b") == "00:50:79.66:75:8b".replace(
            ".", ":"
        )

    def test_dotted_mac_is_normalised(self):
        assert _mac_from_cid("aabb.ccdd.eeff") == "aa:bb:cc:dd:ee:ff"

    def test_unrecognised_input_returns_none(self):
        assert _mac_from_cid("not-a-mac") is None
        assert _mac_from_cid("") is None


# ---------------------------------------------------------------------------
# Lease-time parser
# ---------------------------------------------------------------------------


class TestParseLeaseExpiration:
    def test_infinite_returns_none(self):
        assert _parse_lease_expiration("Infinite") is None
        assert _parse_lease_expiration("infinite something") is None

    def test_empty_returns_none(self):
        assert _parse_lease_expiration("") is None

    def test_valid_datetime_is_parsed(self):
        dt = _parse_lease_expiration("May 27 2026 06:22 PM")
        assert dt is not None
        assert dt.year == 2026
        assert dt.month == 5
        assert dt.hour == 18
        assert dt.minute == 22

    def test_unrecognised_string_returns_none(self):
        assert _parse_lease_expiration("nonsense words") is None


# ---------------------------------------------------------------------------
# Table parser
# ---------------------------------------------------------------------------


class TestParseShowIpDhcpBinding:
    def test_returns_row_per_valid_line(self):
        leases = _parse_show_ip_dhcp_binding(_SAMPLE_OUTPUT)
        assert len(leases) == 3

    def test_source_field_stamped(self):
        leases = _parse_show_ip_dhcp_binding(_SAMPLE_OUTPUT)
        assert all(lease["source"] == "cisco_ssh" for lease in leases)

    def test_mac_extracted_from_long_client_id(self):
        leases = _parse_show_ip_dhcp_binding(_SAMPLE_OUTPUT)
        # Client type "01" + "00.5079.6675.8b" -> 00:50:79:66:75:8b
        assert leases[0]["mac_address"] == "00:50:79:66:75:8b"

    def test_mac_extracted_from_dotted_mac(self):
        leases = _parse_show_ip_dhcp_binding(_SAMPLE_OUTPUT)
        assert leases[1]["mac_address"] == "aa:bb:cc:dd:ee:ff"

    def test_infinite_lease_has_none_expiration(self):
        leases = _parse_show_ip_dhcp_binding(_SAMPLE_OUTPUT)
        assert leases[1]["expires_at"] is None

    def test_client_id_column_persisted(self):
        leases = _parse_show_ip_dhcp_binding(_SAMPLE_OUTPUT)
        assert leases[0]["client_id"] == "0100.5079.6675.8b"

    def test_expired_state_is_detected(self):
        leases = _parse_show_ip_dhcp_binding(_EXPIRED_ROW_OUTPUT)
        assert len(leases) == 1
        assert leases[0]["state"] == "expired"

    def test_active_is_default_state(self):
        leases = _parse_show_ip_dhcp_binding(_SAMPLE_OUTPUT)
        assert all(lease["state"] == "active" for lease in leases)

    def test_header_lines_are_skipped(self):
        # The header rows above the divider ("IP address ...") must not
        # produce fake leases.
        leases = _parse_show_ip_dhcp_binding(_SAMPLE_OUTPUT)
        for lease in leases:
            assert lease["ip_address"].startswith("10.")

    def test_empty_input_returns_empty_list(self):
        assert _parse_show_ip_dhcp_binding("") == []


# ---------------------------------------------------------------------------
# Provider surface
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
class TestCiscoSshProviderSurface:
    def _make_source(self, **overrides):
        src = MagicMock()
        src.hostname = overrides.get("hostname", "cisco.example")
        src.port = overrides.get("port", 22)
        src.username = overrides.get("username", "admin")
        src.password_enc = overrides.get("password_enc", "secret")
        src.extra_json = overrides.get("extra_json", None)
        return src

    async def test_missing_creds_raises(self):
        provider = CiscoSshProvider()
        with pytest.raises(ProviderError):
            await provider.fetch_leases(self._make_source(hostname=""))

    async def test_happy_path_returns_parsed_leases(self):
        provider = CiscoSshProvider()
        with patch("paramiko.SSHClient") as MockClient:
            client = MockClient.return_value
            stdout = MagicMock()
            stdout.channel.recv_exit_status.return_value = 0
            stdout.read.return_value = _SAMPLE_OUTPUT.encode()
            stderr = MagicMock()
            stderr.read.return_value = b""
            client.exec_command.return_value = (MagicMock(), stdout, stderr)

            leases = await provider.fetch_leases(self._make_source())

        assert len(leases) == 3
        assert leases[0]["source"] == "cisco_ssh"

    async def test_test_connection_ok_carries_lease_count(self):
        provider = CiscoSshProvider()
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

    async def test_test_connection_failure_reports_detail(self):
        provider = CiscoSshProvider()
        import paramiko

        with patch("paramiko.SSHClient") as MockClient:
            client = MockClient.return_value
            client.connect.side_effect = paramiko.AuthenticationException(
                "bad password"
            )

            result = await provider.test_connection(self._make_source())

        assert result["ok"] is False
        assert "authentication failed" in result["detail"].lower()


class TestFactoryRegistration:
    def test_cisco_ssh_is_registered(self):
        assert "cisco_ssh" in DhcpProviderFactory.known_kinds()

    def test_factory_create_returns_cisco_provider(self):
        provider = DhcpProviderFactory.create("cisco_ssh")
        assert isinstance(provider, CiscoSshProvider)
