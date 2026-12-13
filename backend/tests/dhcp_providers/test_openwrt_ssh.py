"""Tests for the OpenWrt / dnsmasq SSH DHCP provider.

Parser + factory-registration coverage. The parser is deliberately
lenient because dnsmasq images across major versions occasionally mix
DHCPv4 and DHCPv6 leases in the same file.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

from netmapper.dhcp_providers.base import ProviderError
from netmapper.dhcp_providers.factory import DhcpProviderFactory
from netmapper.dhcp_providers.openwrt_ssh import OpenWrtSshProvider, _parse_leases_file

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _future_epoch(seconds_from_now: int = 3600) -> int:
    return int(
        (datetime.now(timezone.utc) + timedelta(seconds=seconds_from_now)).timestamp()
    )


def _past_epoch(seconds_ago: int = 3600) -> int:
    return int(
        (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).timestamp()
    )


def _sample_output() -> str:
    return (
        f"{_future_epoch(3600)} aa:bb:cc:dd:ee:ff 10.0.0.101 laptop-01 01:aa:bb:cc:dd:ee:ff\n"
        f"{_future_epoch(7200)} 11:22:33:44:55:66 10.0.0.102 * *\n"
        f"0 22:33:44:55:66:77 10.0.0.103 static-host *\n"
        f"{_past_epoch(600)} 33:44:55:66:77:88 10.0.0.104 expired-host *\n"
        "duid 00:01:00:01:2a:2b:2c:2d:aa:bb:cc:dd:ee:ff\n"
        "malformed row\n"
    )


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


class TestParseLeasesFile:
    def test_returns_row_per_valid_lease(self):
        leases = _parse_leases_file(_sample_output())
        assert len(leases) == 4

    def test_ip_and_mac_are_extracted(self):
        leases = _parse_leases_file(_sample_output())
        assert leases[0]["ip_address"] == "10.0.0.101"
        assert leases[0]["mac_address"] == "aa:bb:cc:dd:ee:ff"

    def test_hostname_star_is_normalised_to_none(self):
        leases = _parse_leases_file(_sample_output())
        assert leases[0]["hostname"] == "laptop-01"
        assert leases[1]["hostname"] is None

    def test_client_id_star_is_normalised_to_none(self):
        leases = _parse_leases_file(_sample_output())
        assert leases[0]["client_id"] == "01:aa:bb:cc:dd:ee:ff"
        assert leases[1]["client_id"] is None

    def test_static_lease_epoch_zero_has_none_expiration(self):
        leases = _parse_leases_file(_sample_output())
        static = next(lease for lease in leases if lease["ip_address"] == "10.0.0.103")
        assert static["expires_at"] is None
        assert static["state"] == "active"

    def test_expired_lease_is_marked_expired(self):
        leases = _parse_leases_file(_sample_output())
        expired = next(lease for lease in leases if lease["ip_address"] == "10.0.0.104")
        assert expired["state"] == "expired"

    def test_source_field_stamped(self):
        leases = _parse_leases_file(_sample_output())
        assert all(lease["source"] == "openwrt_ssh" for lease in leases)

    def test_dhcpv6_duid_line_is_skipped(self):
        leases = _parse_leases_file(_sample_output())
        assert all("duid" not in lease.get("mac_address", "") for lease in leases)

    def test_malformed_row_dropped(self):
        leases = _parse_leases_file("this is not a lease line at all\n")
        assert leases == []

    def test_empty_input_returns_empty_list(self):
        assert _parse_leases_file("") == []


# ---------------------------------------------------------------------------
# Provider surface
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
class TestOpenWrtSshProviderSurface:
    def _make_source(self, **overrides):
        src = MagicMock()
        src.hostname = overrides.get("hostname", "openwrt.example")
        src.port = overrides.get("port", 22)
        src.username = overrides.get("username", "root")
        src.password_enc = overrides.get("password_enc", "secret")
        src.extra_json = overrides.get("extra_json", None)
        return src

    async def test_missing_creds_raises(self):
        provider = OpenWrtSshProvider()
        with pytest.raises(ProviderError):
            await provider.fetch_leases(self._make_source(hostname=""))

    async def test_happy_path_returns_parsed_leases(self):
        provider = OpenWrtSshProvider()
        with patch("paramiko.SSHClient") as MockClient:
            client = MockClient.return_value
            stdout = MagicMock()
            stdout.channel.recv_exit_status.return_value = 0
            stdout.read.return_value = _sample_output().encode()
            stderr = MagicMock()
            stderr.read.return_value = b""
            client.exec_command.return_value = (MagicMock(), stdout, stderr)

            leases = await provider.fetch_leases(self._make_source())

        assert len(leases) == 4
        assert leases[0]["source"] == "openwrt_ssh"

    async def test_custom_leases_path_via_extra_json(self):
        provider = OpenWrtSshProvider()
        with patch("paramiko.SSHClient") as MockClient:
            client = MockClient.return_value
            stdout = MagicMock()
            stdout.channel.recv_exit_status.return_value = 0
            stdout.read.return_value = _sample_output().encode()
            stderr = MagicMock()
            stderr.read.return_value = b""
            client.exec_command.return_value = (MagicMock(), stdout, stderr)

            source = self._make_source(
                extra_json=json.dumps({"leases_path": "/var/dhcp.leases"})
            )
            await provider.fetch_leases(source)

            invoked_cmd = client.exec_command.call_args.args[0]
            assert "/var/dhcp.leases" in invoked_cmd

    async def test_falls_back_to_sudo_on_permission_denied(self):
        provider = OpenWrtSshProvider()
        with patch("paramiko.SSHClient") as MockClient:
            client = MockClient.return_value

            def _stub(cmd, **_kwargs):
                stdout = MagicMock()
                stderr = MagicMock()
                if cmd.startswith("sudo"):
                    stdout.channel.recv_exit_status.return_value = 0
                    stdout.read.return_value = _sample_output().encode()
                    stderr.read.return_value = b""
                else:
                    stdout.channel.recv_exit_status.return_value = 1
                    stdout.read.return_value = b""
                    stderr.read.return_value = b"Permission denied"
                return MagicMock(), stdout, stderr

            client.exec_command.side_effect = _stub

            leases = await provider.fetch_leases(self._make_source())

        # cat plain failed with permission-denied -> retried under sudo -n.
        assert len(leases) == 4
        assert client.exec_command.call_count == 2

    async def test_test_connection_ok(self):
        provider = OpenWrtSshProvider()
        with patch("paramiko.SSHClient") as MockClient:
            client = MockClient.return_value
            stdout = MagicMock()
            stdout.channel.recv_exit_status.return_value = 0
            stdout.read.return_value = _sample_output().encode()
            stderr = MagicMock()
            stderr.read.return_value = b""
            client.exec_command.return_value = (MagicMock(), stdout, stderr)

            result = await provider.test_connection(self._make_source())
        assert result["ok"] is True
        assert "4 lease" in result["detail"]

    async def test_test_connection_failure_reports_detail(self):
        provider = OpenWrtSshProvider()
        with patch("paramiko.SSHClient") as MockClient:
            client = MockClient.return_value
            client.connect.side_effect = Exception("no route to host")

            result = await provider.test_connection(self._make_source())
        assert result["ok"] is False
        assert "no route to host" in result["detail"]


class TestFactoryRegistration:
    def test_openwrt_ssh_is_registered(self):
        assert "openwrt_ssh" in DhcpProviderFactory.known_kinds()

    def test_factory_create_returns_openwrt_provider(self):
        provider = DhcpProviderFactory.create("openwrt_ssh")
        assert isinstance(provider, OpenWrtSshProvider)
