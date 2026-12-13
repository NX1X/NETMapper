"""Tests for the MikroTik RouterOS SSH DHCP provider plugin.

Monkey-patches paramiko.SSHClient so no real RouterOS device is needed.

Covers:
  - Successful fetch returns parsed LeaseDicts from recorded output fixture
  - Auth failure surfaces ProviderError
  - Network/connection failure surfaces ProviderError
  - Missing extra_json - no error (reserved for future flags)
  - test_connection returns {ok: True, detail contains N lease(s)} on success
  - test_connection returns {ok: False} on failure
  - Status coercion: offered/expired/unknown all map to state='expired'
  - Lease missing address or mac-address is silently skipped
  - Duration parser handles all RouterOS time unit combinations
  - Factory registration is present
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from netmapper.dhcp_providers.mikrotik_ssh import (
    MikrotikSshProvider,
    _parse_duration,
    _parse_as_value_output,
    _normalize_mac,
)
from netmapper.dhcp_providers.base import ProviderError

# ---------------------------------------------------------------------------
# Sample RouterOS as-value output
# ---------------------------------------------------------------------------

_SAMPLE_OUTPUT = """\
.id=*1;address=192.168.1.10;mac-address=AA:BB:CC:DD:EE:FF;host-name=mypc;\
status=bound;expires-after=12h30m00s;server=srv1
.id=*2;address=192.168.1.11;mac-address=11:22:33:44:55:66;host-name=laptop;\
status=bound;expires-after=1d00h00m00s;server=srv1
.id=*3;address=192.168.1.12;mac-address=AA:BB:CC:DD:EE:01;\
status=expired;expires-after=00h00m01s;server=srv1
"""

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _source(
    hostname: str = "10.0.0.1",
    port: int = 22,
    username: str = "admin",
    password: str = "secret",
    extra_json: str | None = None,
) -> Any:
    src = MagicMock()
    src.hostname = hostname
    src.port = port
    src.username = username
    src.password_enc = password
    src.extra_json = extra_json
    return src


def _make_mock_ssh_client(output: str = _SAMPLE_OUTPUT, exit_status: int = 0):
    """Return a mock paramiko.SSHClient that returns ``output`` from exec_command."""
    stdout_mock = MagicMock()
    stdout_mock.read.return_value = output.encode("utf-8")
    stdout_mock.channel.recv_exit_status.return_value = exit_status

    stderr_mock = MagicMock()
    stderr_mock.read.return_value = b""

    client_mock = MagicMock()
    client_mock.exec_command.return_value = (MagicMock(), stdout_mock, stderr_mock)
    return client_mock


def _make_auth_fail_ssh_client():
    """Return a mock SSHClient whose connect() raises AuthenticationException."""
    import paramiko

    client_mock = MagicMock()
    client_mock.connect.side_effect = paramiko.AuthenticationException(
        "bad credentials"
    )
    return client_mock


def _make_connect_fail_ssh_client():
    """Return a mock SSHClient whose connect() raises a generic exception."""
    client_mock = MagicMock()
    client_mock.connect.side_effect = OSError("Connection refused")
    return client_mock


# ---------------------------------------------------------------------------
# Unit tests - pure helpers
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestNormalizeMac:
    def test_lowercases_colons(self):
        assert _normalize_mac("AA:BB:CC:DD:EE:FF") == "aa:bb:cc:dd:ee:ff"

    def test_replaces_hyphens(self):
        assert _normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"

    def test_hex_string_no_sep(self):
        assert _normalize_mac("aabbccddeeff") == "aa:bb:cc:dd:ee:ff"


@pytest.mark.unit
class TestParseDuration:
    def test_hours_minutes_seconds(self):
        td = _parse_duration("12h30m00s")
        assert td is not None
        assert td.total_seconds() == 12 * 3600 + 30 * 60

    def test_days_hours(self):
        td = _parse_duration("1d00h")
        assert td is not None
        assert td.total_seconds() == 86400

    def test_weeks(self):
        td = _parse_duration("1w")
        assert td is not None
        assert td.total_seconds() == 7 * 86400

    def test_seconds_only(self):
        td = _parse_duration("45s")
        assert td is not None
        assert td.total_seconds() == 45

    def test_empty_string_returns_none(self):
        assert _parse_duration("") is None

    def test_unparseable_returns_none(self):
        assert _parse_duration("never") is None

    def test_complex_all_units(self):
        td = _parse_duration("1w2d3h4m5s")
        assert td is not None
        expected = (7 + 2) * 86400 + 3 * 3600 + 4 * 60 + 5
        assert td.total_seconds() == expected


@pytest.mark.unit
class TestParseAsValueOutput:
    def test_parses_all_records(self):
        leases = _parse_as_value_output(_SAMPLE_OUTPUT)
        assert len(leases) == 3

    def test_first_lease_fields(self):
        leases = _parse_as_value_output(_SAMPLE_OUTPUT)
        first = leases[0]
        assert first["ip_address"] == "192.168.1.10"
        assert first["mac_address"] == "aa:bb:cc:dd:ee:ff"
        assert first["hostname"] == "mypc"
        assert first["state"] == "active"
        assert first["source"] == "mikrotik_ssh"

    def test_expired_status_gives_state_expired(self):
        leases = _parse_as_value_output(_SAMPLE_OUTPUT)
        expired = [lease for lease in leases if lease["ip_address"] == "192.168.1.12"]
        assert len(expired) == 1
        assert expired[0]["state"] == "expired"

    def test_offered_status_gives_state_expired(self):
        text = ".id=*1;address=10.0.0.5;mac-address=00:11:22:33:44:55;status=offered;expires-after=5m\n"
        leases = _parse_as_value_output(text)
        assert len(leases) == 1
        assert leases[0]["state"] == "expired"

    def test_missing_address_skipped(self):
        text = ".id=*1;mac-address=00:11:22:33:44:55;status=bound\n"
        leases = _parse_as_value_output(text)
        assert len(leases) == 0

    def test_missing_mac_skipped(self):
        text = ".id=*1;address=10.0.0.1;status=bound\n"
        leases = _parse_as_value_output(text)
        assert len(leases) == 0

    def test_empty_output_gives_empty_list(self):
        assert _parse_as_value_output("") == []
        assert _parse_as_value_output("   \n  ") == []


# ---------------------------------------------------------------------------
# Async provider tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.unit
class TestMikrotikSshProviderFetchLeases:

    async def test_success_returns_parsed_leases(self):
        client_mock = _make_mock_ssh_client(_SAMPLE_OUTPUT)
        provider = MikrotikSshProvider()
        src = _source()

        with patch("paramiko.SSHClient", return_value=client_mock):
            leases = await provider.fetch_leases(src)

        assert len(leases) == 3
        assert leases[0]["ip_address"] == "192.168.1.10"
        assert leases[0]["source"] == "mikrotik_ssh"

    async def test_auth_failure_raises_provider_error(self):
        client_mock = _make_auth_fail_ssh_client()
        provider = MikrotikSshProvider()
        src = _source()

        with patch("paramiko.SSHClient", return_value=client_mock):
            with pytest.raises(ProviderError, match="authentication failed"):
                await provider.fetch_leases(src)

    async def test_connection_failure_raises_provider_error(self):
        client_mock = _make_connect_fail_ssh_client()
        provider = MikrotikSshProvider()
        src = _source()

        with patch("paramiko.SSHClient", return_value=client_mock):
            with pytest.raises(ProviderError, match="connection failed"):
                await provider.fetch_leases(src)

    async def test_missing_extra_json_no_error(self):
        """extra_json is currently unused; None must not raise."""
        client_mock = _make_mock_ssh_client(_SAMPLE_OUTPUT)
        provider = MikrotikSshProvider()
        src = _source(extra_json=None)

        with patch("paramiko.SSHClient", return_value=client_mock):
            leases = await provider.fetch_leases(src)

        assert len(leases) == 3

    async def test_missing_credentials_raises_provider_error(self):
        provider = MikrotikSshProvider()
        src = _source(hostname="", username="", password="")
        with pytest.raises(ProviderError, match="requires hostname"):
            await provider.fetch_leases(src)

    async def test_status_coercion_offered_and_expired(self):
        text = (
            ".id=*1;address=10.0.0.1;mac-address=00:11:22:33:44:55;status=offered\n"
            ".id=*2;address=10.0.0.2;mac-address=00:11:22:33:44:66;status=expired\n"
        )
        client_mock = _make_mock_ssh_client(text)
        provider = MikrotikSshProvider()
        src = _source()

        with patch("paramiko.SSHClient", return_value=client_mock):
            leases = await provider.fetch_leases(src)

        assert len(leases) == 2
        assert all(lease["state"] == "expired" for lease in leases)

    async def test_status_bound_gives_active(self):
        text = ".id=*1;address=10.0.0.1;mac-address=00:11:22:33:44:55;status=bound\n"
        client_mock = _make_mock_ssh_client(text)
        provider = MikrotikSshProvider()
        src = _source()

        with patch("paramiko.SSHClient", return_value=client_mock):
            leases = await provider.fetch_leases(src)

        assert len(leases) == 1
        assert leases[0]["state"] == "active"


@pytest.mark.asyncio
@pytest.mark.unit
class TestMikrotikSshProviderTestConnection:

    async def test_ok_true_with_count_summary(self):
        client_mock = _make_mock_ssh_client(_SAMPLE_OUTPUT)
        provider = MikrotikSshProvider()
        src = _source()

        with patch("paramiko.SSHClient", return_value=client_mock):
            result = await provider.test_connection(src)

        assert result["ok"] is True
        assert "3" in result["detail"]

    async def test_ok_false_on_auth_failure(self):
        client_mock = _make_auth_fail_ssh_client()
        provider = MikrotikSshProvider()
        src = _source()

        with patch("paramiko.SSHClient", return_value=client_mock):
            result = await provider.test_connection(src)

        assert result["ok"] is False
        assert "authentication" in result["detail"].lower()


# ---------------------------------------------------------------------------
# Factory registration
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_mikrotik_ssh_registered_in_factory():
    from netmapper.dhcp_providers.factory import DhcpProviderFactory

    assert "mikrotik_ssh" in DhcpProviderFactory.known_kinds()


@pytest.mark.unit
def test_factory_creates_mikrotik_ssh_provider():
    from netmapper.dhcp_providers.factory import DhcpProviderFactory

    provider = DhcpProviderFactory.create("mikrotik_ssh")
    assert isinstance(provider, MikrotikSshProvider)
