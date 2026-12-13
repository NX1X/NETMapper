"""
test_palo_alto_scanner.py - Unit tests for the PAN-OS XML API firewall
scanner.

Covers:
  - source_kind() format
  - _parse_keygen_response(): parses key from success XML
  - _parse_keygen_response(): returns None on malformed XML
  - _parse_keygen_response(): returns None when key element missing
  - _vlan_from_interface(): sub-interface naming convention
  - _vlan_from_interface(): physical interface returns 0
  - _vlan_from_interface(): non-numeric suffix returns 0
  - authenticate(): happy path sets _session_token
  - authenticate(): 401/403 raises RuntimeError
  - authenticate(): 200 but missing key raises RuntimeError
  - authenticate(): network error re-raises
  - fetch_arp_table(): happy path parses arp_200.xml entries
  - fetch_arp_table(): VLAN filter excludes non-matching entries
  - fetch_arp_table(): arp_no_vlan_interfaces.xml all get vlan_id=0
  - fetch_arp_table(): 401 clears token and returns failure
  - fetch_arp_table(): 500 returns failure
  - fetch_arp_table(): network error returns failure result
  - fetch_arp_table(): no session token returns failure
  - fetch_arp_table(): malformed XML returns empty list (no crash)
  - fetch_arp_table(): source_kind set on all entries
  - fetch_arp_table(): entries with missing ip set ip_address=None
  - run() integration: 401 triggers re-keygen and retry
  - run() integration: 5xx triggers backoff
  - FIREWALL_REGISTRY["palo_alto"] maps to PaloAltoScanner
  - Registry instantiation and source_kind
  - Secrets (password) never logged
"""

from __future__ import annotations

import logging
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from netmapper.firewall_scanners import FIREWALL_REGISTRY
from netmapper.firewall_scanners.base import FirewallArpResult
from netmapper.firewall_scanners.palo_alto import (
    PaloAltoScanner,
    _parse_keygen_response,
    _vlan_from_interface,
)

pytestmark = pytest.mark.firewall

FIXTURES = Path(__file__).parent / "fixtures" / "firewall_responses" / "palo_alto"


def _load_xml(name: str) -> str:
    return (FIXTURES / name).read_text()


def _scanner(hostname: str = "pa.example.com") -> PaloAltoScanner:
    return PaloAltoScanner(
        {
            "hostname": hostname,
            "username": "admin",
            "password": "secret-password",
            "verify_ssl": False,
        }
    )


def _mock_response(status: int, body: str) -> MagicMock:
    resp = MagicMock()
    resp.status = status
    resp.text = AsyncMock(return_value=body)
    resp.__aenter__ = AsyncMock(return_value=resp)
    resp.__aexit__ = AsyncMock(return_value=None)
    return resp


# ---------------------------------------------------------------------------
# source_kind
# ---------------------------------------------------------------------------


class TestPaloAltoSourceKind:
    def test_source_kind_format(self):
        s = _scanner("panorama.internal")
        assert s.source_kind() == "firewall:palo_alto:panorama.internal"

    def test_source_kind_k4_format(self):
        s = _scanner("10.2.3.4")
        sk = s.source_kind()
        parts = sk.split(":")
        assert parts[0] == "firewall"
        assert parts[1] == "palo_alto"
        assert parts[2] == "10.2.3.4"


# ---------------------------------------------------------------------------
# Module-level helpers
# ---------------------------------------------------------------------------


class TestParseKeygenResponse:
    def test_parse_success_xml(self):
        xml = _load_xml("keygen_200.xml")
        key = _parse_keygen_response(xml)
        assert key is not None
        assert len(key) > 10

    def test_parse_returns_none_on_malformed_xml(self):
        key = _parse_keygen_response("not xml at all")
        assert key is None

    def test_parse_returns_none_when_key_missing(self):
        xml = "<response status='success'><result></result></response>"
        key = _parse_keygen_response(xml)
        assert key is None

    def test_parse_strips_whitespace(self):
        xml = "<response><result><key>  mykey123  </key></result></response>"
        key = _parse_keygen_response(xml)
        assert key == "mykey123"


class TestVlanFromInterface:
    def test_sub_interface_numeric_suffix(self):
        assert _vlan_from_interface("ethernet1/1.100") == 100

    def test_sub_interface_vlan_10(self):
        assert _vlan_from_interface("ethernet1/2.10") == 10

    def test_sub_interface_vlan_4094(self):
        assert _vlan_from_interface("ae1.4094") == 4094

    def test_physical_interface_no_dot_returns_zero(self):
        assert _vlan_from_interface("ethernet1/1") == 0

    def test_aggregate_no_dot_returns_zero(self):
        assert _vlan_from_interface("ae1") == 0

    def test_empty_string_returns_zero(self):
        assert _vlan_from_interface("") == 0

    def test_dot_with_non_numeric_suffix_returns_zero(self):
        assert _vlan_from_interface("loopback.abc") == 0

    def test_loopback_dot_suffix_returns_zero(self):
        # loopback.1 uses the dot as a logical unit number, not a VLAN tag
        assert _vlan_from_interface("loopback.1") == 0

    def test_tunnel_interface_returns_zero(self):
        assert _vlan_from_interface("tunnel.10") == 0

    def test_mgmt_interface_returns_zero(self):
        assert _vlan_from_interface("mgmt.1") == 0


# ---------------------------------------------------------------------------
# authenticate()
# ---------------------------------------------------------------------------


class TestPaloAltoAuthenticate:
    @pytest.mark.asyncio
    async def test_happy_path_sets_session_token(self):
        xml = _load_xml("keygen_200.xml")
        resp = _mock_response(200, xml)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        await scanner.authenticate(session)
        assert scanner._session_token is not None
        assert len(scanner._session_token) > 0

    @pytest.mark.asyncio
    async def test_401_raises(self):
        xml = _load_xml("keygen_401.xml")
        resp = _mock_response(403, xml)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        with pytest.raises(RuntimeError, match="keygen failed"):
            await scanner.authenticate(session)

    @pytest.mark.asyncio
    async def test_200_missing_key_raises(self):
        xml = "<response status='success'><result></result></response>"
        resp = _mock_response(200, xml)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        with pytest.raises(RuntimeError, match="missing key"):
            await scanner.authenticate(session)

    @pytest.mark.asyncio
    async def test_network_error_re_raises(self):
        import aiohttp

        session = MagicMock()
        session.get = MagicMock(side_effect=aiohttp.ClientConnectionError("refused"))
        scanner = _scanner()
        with pytest.raises(aiohttp.ClientConnectionError):
            await scanner.authenticate(session)


# ---------------------------------------------------------------------------
# fetch_arp_table()
# ---------------------------------------------------------------------------


class TestPaloAltoFetchArpTable:
    @pytest.mark.asyncio
    async def test_happy_path_parses_all_entries(self):
        xml = _load_xml("arp_200.xml")
        resp = _mock_response(200, xml)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        scanner._session_token = "apikey123"
        result = await scanner.fetch_arp_table(session)
        assert result.success is True
        assert len(result.entries) == 4
        macs = {e.mac_address for e in result.entries}
        assert "aa:bb:cc:dd:ee:01" in macs
        assert "aa:bb:cc:dd:ee:04" in macs

    @pytest.mark.asyncio
    async def test_vlan_from_interface_applied(self):
        xml = _load_xml("arp_200.xml")
        resp = _mock_response(200, xml)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        scanner._session_token = "apikey123"
        result = await scanner.fetch_arp_table(session)
        vlans = {e.vlan_id for e in result.entries}
        assert 10 in vlans
        assert 20 in vlans
        assert 100 in vlans
        assert 0 in vlans  # ethernet1/3 has no sub-interface

    @pytest.mark.asyncio
    async def test_vlan_filter_excludes_non_matching(self):
        xml = _load_xml("arp_200.xml")
        resp = _mock_response(200, xml)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        scanner._session_token = "apikey123"
        result = await scanner.fetch_arp_table(session, vlan_filter=10)
        assert result.success is True
        assert len(result.entries) == 1
        assert result.entries[0].vlan_id == 10

    @pytest.mark.asyncio
    async def test_no_vlan_interfaces_all_get_zero(self):
        xml = _load_xml("arp_no_vlan_interfaces.xml")
        resp = _mock_response(200, xml)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        scanner._session_token = "apikey123"
        result = await scanner.fetch_arp_table(session)
        assert result.success is True
        assert len(result.entries) == 3
        for entry in result.entries:
            assert (
                entry.vlan_id == 0
            ), f"Expected vlan_id=0, got {entry.vlan_id} for {entry}"

    @pytest.mark.asyncio
    async def test_401_clears_token_and_returns_failure(self):
        xml = _load_xml("arp_401.xml")
        resp = _mock_response(401, xml)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        scanner._session_token = "expired-key"
        result = await scanner.fetch_arp_table(session)
        assert result.success is False
        assert result.http_status == 401
        assert scanner._session_token is None

    @pytest.mark.asyncio
    async def test_500_returns_failure(self):
        xml = _load_xml("arp_500.xml")
        resp = _mock_response(500, xml)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        scanner._session_token = "apikey"
        result = await scanner.fetch_arp_table(session)
        assert result.success is False
        assert result.http_status == 500

    @pytest.mark.asyncio
    async def test_network_error_returns_failure(self):
        import aiohttp

        session = MagicMock()
        session.get = MagicMock(side_effect=aiohttp.ClientConnectionError("refused"))
        scanner = _scanner()
        scanner._session_token = "apikey"
        result = await scanner.fetch_arp_table(session)
        assert result.success is False
        assert "network error" in result.error

    @pytest.mark.asyncio
    async def test_no_session_token_returns_failure(self):
        session = MagicMock()
        scanner = _scanner()
        result = await scanner.fetch_arp_table(session)
        assert result.success is False
        assert "no api key" in result.error

    @pytest.mark.asyncio
    async def test_malformed_xml_returns_empty_list(self):
        resp = _mock_response(200, "not valid xml <<<<")
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        scanner._session_token = "apikey"
        result = await scanner.fetch_arp_table(session)
        assert result.success is True
        assert result.entries == []

    @pytest.mark.asyncio
    async def test_source_kind_set_on_all_entries(self):
        xml = _load_xml("arp_200.xml")
        resp = _mock_response(200, xml)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner("panorama.internal")
        scanner._session_token = "apikey"
        result = await scanner.fetch_arp_table(session)
        for entry in result.entries:
            assert entry.source_kind == "firewall:palo_alto:panorama.internal"

    @pytest.mark.asyncio
    async def test_entry_with_empty_ip_sets_ip_address_none(self):
        xml = """<response status="success"><result><entries>
            <entry><ip></ip><mac>aa:00:00:00:00:01</mac><interface>eth1/1.10</interface></entry>
        </entries></result></response>"""
        resp = _mock_response(200, xml)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        scanner._session_token = "apikey"
        result = await scanner.fetch_arp_table(session)
        assert result.entries[0].ip_address is None


# ---------------------------------------------------------------------------
# run() integration
# ---------------------------------------------------------------------------


class TestPaloAltoRunIntegration:
    @pytest.mark.asyncio
    async def test_run_401_triggers_reauth_and_retry(self):
        auth_count = 0
        fetch_count = 0

        class _TrackingScanner(PaloAltoScanner):
            async def authenticate(self, session):
                nonlocal auth_count
                auth_count += 1
                self._session_token = "newkey"

            async def fetch_arp_table(self, session, vlan_filter=None):
                nonlocal fetch_count
                fetch_count += 1
                if fetch_count <= 1:
                    return FirewallArpResult(
                        success=False, http_status=401, error="expired"
                    )
                return FirewallArpResult(success=True, entries=[], http_status=200)

        scanner = _TrackingScanner(
            {"hostname": "gw", "verify_ssl": False, "username": "u", "password": "p"}
        )
        with patch("asyncio.sleep", new_callable=AsyncMock):
            result = await scanner.run()
        assert result.success is True
        assert auth_count == 2

    @pytest.mark.asyncio
    async def test_run_5xx_applies_backoff(self):
        call_count = 0

        class _5xxScanner(PaloAltoScanner):
            async def authenticate(self, session):
                self._session_token = "key"

            async def fetch_arp_table(self, session, vlan_filter=None):
                nonlocal call_count
                call_count += 1
                if call_count <= 2:
                    return FirewallArpResult(
                        success=False, http_status=500, error="err"
                    )
                return FirewallArpResult(success=True, entries=[], http_status=200)

        scanner = _5xxScanner(
            {"hostname": "gw", "verify_ssl": False, "username": "u", "password": "p"}
        )
        with patch("asyncio.sleep", new_callable=AsyncMock):
            result = await scanner.run()
        assert result.success is True
        assert call_count == 3


# ---------------------------------------------------------------------------
# Secrets not logged
# ---------------------------------------------------------------------------


class TestPaloAltoSecretsNotLogged:
    @pytest.mark.asyncio
    async def test_password_not_in_logs(self, caplog):
        secret = "PANOS-SECRET-PASSWORD-DO-NOT-LOG"

        class _OkScanner(PaloAltoScanner):
            async def authenticate(self, session):
                self._session_token = "key"

            async def fetch_arp_table(self, session, vlan_filter=None):
                return FirewallArpResult(success=True, entries=[], http_status=200)

        scanner = _OkScanner(
            {
                "hostname": "gw",
                "verify_ssl": False,
                "username": "admin",
                "password": secret,
            }
        )
        with caplog.at_level(logging.DEBUG):
            with patch("asyncio.sleep", new_callable=AsyncMock):
                await scanner.run()
        for record in caplog.records:
            assert secret not in record.getMessage()


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------


class TestPaloAltoRegistry:
    def test_registry_lookup(self):
        assert FIREWALL_REGISTRY["palo_alto"] is PaloAltoScanner

    def test_registry_instantiation(self):
        cls = FIREWALL_REGISTRY["palo_alto"]
        scanner = cls({"hostname": "pa", "username": "u", "password": "p"})
        assert isinstance(scanner, PaloAltoScanner)
        assert scanner.source_kind() == "firewall:palo_alto:pa"

    def test_all_three_vendors_in_registry(self):
        from netmapper.firewall_scanners.checkpoint import CheckpointScanner
        from netmapper.firewall_scanners.fortinet import FortinetScanner

        assert "checkpoint" in FIREWALL_REGISTRY
        assert "fortinet" in FIREWALL_REGISTRY
        assert "palo_alto" in FIREWALL_REGISTRY
        assert FIREWALL_REGISTRY["checkpoint"] is CheckpointScanner
        assert FIREWALL_REGISTRY["fortinet"] is FortinetScanner
        assert FIREWALL_REGISTRY["palo_alto"] is PaloAltoScanner
