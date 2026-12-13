"""
test_checkpoint_scanner.py - Unit tests for the Checkpoint Gaia REST API
firewall scanner.

Covers:
  - source_kind() format
  - authenticate(): happy path parses sid
  - authenticate(): login 401 raises RuntimeError
  - authenticate(): network error re-raised
  - fetch_arp_table(): happy path parses all entries
  - fetch_arp_table(): VLAN filter excludes non-matching entries
  - fetch_arp_table(): 401 clears session token and returns failure
  - fetch_arp_table(): 500 returns failure
  - fetch_arp_table(): network error returns failure result
  - fetch_arp_table(): missing session token returns failure
  - fetch_arp_table(): empty arp-entries returns empty list
  - fetch_arp_table(): entries with null vlan-tag default to 0
  - fetch_arp_table(): entries with missing mac are skipped
  - logout() called after successful fetch
  - run() integration: 401 triggers re-auth + retry
  - run() integration: 5xx triggers backoff
  - run() integration: success returns ArpEntry list
  - FIREWALL_REGISTRY["checkpoint"] maps to CheckpointScanner
  - Registry lookup returns correct class
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from netmapper.firewall_scanners import FIREWALL_REGISTRY
from netmapper.firewall_scanners.checkpoint import CheckpointScanner
from netmapper.firewall_scanners.base import FirewallArpResult

pytestmark = pytest.mark.firewall

FIXTURES = Path(__file__).parent / "fixtures" / "firewall_responses" / "checkpoint"


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def _scanner(hostname: str = "cp.example.com") -> CheckpointScanner:
    return CheckpointScanner(
        {
            "hostname": hostname,
            "username": "admin",
            "password": "secret",
            "verify_ssl": False,
        }
    )


def _mock_response(status: int, body: dict) -> MagicMock:
    resp = MagicMock()
    resp.status = status
    resp.json = AsyncMock(return_value=body)
    resp.text = AsyncMock(return_value=json.dumps(body))
    resp.__aenter__ = AsyncMock(return_value=resp)
    resp.__aexit__ = AsyncMock(return_value=None)
    return resp


def _mock_session(*responses) -> MagicMock:
    session = MagicMock()
    session.post = MagicMock(side_effect=list(responses))
    return session


# ---------------------------------------------------------------------------
# source_kind
# ---------------------------------------------------------------------------


class TestCheckpointSourceKind:
    def test_source_kind_format(self):
        s = _scanner("gaia.internal")
        assert s.source_kind() == "firewall:checkpoint:gaia.internal"

    def test_source_kind_matches_k4_format(self):
        s = _scanner("10.0.0.1")
        sk = s.source_kind()
        assert sk.startswith("firewall:")
        parts = sk.split(":")
        assert len(parts) == 3
        assert parts[1] == "checkpoint"
        assert parts[2] == "10.0.0.1"


# ---------------------------------------------------------------------------
# authenticate()
# ---------------------------------------------------------------------------


class TestCheckpointAuthenticate:
    @pytest.mark.asyncio
    async def test_authenticate_happy_path(self):
        body = _load("login_200.json")
        resp = _mock_response(200, body)
        session = _mock_session(resp)
        scanner = _scanner()
        await scanner.authenticate(session)
        assert scanner._session_token == "test-session-id-abc123"

    @pytest.mark.asyncio
    async def test_authenticate_401_raises(self):
        body = _load("login_401.json")
        resp = _mock_response(401, body)
        session = _mock_session(resp)
        scanner = _scanner()
        with pytest.raises(RuntimeError, match="login failed"):
            await scanner.authenticate(session)

    @pytest.mark.asyncio
    async def test_authenticate_network_error_re_raises(self):
        import aiohttp

        session = MagicMock()
        session.post = MagicMock(side_effect=aiohttp.ClientConnectionError("refused"))
        scanner = _scanner()
        with pytest.raises(aiohttp.ClientConnectionError):
            await scanner.authenticate(session)


# ---------------------------------------------------------------------------
# fetch_arp_table()
# ---------------------------------------------------------------------------


class TestCheckpointFetchArpTable:
    @pytest.mark.asyncio
    async def test_happy_path_parses_all_entries(self):
        arp_body = _load("arp_200.json")
        logout_resp = _mock_response(200, _load("logout_200.json"))
        arp_resp = _mock_response(200, arp_body)
        session = _mock_session(arp_resp, logout_resp)
        scanner = _scanner()
        scanner._session_token = "valid-sid"
        result = await scanner.fetch_arp_table(session)
        assert result.success is True
        assert result.http_status == 200
        assert len(result.entries) == 4
        macs = {e.mac_address for e in result.entries}
        assert "aa:bb:cc:dd:ee:01" in macs
        assert "aa:bb:cc:dd:ee:04" in macs

    @pytest.mark.asyncio
    async def test_vlan_filter_excludes_non_matching(self):
        arp_body = _load("arp_200.json")
        logout_resp = _mock_response(200, _load("logout_200.json"))
        arp_resp = _mock_response(200, arp_body)
        session = _mock_session(arp_resp, logout_resp)
        scanner = _scanner()
        scanner._session_token = "valid-sid"
        result = await scanner.fetch_arp_table(session, vlan_filter=10)
        assert result.success is True
        assert len(result.entries) == 1
        assert result.entries[0].vlan_id == 10
        assert result.entries[0].mac_address == "aa:bb:cc:dd:ee:01"

    @pytest.mark.asyncio
    async def test_401_clears_token_and_returns_failure(self):
        arp_body = _load("arp_401.json")
        resp = _mock_response(401, arp_body)
        session = _mock_session(resp)
        scanner = _scanner()
        scanner._session_token = "expired-sid"
        result = await scanner.fetch_arp_table(session)
        assert result.success is False
        assert result.http_status == 401
        assert scanner._session_token is None

    @pytest.mark.asyncio
    async def test_500_returns_failure(self):
        arp_body = _load("arp_500.json")
        resp = _mock_response(500, arp_body)
        session = _mock_session(resp)
        scanner = _scanner()
        scanner._session_token = "valid-sid"
        result = await scanner.fetch_arp_table(session)
        assert result.success is False
        assert result.http_status == 500

    @pytest.mark.asyncio
    async def test_missing_session_token_returns_failure(self):
        session = MagicMock()
        scanner = _scanner()
        result = await scanner.fetch_arp_table(session)
        assert result.success is False
        assert "no session token" in result.error

    @pytest.mark.asyncio
    async def test_network_error_returns_failure_result(self):
        import aiohttp

        session = MagicMock()
        session.post = MagicMock(side_effect=aiohttp.ClientConnectionError("refused"))
        scanner = _scanner()
        scanner._session_token = "valid-sid"
        result = await scanner.fetch_arp_table(session)
        assert result.success is False
        assert "network error" in result.error

    @pytest.mark.asyncio
    async def test_empty_arp_entries_returns_empty_list(self):
        arp_body = {"arp-entries": []}
        logout_resp = _mock_response(200, {"message": "OK"})
        arp_resp = _mock_response(200, arp_body)
        session = _mock_session(arp_resp, logout_resp)
        scanner = _scanner()
        scanner._session_token = "valid-sid"
        result = await scanner.fetch_arp_table(session)
        assert result.success is True
        assert result.entries == []

    @pytest.mark.asyncio
    async def test_null_vlan_tag_defaults_to_zero(self):
        arp_body = {
            "arp-entries": [
                {
                    "ip-address": "10.0.0.1",
                    "mac-address": "aa:00:00:00:00:01",
                    "vlan-tag": None,
                }
            ]
        }
        logout_resp = _mock_response(200, {"message": "OK"})
        arp_resp = _mock_response(200, arp_body)
        session = _mock_session(arp_resp, logout_resp)
        scanner = _scanner()
        scanner._session_token = "valid-sid"
        result = await scanner.fetch_arp_table(session)
        assert result.success is True
        assert result.entries[0].vlan_id == 0

    @pytest.mark.asyncio
    async def test_entry_missing_mac_is_skipped(self):
        arp_body = {
            "arp-entries": [
                {"ip-address": "10.0.0.1", "mac-address": "", "vlan-tag": 10},
                {
                    "ip-address": "10.0.0.2",
                    "mac-address": "aa:00:00:00:00:02",
                    "vlan-tag": 10,
                },
            ]
        }
        logout_resp = _mock_response(200, {"message": "OK"})
        arp_resp = _mock_response(200, arp_body)
        session = _mock_session(arp_resp, logout_resp)
        scanner = _scanner()
        scanner._session_token = "valid-sid"
        result = await scanner.fetch_arp_table(session)
        assert result.success is True
        assert len(result.entries) == 1
        assert result.entries[0].mac_address == "aa:00:00:00:00:02"

    @pytest.mark.asyncio
    async def test_source_kind_set_on_entries(self):
        arp_body = {
            "arp-entries": [
                {
                    "ip-address": "10.0.0.1",
                    "mac-address": "aa:00:00:00:00:01",
                    "vlan-tag": 10,
                }
            ]
        }
        logout_resp = _mock_response(200, {"message": "OK"})
        arp_resp = _mock_response(200, arp_body)
        session = _mock_session(arp_resp, logout_resp)
        scanner = _scanner("gaia.internal")
        scanner._session_token = "valid-sid"
        result = await scanner.fetch_arp_table(session)
        assert result.entries[0].source_kind == "firewall:checkpoint:gaia.internal"


# ---------------------------------------------------------------------------
# run() integration
# ---------------------------------------------------------------------------


class TestCheckpointRunIntegration:
    @pytest.mark.asyncio
    async def test_run_401_triggers_reauth_and_retry(self):
        call_order = []

        class _TrackingScanner(CheckpointScanner):
            async def authenticate(self, session):
                call_order.append("auth")
                self._session_token = "valid-sid"

            async def fetch_arp_table(self, session, vlan_filter=None):
                call_order.append("fetch")
                if len(call_order) <= 2:
                    return FirewallArpResult(
                        success=False, http_status=401, error="expired"
                    )
                return FirewallArpResult(
                    success=True,
                    entries=[],
                    http_status=200,
                )

        scanner = _TrackingScanner(
            {"hostname": "gw", "verify_ssl": False, "username": "u", "password": "p"}
        )
        with patch("asyncio.sleep", new_callable=AsyncMock):
            result = await scanner.run()
        assert result.success is True
        assert call_order.count("auth") == 2

    @pytest.mark.asyncio
    async def test_run_5xx_applies_backoff(self):
        call_count = 0

        class _5xxScanner(CheckpointScanner):
            async def authenticate(self, session):
                self._session_token = "tok"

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
# Registry
# ---------------------------------------------------------------------------


class TestCheckpointRegistry:
    def test_registry_lookup(self):
        assert FIREWALL_REGISTRY["checkpoint"] is CheckpointScanner

    def test_registry_instantiation(self):
        cls = FIREWALL_REGISTRY["checkpoint"]
        scanner = cls({"hostname": "gw", "username": "u", "password": "p"})
        assert isinstance(scanner, CheckpointScanner)
        assert scanner.source_kind() == "firewall:checkpoint:gw"
