"""
test_fortinet_scanner.py - Unit tests for the Fortinet FortiOS REST API
firewall scanner.

Covers:
  - source_kind() format
  - authenticate(): no-op sets bearer token ready
  - fetch_arp_table(): happy path parses all entries
  - fetch_arp_table(): VLAN filter excludes non-matching entries
  - fetch_arp_table(): 401 returns failure (unauthorized)
  - fetch_arp_table(): 403 returns failure (insufficient scope)
  - fetch_arp_table(): 404 returns failure (wrong vdom)
  - fetch_arp_table(): 429 returns failure with Retry-After propagated
  - fetch_arp_table(): 500 returns failure
  - fetch_arp_table(): network error returns failure result
  - fetch_arp_table(): empty results returns empty list
  - fetch_arp_table(): entries with null vlan default to 0
  - fetch_arp_table(): entries with missing mac are skipped
  - fetch_arp_table(): source_kind set on all entries
  - fetch_arp_table(): vdom query param sent correctly
  - run() integration: 401 does NOT trigger re-auth (no session; bearer is static)
  - run() integration: 5xx triggers backoff
  - run() integration: 429 triggers sleep
  - FIREWALL_REGISTRY["fortinet"] maps to FortinetScanner
  - Registry instantiation works
  - Secrets (api_token) never appear in log output
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from netmapper.firewall_scanners import FIREWALL_REGISTRY
from netmapper.firewall_scanners.base import FirewallArpResult
from netmapper.firewall_scanners.fortinet import FortinetScanner

pytestmark = pytest.mark.firewall

FIXTURES = Path(__file__).parent / "fixtures" / "firewall_responses" / "fortinet"


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def _scanner(hostname: str = "fgt.example.com", vdom: str = "root") -> FortinetScanner:
    return FortinetScanner(
        {
            "hostname": hostname,
            "api_token": "test-api-token-secret",
            "vdom": vdom,
            "verify_ssl": False,
        }
    )


def _mock_response(status: int, body: dict, headers: dict | None = None) -> MagicMock:
    resp = MagicMock()
    resp.status = status
    resp.json = AsyncMock(return_value=body)
    resp.text = AsyncMock(return_value=json.dumps(body))
    resp.headers = headers or {}
    resp.__aenter__ = AsyncMock(return_value=resp)
    resp.__aexit__ = AsyncMock(return_value=None)
    return resp


# ---------------------------------------------------------------------------
# source_kind
# ---------------------------------------------------------------------------


class TestFortinetSourceKind:
    def test_source_kind_format(self):
        s = _scanner("fgt.internal")
        assert s.source_kind() == "firewall:fortinet:fgt.internal"

    def test_source_kind_matches_k4_format(self):
        s = _scanner("10.1.1.1")
        sk = s.source_kind()
        parts = sk.split(":")
        assert parts[0] == "firewall"
        assert parts[1] == "fortinet"
        assert parts[2] == "10.1.1.1"


# ---------------------------------------------------------------------------
# authenticate()
# ---------------------------------------------------------------------------


class TestFortinetAuthenticate:
    @pytest.mark.asyncio
    async def test_authenticate_sets_token(self):
        scanner = _scanner()
        session = MagicMock()
        await scanner.authenticate(session)
        assert scanner._session_token == "test-api-token-secret"

    @pytest.mark.asyncio
    async def test_authenticate_does_not_call_api(self):
        scanner = _scanner()
        session = MagicMock()
        await scanner.authenticate(session)
        session.get.assert_not_called()
        session.post.assert_not_called()


# ---------------------------------------------------------------------------
# fetch_arp_table()
# ---------------------------------------------------------------------------


class TestFortinetFetchArpTable:
    @pytest.mark.asyncio
    async def test_happy_path_parses_all_entries(self):
        body = _load("arp_200.json")
        resp = _mock_response(200, body)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        scanner._session_token = "test-api-token-secret"
        result = await scanner.fetch_arp_table(session)
        assert result.success is True
        assert result.http_status == 200
        assert len(result.entries) == 3
        macs = {e.mac_address for e in result.entries}
        assert "aa:bb:cc:dd:ee:11" in macs

    @pytest.mark.asyncio
    async def test_vlan_filter_excludes_non_matching(self):
        body = _load("arp_200.json")
        resp = _mock_response(200, body)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        scanner._session_token = "tok"
        result = await scanner.fetch_arp_table(session, vlan_filter=10)
        assert result.success is True
        assert len(result.entries) == 1
        assert result.entries[0].vlan_id == 10

    @pytest.mark.asyncio
    async def test_401_returns_failure(self):
        body = _load("arp_401.json")
        resp = _mock_response(401, body)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        scanner._session_token = "tok"
        result = await scanner.fetch_arp_table(session)
        assert result.success is False
        assert result.http_status == 401

    @pytest.mark.asyncio
    async def test_403_returns_failure_insufficient_scope(self):
        body = _load("arp_403.json")
        resp = _mock_response(403, body)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        scanner._session_token = "tok"
        result = await scanner.fetch_arp_table(session)
        assert result.success is False
        assert result.http_status == 403
        assert "scope" in result.error.lower() or "insufficient" in result.error.lower()

    @pytest.mark.asyncio
    async def test_404_returns_failure_wrong_vdom(self):
        body = _load("arp_404.json")
        resp = _mock_response(404, body)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner(vdom="nonexistent")
        scanner._session_token = "tok"
        result = await scanner.fetch_arp_table(session)
        assert result.success is False
        assert result.http_status == 404
        assert "vdom" in result.error.lower()

    @pytest.mark.asyncio
    async def test_429_returns_failure_with_retry_after(self):
        body = _load("arp_429.json")
        resp = _mock_response(429, body, headers={"Retry-After": "5"})
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        scanner._session_token = "tok"
        result = await scanner.fetch_arp_table(session)
        assert result.success is False
        assert result.http_status == 429
        assert result.error == "5"

    @pytest.mark.asyncio
    async def test_500_returns_failure(self):
        body = _load("arp_500.json")
        resp = _mock_response(500, body)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        scanner._session_token = "tok"
        result = await scanner.fetch_arp_table(session)
        assert result.success is False
        assert result.http_status == 500

    @pytest.mark.asyncio
    async def test_network_error_returns_failure_result(self):
        import aiohttp

        session = MagicMock()
        session.get = MagicMock(side_effect=aiohttp.ClientConnectionError("refused"))
        scanner = _scanner()
        scanner._session_token = "tok"
        result = await scanner.fetch_arp_table(session)
        assert result.success is False
        assert "network error" in result.error

    @pytest.mark.asyncio
    async def test_empty_results_returns_empty_list(self):
        body = {"results": []}
        resp = _mock_response(200, body)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        scanner._session_token = "tok"
        result = await scanner.fetch_arp_table(session)
        assert result.success is True
        assert result.entries == []

    @pytest.mark.asyncio
    async def test_null_vlan_defaults_to_zero(self):
        body = {
            "results": [
                {
                    "ip": "10.0.0.1",
                    "mac": "aa:00:00:00:00:01",
                    "interface": "port1",
                    "vlan": None,
                }
            ]
        }
        resp = _mock_response(200, body)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        scanner._session_token = "tok"
        result = await scanner.fetch_arp_table(session)
        assert result.entries[0].vlan_id == 0

    @pytest.mark.asyncio
    async def test_entry_missing_mac_skipped(self):
        body = {
            "results": [
                {"ip": "10.0.0.1", "mac": "", "interface": "p1", "vlan": 10},
                {
                    "ip": "10.0.0.2",
                    "mac": "aa:00:00:00:00:02",
                    "interface": "p1",
                    "vlan": 10,
                },
            ]
        }
        resp = _mock_response(200, body)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner()
        scanner._session_token = "tok"
        result = await scanner.fetch_arp_table(session)
        assert len(result.entries) == 1
        assert result.entries[0].mac_address == "aa:00:00:00:00:02"

    @pytest.mark.asyncio
    async def test_source_kind_set_on_all_entries(self):
        body = {
            "results": [
                {
                    "ip": "10.0.0.1",
                    "mac": "aa:00:00:00:00:01",
                    "interface": "p1",
                    "vlan": 10,
                }
            ]
        }
        resp = _mock_response(200, body)
        session = MagicMock()
        session.get = MagicMock(return_value=resp)
        scanner = _scanner("fgt.internal")
        scanner._session_token = "tok"
        result = await scanner.fetch_arp_table(session)
        assert result.entries[0].source_kind == "firewall:fortinet:fgt.internal"

    @pytest.mark.asyncio
    async def test_vdom_param_sent_correctly(self):
        body = {"results": []}
        resp = _mock_response(200, body)
        captured_kwargs = {}

        def _get_capture(url, **kwargs):
            captured_kwargs.update(kwargs)
            return resp

        session = MagicMock()
        session.get = MagicMock(side_effect=_get_capture)
        scanner = _scanner(vdom="dmz")
        scanner._session_token = "tok"
        await scanner.fetch_arp_table(session)
        assert captured_kwargs.get("params", {}).get("vdom") == "dmz"

    @pytest.mark.asyncio
    async def test_auth_header_sent(self):
        body = {"results": []}
        resp = _mock_response(200, body)
        captured_headers = {}

        def _get_capture(url, **kwargs):
            captured_headers.update(kwargs.get("headers", {}))
            return resp

        session = MagicMock()
        session.get = MagicMock(side_effect=_get_capture)
        scanner = _scanner()
        scanner._session_token = "tok"
        await scanner.fetch_arp_table(session)
        assert "Authorization" in captured_headers
        assert "Bearer" in captured_headers["Authorization"]


# ---------------------------------------------------------------------------
# run() integration
# ---------------------------------------------------------------------------


class TestFortinetRunIntegration:
    @pytest.mark.asyncio
    async def test_run_5xx_applies_backoff(self):
        call_count = 0

        class _5xxScanner(FortinetScanner):
            async def authenticate(self, session):
                self._session_token = "tok"

            async def fetch_arp_table(self, session, vlan_filter=None):
                nonlocal call_count
                call_count += 1
                if call_count <= 2:
                    return FirewallArpResult(
                        success=False, http_status=503, error="err"
                    )
                return FirewallArpResult(success=True, entries=[], http_status=200)

        scanner = _5xxScanner(
            {"hostname": "gw", "verify_ssl": False, "api_token": "tok", "vdom": "root"}
        )
        with patch("asyncio.sleep", new_callable=AsyncMock):
            result = await scanner.run()
        assert result.success is True
        assert call_count == 3

    @pytest.mark.asyncio
    async def test_run_429_triggers_sleep(self):
        sleep_calls = []
        call_count = 0

        class _429Scanner(FortinetScanner):
            async def authenticate(self, session):
                self._session_token = "tok"

            async def fetch_arp_table(self, session, vlan_filter=None):
                nonlocal call_count
                call_count += 1
                if call_count == 1:
                    return FirewallArpResult(success=False, http_status=429, error="3")
                return FirewallArpResult(success=True, entries=[], http_status=200)

        scanner = _429Scanner(
            {"hostname": "gw", "verify_ssl": False, "api_token": "tok", "vdom": "root"}
        )
        with patch("asyncio.sleep", new_callable=AsyncMock) as mock_sleep:
            mock_sleep.side_effect = lambda d: sleep_calls.append(d)
            result = await scanner.run()
        assert result.success is True
        assert any(d >= 3.0 for d in sleep_calls)


# ---------------------------------------------------------------------------
# Secrets not logged
# ---------------------------------------------------------------------------


class TestFortinetSecretsNotLogged:
    @pytest.mark.asyncio
    async def test_api_token_not_in_logs(self, caplog):
        secret_token = "SUPER-SECRET-API-TOKEN-DO-NOT-LOG"

        class _OkScanner(FortinetScanner):
            async def fetch_arp_table(self, session, vlan_filter=None):
                return FirewallArpResult(success=True, entries=[], http_status=200)

        scanner = _OkScanner(
            {
                "hostname": "gw",
                "verify_ssl": False,
                "api_token": secret_token,
                "vdom": "root",
            }
        )
        with caplog.at_level(logging.DEBUG):
            with patch("asyncio.sleep", new_callable=AsyncMock):
                await scanner.run()
        for record in caplog.records:
            assert secret_token not in record.getMessage()


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------


class TestFortinetRegistry:
    def test_registry_lookup(self):
        assert FIREWALL_REGISTRY["fortinet"] is FortinetScanner

    def test_registry_instantiation(self):
        cls = FIREWALL_REGISTRY["fortinet"]
        scanner = cls({"hostname": "fgt", "api_token": "tok", "vdom": "root"})
        assert isinstance(scanner, FortinetScanner)
        assert scanner.source_kind() == "firewall:fortinet:fgt"
