"""
test_firewall_base.py - Unit tests for the FirewallScanner ABC and
FirewallArpResult dataclass.

Covers:
  1. FirewallArpResult dataclass: fields, defaults, success/failure states.
  2. FirewallScanner: init contract, source_kind() format.
  3. Retry runner: 401 -> re-auth + retry once; second 401 = permanent.
  4. Retry runner: 5xx exponential backoff, max 3 retries.
  5. Retry runner: network error treated as retriable.
  6. Retry runner: 429 with Retry-After respected.
  7. Retry runner: 400/403 permanent failure.
  8. Secrets in config are never logged.
"""

from __future__ import annotations

import logging
from datetime import datetime
from unittest.mock import AsyncMock, patch

import pytest

from netmapper.arp_resolver import ArpEntry
from netmapper.firewall_scanners.base import FirewallArpResult, FirewallScanner

pytestmark = pytest.mark.firewall


# ---------------------------------------------------------------------------
# Minimal concrete scanner for testing the base class mechanics.
# ---------------------------------------------------------------------------


class _FakeScanner(FirewallScanner):
    vendor_name = "fake"

    def __init__(self, config: dict, fetch_results: list) -> None:
        super().__init__(config)
        self._fetch_results = list(fetch_results)
        self._auth_call_count = 0

    async def authenticate(self, session) -> None:
        self._auth_call_count += 1
        self._session_token = "fake-token"

    async def fetch_arp_table(self, session, vlan_filter=None) -> FirewallArpResult:
        if self._fetch_results:
            return self._fetch_results.pop(0)
        return FirewallArpResult(success=False, error="no more results")


def _entry(mac: str = "aa:bb:cc:dd:ee:ff", vlan: int = 10) -> ArpEntry:
    return ArpEntry(
        mac_address=mac,
        ip_address="10.0.0.1",
        vlan_id=vlan,
        source_kind="firewall:fake:gw01",
        observed_at=datetime(2026, 6, 12),
    )


# ---------------------------------------------------------------------------
# 1. FirewallArpResult dataclass
# ---------------------------------------------------------------------------


class TestFirewallArpResult:
    def test_success_result_defaults(self):
        r = FirewallArpResult(success=True)
        assert r.success is True
        assert r.entries == []
        assert r.http_status is None
        assert r.error is None
        assert r.retry_count == 0

    def test_failure_result(self):
        r = FirewallArpResult(
            success=False,
            http_status=500,
            error="server error",
            retry_count=3,
        )
        assert r.success is False
        assert r.http_status == 500
        assert r.error == "server error"
        assert r.retry_count == 3

    def test_entries_populated(self):
        e = _entry()
        r = FirewallArpResult(success=True, entries=[e], http_status=200)
        assert len(r.entries) == 1
        assert r.entries[0].mac_address == "aa:bb:cc:dd:ee:ff"

    def test_entries_default_is_empty_list_not_shared(self):
        r1 = FirewallArpResult(success=True)
        r2 = FirewallArpResult(success=True)
        r1.entries.append(_entry())
        assert len(r2.entries) == 0


# ---------------------------------------------------------------------------
# 2. FirewallScanner base: init + source_kind
# ---------------------------------------------------------------------------


class TestFirewallScannerBase:
    def test_init_stores_config(self):
        scanner = _FakeScanner({"hostname": "gw01", "password": "secret"}, [])
        assert scanner.config["hostname"] == "gw01"
        assert scanner._session_token is None

    def test_source_kind_format(self):
        scanner = _FakeScanner({"hostname": "checkpoint-gw.example.com"}, [])
        sk = scanner.source_kind()
        assert sk == "firewall:fake:checkpoint-gw.example.com"

    def test_source_kind_missing_hostname(self):
        scanner = _FakeScanner({}, [])
        sk = scanner.source_kind()
        assert sk == "firewall:fake:unknown"

    def test_vendor_name_class_attr(self):
        assert _FakeScanner.vendor_name == "fake"


# ---------------------------------------------------------------------------
# 3. Retry runner: happy path
# ---------------------------------------------------------------------------


class TestRetryRunnerHappyPath:
    @pytest.mark.asyncio
    async def test_success_returns_immediately(self):
        result = FirewallArpResult(success=True, entries=[_entry()], http_status=200)
        scanner = _FakeScanner({"hostname": "gw", "verify_ssl": False}, [result])
        with patch("asyncio.sleep", new_callable=AsyncMock):
            out = await scanner.run()
        assert out.success is True
        assert out.retry_count == 0
        assert len(out.entries) == 1


# ---------------------------------------------------------------------------
# 4. Retry runner: 401 re-auth
# ---------------------------------------------------------------------------


class TestRetryRunner401:
    @pytest.mark.asyncio
    async def test_401_triggers_reauth_and_retry_succeeds(self):
        fail = FirewallArpResult(success=False, http_status=401, error="expired")
        ok = FirewallArpResult(success=True, entries=[_entry()], http_status=200)
        scanner = _FakeScanner({"hostname": "gw", "verify_ssl": False}, [fail, ok])
        with patch("asyncio.sleep", new_callable=AsyncMock):
            out = await scanner.run()
        assert out.success is True
        assert scanner._auth_call_count == 2

    @pytest.mark.asyncio
    async def test_second_401_permanent_failure(self):
        fail1 = FirewallArpResult(success=False, http_status=401, error="expired")
        fail2 = FirewallArpResult(success=False, http_status=401, error="expired")
        scanner = _FakeScanner({"hostname": "gw", "verify_ssl": False}, [fail1, fail2])
        with patch("asyncio.sleep", new_callable=AsyncMock):
            out = await scanner.run()
        assert out.success is False
        assert out.http_status == 401


# ---------------------------------------------------------------------------
# 5. Retry runner: 5xx backoff
# ---------------------------------------------------------------------------


class TestRetryRunner5xx:
    @pytest.mark.asyncio
    async def test_5xx_retries_up_to_max(self):
        results = [
            FirewallArpResult(success=False, http_status=500, error="err"),
            FirewallArpResult(success=False, http_status=503, error="err"),
            FirewallArpResult(success=False, http_status=502, error="err"),
            FirewallArpResult(success=False, http_status=500, error="err"),
        ]
        scanner = _FakeScanner({"hostname": "gw", "verify_ssl": False}, results)
        with patch("asyncio.sleep", new_callable=AsyncMock):
            out = await scanner.run()
        assert out.success is False
        assert out.retry_count == 3

    @pytest.mark.asyncio
    async def test_5xx_succeeds_on_third_retry(self):
        results = [
            FirewallArpResult(success=False, http_status=503, error="err"),
            FirewallArpResult(success=False, http_status=503, error="err"),
            FirewallArpResult(success=True, entries=[_entry()], http_status=200),
        ]
        scanner = _FakeScanner({"hostname": "gw", "verify_ssl": False}, results)
        with patch("asyncio.sleep", new_callable=AsyncMock):
            out = await scanner.run()
        assert out.success is True
        assert out.retry_count == 2


# ---------------------------------------------------------------------------
# 6. Retry runner: network errors
# ---------------------------------------------------------------------------


class TestRetryRunnerNetworkErrors:
    @pytest.mark.asyncio
    async def test_network_error_retried_up_to_max(self):
        import aiohttp

        class _ErrorScanner(_FakeScanner):
            def __init__(self):
                super().__init__({"hostname": "gw", "verify_ssl": False}, [])
                self._call_count = 0

            async def fetch_arp_table(self, session, vlan_filter=None):
                self._call_count += 1
                raise aiohttp.ClientConnectionError("connection refused")

        scanner = _ErrorScanner()
        with patch("asyncio.sleep", new_callable=AsyncMock):
            out = await scanner.run()
        assert out.success is False
        assert "network error" in out.error
        assert scanner._call_count == 4  # initial + 3 retries

    @pytest.mark.asyncio
    async def test_network_error_then_success(self):
        import aiohttp

        call_count = 0
        ok = FirewallArpResult(success=True, entries=[_entry()], http_status=200)

        class _PartialErrorScanner(_FakeScanner):
            async def fetch_arp_table(self, session, vlan_filter=None):
                nonlocal call_count
                call_count += 1
                if call_count == 1:
                    raise aiohttp.ClientConnectionError("connection reset")
                return ok

        scanner = _PartialErrorScanner({"hostname": "gw", "verify_ssl": False}, [])
        with patch("asyncio.sleep", new_callable=AsyncMock):
            out = await scanner.run()
        assert out.success is True


# ---------------------------------------------------------------------------
# 7. Retry runner: 429 rate limit
# ---------------------------------------------------------------------------


class TestRetryRunner429:
    @pytest.mark.asyncio
    async def test_429_respects_retry_after(self):
        rate_limit = FirewallArpResult(success=False, http_status=429, error="2")
        ok = FirewallArpResult(success=True, entries=[_entry()], http_status=200)
        scanner = _FakeScanner(
            {"hostname": "gw", "verify_ssl": False}, [rate_limit, ok]
        )
        sleep_calls = []
        with patch("asyncio.sleep", new_callable=AsyncMock) as mock_sleep:
            mock_sleep.side_effect = lambda d: sleep_calls.append(d)
            out = await scanner.run()
        assert out.success is True
        assert any(d >= 2.0 for d in sleep_calls)

    @pytest.mark.asyncio
    async def test_429_default_delay_when_no_retry_after(self):
        rate_limit = FirewallArpResult(success=False, http_status=429, error=None)
        ok = FirewallArpResult(success=True, entries=[_entry()], http_status=200)
        scanner = _FakeScanner(
            {"hostname": "gw", "verify_ssl": False}, [rate_limit, ok]
        )
        sleep_calls = []
        with patch("asyncio.sleep", new_callable=AsyncMock) as mock_sleep:
            mock_sleep.side_effect = lambda d: sleep_calls.append(d)
            out = await scanner.run()
        assert out.success is True
        assert any(d >= 1.0 for d in sleep_calls)


# ---------------------------------------------------------------------------
# 8. Retry runner: permanent failures (400, 403)
# ---------------------------------------------------------------------------


class TestRetryRunnerPermanentFailure:
    @pytest.mark.asyncio
    async def test_400_no_retry(self):
        fail = FirewallArpResult(success=False, http_status=400, error="bad request")
        scanner = _FakeScanner({"hostname": "gw", "verify_ssl": False}, [fail])
        with patch("asyncio.sleep", new_callable=AsyncMock):
            out = await scanner.run()
        assert out.success is False
        assert out.http_status == 400
        assert out.retry_count == 0

    @pytest.mark.asyncio
    async def test_403_no_retry(self):
        fail = FirewallArpResult(success=False, http_status=403, error="forbidden")
        scanner = _FakeScanner({"hostname": "gw", "verify_ssl": False}, [fail])
        with patch("asyncio.sleep", new_callable=AsyncMock):
            out = await scanner.run()
        assert out.success is False
        assert out.http_status == 403
        assert out.retry_count == 0


# ---------------------------------------------------------------------------
# 9. Secrets never logged
# ---------------------------------------------------------------------------


class TestSecretsNotLogged:
    @pytest.mark.asyncio
    async def test_password_not_in_log_output(self, caplog):
        secret = "super-secret-password-xyz"
        result = FirewallArpResult(success=True, entries=[], http_status=200)
        scanner = _FakeScanner(
            {"hostname": "gw", "password": secret, "verify_ssl": False}, [result]
        )
        with caplog.at_level(logging.DEBUG):
            with patch("asyncio.sleep", new_callable=AsyncMock):
                await scanner.run()
        for record in caplog.records:
            assert secret not in record.getMessage()
