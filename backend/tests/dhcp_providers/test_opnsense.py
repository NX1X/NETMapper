"""Tests for the OPNsense DHCP provider plugin.

Uses ``httpx.MockTransport`` so no real OPNsense firewall is required.

Covers:
  - Successful fetch returns parsed LeaseDicts (from a recorded fixture)
  - Auth failure (HTTP 401) surfaces ProviderError
  - Network timeout surfaces ProviderError
  - Missing extra_json defaults to verify_tls=True
  - test_connection returns {ok: True, detail contains N lease(s)} on success
  - test_connection returns {ok: False} on failure
  - State coercion: free/expired/abandoned all map to state='expired'
  - Lease missing address/hwaddr is silently skipped
  - Missing 'ends' field yields expires_at=None
  - Factory registration is present
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest

from netmapper.dhcp_providers.opnsense import (
    OpnsenseProvider,
    _normalize_mac,
    _parse_expires,
    _parse_lease,
    _LEASES_PATH,
)
from netmapper.dhcp_providers.base import ProviderError

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _source(
    hostname: str = "opnsense.local",
    port: int = 443,
    username: str = "apikey123",
    password: str = "apisecret456",
    extra_json: str | None = None,
) -> Any:
    src = MagicMock()
    src.hostname = hostname
    src.port = port
    src.username = username
    src.password_enc = password
    src.extra_json = extra_json
    return src


def _make_row(
    address: str = "192.168.1.42",
    hwaddr: str = "aa:bb:cc:dd:ee:ff",
    hostname: str = "my-host",
    state: str = "active",
    ends: str | None = "2026-05-28T12:00:00",
) -> dict:
    row: dict = {
        "address": address,
        "hwaddr": hwaddr,
        "hostname": hostname,
        "state": state,
    }
    if ends is not None:
        row["ends"] = ends
    return row


def _api_response(rows: list, row_count: int | None = None) -> dict:
    return {"rows": rows, "rowCount": row_count if row_count is not None else len(rows)}


def _handler_success(rows: list):
    body = _api_response(rows)

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == _LEASES_PATH:
            return httpx.Response(200, json=body)
        return httpx.Response(404)

    return handler


def _handler_auth_fail():
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"message": "Unauthorized"})

    return handler


def _handler_timeout():
    async def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timed out", request=request)

    return handler


def _patch_transport(transport: httpx.MockTransport):
    import unittest.mock as mock

    original_init = httpx.AsyncClient.__init__

    def patched_init(self_c, **kwargs):
        kwargs["transport"] = transport
        kwargs.pop("verify", None)
        original_init(self_c, verify=False, **kwargs)

    return mock.patch.object(httpx.AsyncClient, "__init__", patched_init)


# ---------------------------------------------------------------------------
# Unit tests - helpers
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
class TestParseExpires:
    def test_iso_with_t(self):
        dt = _parse_expires("2026-05-28T12:00:00")
        assert dt is not None
        assert dt.year == 2026

    def test_iso_with_space(self):
        dt = _parse_expires("2026-05-28 12:00:00")
        assert dt is not None

    def test_none_input(self):
        assert _parse_expires(None) is None

    def test_empty_string(self):
        assert _parse_expires("") is None


@pytest.mark.unit
class TestParseLeaseRow:
    def test_basic_parse(self):
        row = _make_row()
        result = _parse_lease(row)
        assert result is not None
        assert result["ip_address"] == "192.168.1.42"
        assert result["mac_address"] == "aa:bb:cc:dd:ee:ff"
        assert result["hostname"] == "my-host"
        assert result["state"] == "active"
        assert result["source"] == "opnsense"
        assert result["expires_at"] is not None

    def test_state_free_gives_expired(self):
        result = _parse_lease(_make_row(state="free"))
        assert result is not None
        assert result["state"] == "expired"

    def test_state_abandoned_gives_expired(self):
        result = _parse_lease(_make_row(state="abandoned"))
        assert result is not None
        assert result["state"] == "expired"

    def test_state_expired_gives_expired(self):
        result = _parse_lease(_make_row(state="expired"))
        assert result is not None
        assert result["state"] == "expired"

    def test_missing_address_returns_none(self):
        row = {"hwaddr": "aa:bb:cc:dd:ee:ff", "state": "active"}
        assert _parse_lease(row) is None

    def test_missing_hwaddr_returns_none(self):
        row = {"address": "10.0.0.1", "state": "active"}
        assert _parse_lease(row) is None

    def test_missing_ends_gives_none_expires(self):
        row = _make_row(ends=None)
        result = _parse_lease(row)
        assert result is not None
        assert result["expires_at"] is None


# ---------------------------------------------------------------------------
# Async provider tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.unit
class TestOpnsenseProviderFetchLeases:

    async def test_success_returns_parsed_leases(self):
        rows = [
            _make_row(),
            _make_row(
                address="192.168.1.43", hwaddr="bb:cc:dd:ee:ff:00", hostname="host2"
            ),
        ]
        transport = httpx.MockTransport(_handler_success(rows))
        provider = OpnsenseProvider()
        src = _source()

        with _patch_transport(transport):
            leases = await provider.fetch_leases(src)

        assert len(leases) == 2
        assert leases[0]["ip_address"] == "192.168.1.42"
        assert leases[0]["source"] == "opnsense"
        assert leases[1]["mac_address"] == "bb:cc:dd:ee:ff:00"

    async def test_auth_failure_401_raises_provider_error(self):
        transport = httpx.MockTransport(_handler_auth_fail())
        provider = OpnsenseProvider()
        src = _source()

        with _patch_transport(transport):
            with pytest.raises(ProviderError, match="401"):
                await provider.fetch_leases(src)

    async def test_network_timeout_raises_provider_error(self):
        transport = httpx.MockTransport(_handler_timeout())
        provider = OpnsenseProvider()
        src = _source()

        with _patch_transport(transport):
            with pytest.raises(ProviderError, match="network error"):
                await provider.fetch_leases(src)

    async def test_missing_extra_json_defaults_to_verify_tls_true(self):
        provider = OpnsenseProvider()
        src = _source(extra_json=None)
        assert provider._read_verify_tls(src) is True

    async def test_verify_tls_false_honoured(self):
        provider = OpnsenseProvider()
        src = _source(extra_json=json.dumps({"verify_tls": False}))
        assert provider._read_verify_tls(src) is False

    async def test_state_coercion_all_non_active_are_expired(self):
        rows = [
            _make_row(state="free"),
            _make_row(
                address="10.0.0.2", hwaddr="bb:cc:dd:ee:ff:00", state="abandoned"
            ),
            _make_row(address="10.0.0.3", hwaddr="cc:dd:ee:ff:00:11", state="expired"),
        ]
        transport = httpx.MockTransport(_handler_success(rows))
        provider = OpnsenseProvider()
        src = _source()

        with _patch_transport(transport):
            leases = await provider.fetch_leases(src)

        assert len(leases) == 3
        assert all(lease["state"] == "expired" for lease in leases)

    async def test_row_missing_address_skipped(self):
        rows = [
            {"hwaddr": "aa:bb:cc:dd:ee:ff", "state": "active"},  # no address
            _make_row(address="10.0.0.2", hwaddr="bb:cc:dd:ee:ff:00"),
        ]
        transport = httpx.MockTransport(_handler_success(rows))
        provider = OpnsenseProvider()
        src = _source()

        with _patch_transport(transport):
            leases = await provider.fetch_leases(src)

        assert len(leases) == 1
        assert leases[0]["ip_address"] == "10.0.0.2"

    async def test_missing_credentials_raises_provider_error(self):
        provider = OpnsenseProvider()
        src = _source(hostname="", username="", password="")
        with pytest.raises(ProviderError, match="requires hostname"):
            await provider.fetch_leases(src)


@pytest.mark.asyncio
@pytest.mark.unit
class TestOpnsenseProviderTestConnection:

    async def test_ok_true_with_count_summary(self):
        rows = [
            _make_row(),
            _make_row(address="192.168.1.43", hwaddr="bb:cc:dd:ee:ff:00"),
        ]
        transport = httpx.MockTransport(_handler_success(rows))
        provider = OpnsenseProvider()
        src = _source()

        with _patch_transport(transport):
            result = await provider.test_connection(src)

        assert result["ok"] is True
        assert "2" in result["detail"]

    async def test_ok_false_on_auth_failure(self):
        transport = httpx.MockTransport(_handler_auth_fail())
        provider = OpnsenseProvider()
        src = _source()

        with _patch_transport(transport):
            result = await provider.test_connection(src)

        assert result["ok"] is False
        assert "401" in result["detail"]


# ---------------------------------------------------------------------------
# Factory registration
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_opnsense_registered_in_factory():
    from netmapper.dhcp_providers.factory import DhcpProviderFactory

    assert "opnsense" in DhcpProviderFactory.known_kinds()


@pytest.mark.unit
def test_factory_creates_opnsense_provider():
    from netmapper.dhcp_providers.factory import DhcpProviderFactory

    provider = DhcpProviderFactory.create("opnsense")
    assert isinstance(provider, OpnsenseProvider)
