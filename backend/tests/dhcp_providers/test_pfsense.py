"""Tests for the pfSense DHCP provider plugin.

Uses ``httpx.MockTransport`` so no real pfSense firewall is required.

Covers:
  - Successful fetch returns parsed LeaseDicts (from a recorded fixture)
  - Auth failure (HTTP 401) surfaces ProviderError
  - Network timeout surfaces ProviderError
  - Missing extra_json defaults to verify_tls=True
  - test_connection returns {ok: True, detail contains N lease(s)} on success
  - test_connection returns {ok: False} on failure
  - State coercion: act != 'active' yields state='expired'
  - Lease missing ip/mac is silently skipped
  - Missing 'end' field yields expires_at=None
  - Factory registration is present
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest

from netmapper.dhcp_providers.pfsense import (
    PfsenseProvider,
    _normalize_mac,
    _parse_expires,
    _parse_lease,
)
from netmapper.dhcp_providers.base import ProviderError

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _source(
    hostname: str = "pfsense.local",
    port: int = 443,
    username: str = "admin",
    password: str = "secret",
    extra_json: str | None = None,
) -> Any:
    """Return a minimal mock DhcpSource-like object."""
    src = MagicMock()
    src.hostname = hostname
    src.port = port
    src.username = username
    src.password_enc = password
    src.extra_json = extra_json
    return src


def _make_lease_raw(
    ip: str = "192.168.1.42",
    mac: str = "aa:bb:cc:dd:ee:ff",
    hostname: str = "my-host",
    act: str = "active",
    end: str | None = "2026-05-28T12:00:00",
) -> dict:
    """Build a pfSense-style raw lease dict."""
    raw: dict = {"ip": ip, "mac": mac, "hostname": hostname, "act": act}
    if end is not None:
        raw["end"] = end
    return raw


def _xmlrpc_response_ok(json_payload: str) -> str:
    """Wrap a JSON string in a minimal XML-RPC methodResponse."""
    escaped = (
        json_payload.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    )
    return (
        "<?xml version='1.0' encoding='UTF-8'?>"
        "<methodResponse><params><param><value>"
        f"<string>{escaped}</string>"
        "</value></param></params></methodResponse>"
    )


def _handler_success(leases: list):
    """Return an async handler that serves a valid XML-RPC response."""
    body = _xmlrpc_response_ok(json.dumps(leases))

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/xmlrpc.php":
            return httpx.Response(200, text=body, headers={"Content-Type": "text/xml"})
        return httpx.Response(404)

    return handler


def _handler_auth_fail():
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text="Unauthorized")

    return handler


def _handler_timeout():
    async def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timed out", request=request)

    return handler


def _patch_transport(transport: httpx.MockTransport):
    """Context-manager factory: patch httpx.AsyncClient to use mock transport."""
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
        assert dt.month == 5

    def test_none_input(self):
        assert _parse_expires(None) is None

    def test_empty_string(self):
        assert _parse_expires("") is None

    def test_unparseable_string(self):
        assert _parse_expires("not-a-date") is None


@pytest.mark.unit
class TestParseLease:
    def test_basic_parse(self):
        raw = _make_lease_raw()
        result = _parse_lease(raw)
        assert result is not None
        assert result["ip_address"] == "192.168.1.42"
        assert result["mac_address"] == "aa:bb:cc:dd:ee:ff"
        assert result["hostname"] == "my-host"
        assert result["state"] == "active"
        assert result["source"] == "pfsense"
        assert result["expires_at"] is not None

    def test_act_expired_gives_state_expired(self):
        raw = _make_lease_raw(act="expired")
        result = _parse_lease(raw)
        assert result is not None
        assert result["state"] == "expired"

    def test_act_free_gives_state_expired(self):
        raw = _make_lease_raw(act="free")
        result = _parse_lease(raw)
        assert result is not None
        assert result["state"] == "expired"

    def test_missing_ip_returns_none(self):
        assert _parse_lease({"mac": "aa:bb:cc:dd:ee:ff", "act": "active"}) is None

    def test_missing_mac_returns_none(self):
        assert _parse_lease({"ip": "10.0.0.1", "act": "active"}) is None

    def test_missing_end_gives_none_expires(self):
        raw = _make_lease_raw(end=None)
        result = _parse_lease(raw)
        assert result is not None
        assert result["expires_at"] is None


# ---------------------------------------------------------------------------
# Async provider tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.unit
class TestPfsenseProviderFetchLeases:

    async def test_success_returns_parsed_leases(self):
        raw_leases = [
            _make_lease_raw(),
            _make_lease_raw(
                ip="192.168.1.43", mac="bb:cc:dd:ee:ff:00", hostname="host2"
            ),
        ]
        transport = httpx.MockTransport(_handler_success(raw_leases))
        provider = PfsenseProvider()
        src = _source()

        with _patch_transport(transport):
            leases = await provider.fetch_leases(src)

        assert len(leases) == 2
        assert leases[0]["ip_address"] == "192.168.1.42"
        assert leases[0]["source"] == "pfsense"
        assert leases[1]["mac_address"] == "bb:cc:dd:ee:ff:00"

    async def test_auth_failure_401_raises_provider_error(self):
        transport = httpx.MockTransport(_handler_auth_fail())
        provider = PfsenseProvider()
        src = _source()

        with _patch_transport(transport):
            with pytest.raises(ProviderError, match="401"):
                await provider.fetch_leases(src)

    async def test_network_timeout_raises_provider_error(self):
        transport = httpx.MockTransport(_handler_timeout())
        provider = PfsenseProvider()
        src = _source()

        with _patch_transport(transport):
            with pytest.raises(ProviderError, match="network error"):
                await provider.fetch_leases(src)

    async def test_missing_extra_json_defaults_to_verify_tls_true(self):
        provider = PfsenseProvider()
        src = _source(extra_json=None)
        assert provider._read_verify_tls(src) is True

    async def test_verify_tls_false_honoured(self):
        provider = PfsenseProvider()
        src = _source(extra_json=json.dumps({"verify_tls": False}))
        assert provider._read_verify_tls(src) is False

    async def test_state_coercion_non_active_is_expired(self):
        raw_leases = [
            _make_lease_raw(act="free"),
            _make_lease_raw(
                ip="192.168.1.43", mac="bb:cc:dd:ee:ff:00", act="abandoned"
            ),
        ]
        transport = httpx.MockTransport(_handler_success(raw_leases))
        provider = PfsenseProvider()
        src = _source()

        with _patch_transport(transport):
            leases = await provider.fetch_leases(src)

        assert all(lease["state"] == "expired" for lease in leases)

    async def test_lease_missing_ip_skipped(self):
        raw_leases = [
            {"mac": "aa:bb:cc:dd:ee:ff", "act": "active"},  # no ip
            _make_lease_raw(ip="10.0.0.2", mac="bb:cc:dd:ee:ff:00"),
        ]
        transport = httpx.MockTransport(_handler_success(raw_leases))
        provider = PfsenseProvider()
        src = _source()

        with _patch_transport(transport):
            leases = await provider.fetch_leases(src)

        assert len(leases) == 1
        assert leases[0]["ip_address"] == "10.0.0.2"

    async def test_missing_credentials_raises_provider_error(self):
        provider = PfsenseProvider()
        src = _source(hostname="", username="", password="")
        with pytest.raises(ProviderError, match="requires hostname"):
            await provider.fetch_leases(src)


@pytest.mark.asyncio
@pytest.mark.unit
class TestPfsenseProviderTestConnection:

    async def test_ok_true_with_count_summary(self):
        raw_leases = [
            _make_lease_raw(),
            _make_lease_raw(ip="192.168.1.43", mac="bb:cc:dd:ee:ff:00"),
        ]
        transport = httpx.MockTransport(_handler_success(raw_leases))
        provider = PfsenseProvider()
        src = _source()

        with _patch_transport(transport):
            result = await provider.test_connection(src)

        assert result["ok"] is True
        assert "2" in result["detail"]

    async def test_ok_false_on_failure(self):
        transport = httpx.MockTransport(_handler_auth_fail())
        provider = PfsenseProvider()
        src = _source()

        with _patch_transport(transport):
            result = await provider.test_connection(src)

        assert result["ok"] is False
        assert "401" in result["detail"]


# ---------------------------------------------------------------------------
# Factory registration
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_pfsense_registered_in_factory():
    from netmapper.dhcp_providers.factory import DhcpProviderFactory

    assert "pfsense" in DhcpProviderFactory.known_kinds()


@pytest.mark.unit
def test_factory_creates_pfsense_provider():
    from netmapper.dhcp_providers.factory import DhcpProviderFactory

    provider = DhcpProviderFactory.create("pfsense")
    assert isinstance(provider, PfsenseProvider)
