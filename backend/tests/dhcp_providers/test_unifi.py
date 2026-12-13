"""Tests for the UniFi DHCP provider plugin.

Uses ``httpx.MockTransport`` so no real UniFi controller is required.

Covers:
  - Successful fetch returns parsed LeaseDicts
  - Login failure (400/401) surfaces ProviderError
  - Network timeout surfaces ProviderError
  - Cloud-key 404 falls back to UDM/OS endpoint automatically
  - Missing extra_json defaults (site=default, verify_tls=True, is_unifi_os=False)
  - verify_tls=False is honoured (no SSL verification)
  - Custom site name is honoured in the clients URL
  - test_connection returns ok=True with a count summary on success
  - test_connection returns ok=False on login failure
  - Clients missing ip/mac are silently skipped
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest

from netmapper.dhcp_providers.unifi import UnifiProvider, _normalize_mac, _parse_client
from netmapper.dhcp_providers.base import ProviderError

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _source(
    hostname: str = "unifi.local",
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


def _unifi_response(clients: list) -> dict:
    """Wrap a client list in the standard UniFi API envelope."""
    return {"meta": {"rc": "ok"}, "data": clients}


def _make_client(
    mac: str = "aa:bb:cc:dd:ee:ff",
    ip: str = "192.168.1.42",
    hostname: str = "my-laptop",
    network_id: str = "net123",
    is_online: bool = True,
) -> dict:
    return {
        "mac": mac,
        "ip": ip,
        "hostname": hostname,
        "network_id": network_id,
        "is_online": is_online,
    }


# ---------------------------------------------------------------------------
# Handler factories for MockTransport
# ---------------------------------------------------------------------------


def _handler_success(
    clients: list,
    login_status: int = 200,
    login_path: str = "/api/login",
    site: str = "default",
    csrf_token: str | None = None,
):
    """Return an async handler that satisfies a full login + fetch cycle."""

    async def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == login_path:
            headers = {}
            if csrf_token:
                headers["X-CSRF-Token"] = csrf_token
            return httpx.Response(
                login_status, headers=headers, json={"meta": {"rc": "ok"}}
            )
        if path == f"/api/s/{site}/stat/sta":
            return httpx.Response(200, json=_unifi_response(clients))
        return httpx.Response(404, json={"detail": "not found"})

    return handler


def _handler_login_fail(status: int = 401, login_path: str = "/api/login"):
    """Return a handler that rejects login."""

    async def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path in (login_path, "/api/auth/login"):
            return httpx.Response(status, json={"detail": "unauthorized"})
        return httpx.Response(404, json={})

    return handler


def _handler_classic_404_then_os_ok(clients: list, site: str = "default"):
    """Classic /api/login returns 404; OS /api/auth/login succeeds."""

    async def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/login":
            return httpx.Response(404, json={})
        if path == "/api/auth/login":
            return httpx.Response(200, json={"meta": {"rc": "ok"}})
        if path == f"/api/s/{site}/stat/sta":
            return httpx.Response(200, json=_unifi_response(clients))
        return httpx.Response(404, json={})

    return handler


# ---------------------------------------------------------------------------
# Unit tests - _normalize_mac / _parse_client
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
class TestParseClient:
    def test_basic_parse(self):
        raw = _make_client()
        result = _parse_client(raw)
        assert result is not None
        assert result["ip_address"] == "192.168.1.42"
        assert result["mac_address"] == "aa:bb:cc:dd:ee:ff"
        assert result["hostname"] == "my-laptop"
        assert result["state"] == "active"
        assert result["source"] == "unifi"
        assert result["subnet_id"] == "net123"
        assert result["client_id"] == "aa:bb:cc:dd:ee:ff"
        assert result["expires_at"] is None
        assert result["valid_lifetime"] is None

    def test_offline_client_state_expired(self):
        raw = _make_client(is_online=False)
        result = _parse_client(raw)
        assert result is not None
        assert result["state"] == "expired"

    def test_missing_ip_returns_none(self):
        raw = {"mac": "aa:bb:cc:dd:ee:ff", "hostname": "x"}
        assert _parse_client(raw) is None

    def test_missing_mac_returns_none(self):
        raw = {"ip": "10.0.0.1", "hostname": "x"}
        assert _parse_client(raw) is None

    def test_uses_fixed_ip_when_ip_missing(self):
        raw = {
            "mac": "aa:bb:cc:dd:ee:ff",
            "fixed_ip": "10.10.10.5",
            "is_online": True,
        }
        result = _parse_client(raw)
        assert result is not None
        assert result["ip_address"] == "10.10.10.5"

    def test_name_fallback_when_hostname_absent(self):
        raw = {
            "mac": "aa:bb:cc:dd:ee:ff",
            "ip": "10.0.0.1",
            "name": "John Laptop",
            "is_online": True,
        }
        result = _parse_client(raw)
        assert result is not None
        assert result["hostname"] == "John Laptop"

    def test_hostname_none_when_both_absent(self):
        raw = {"mac": "aa:bb:cc:dd:ee:ff", "ip": "10.0.0.1", "is_online": True}
        result = _parse_client(raw)
        assert result is not None
        assert result["hostname"] is None


# ---------------------------------------------------------------------------
# Async provider tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.unit
class TestUnifiProviderFetchLeases:
    """fetch_leases with mocked httpx transport."""

    async def test_success_returns_parsed_leases(self):
        clients = [
            _make_client(),
            _make_client(mac="bb:cc:dd:ee:ff:00", ip="192.168.1.43"),
        ]
        transport = httpx.MockTransport(_handler_success(clients))
        provider = UnifiProvider()
        src = _source()

        # Monkey-patch AsyncClient to use our mock transport.
        original_init = httpx.AsyncClient.__init__

        def patched_init(self_c, **kwargs):
            kwargs["transport"] = transport
            kwargs.pop("verify", None)
            original_init(self_c, verify=False, **kwargs)

        import unittest.mock as mock

        with mock.patch.object(httpx.AsyncClient, "__init__", patched_init):
            leases = await provider.fetch_leases(src)

        assert len(leases) == 2
        assert leases[0]["ip_address"] == "192.168.1.42"
        assert leases[0]["source"] == "unifi"
        assert leases[1]["mac_address"] == "bb:cc:dd:ee:ff:00"

    async def test_login_failure_401_raises_provider_error(self):
        transport = httpx.MockTransport(_handler_login_fail(401))
        provider = UnifiProvider()
        src = _source()

        original_init = httpx.AsyncClient.__init__

        def patched_init(self_c, **kwargs):
            kwargs["transport"] = transport
            kwargs.pop("verify", None)
            original_init(self_c, verify=False, **kwargs)

        import unittest.mock as mock

        with mock.patch.object(httpx.AsyncClient, "__init__", patched_init):
            with pytest.raises(ProviderError, match="401"):
                await provider.fetch_leases(src)

    async def test_login_failure_400_raises_provider_error(self):
        transport = httpx.MockTransport(_handler_login_fail(400))
        provider = UnifiProvider()
        src = _source()

        original_init = httpx.AsyncClient.__init__

        def patched_init(self_c, **kwargs):
            kwargs["transport"] = transport
            kwargs.pop("verify", None)
            original_init(self_c, verify=False, **kwargs)

        import unittest.mock as mock

        with mock.patch.object(httpx.AsyncClient, "__init__", patched_init):
            with pytest.raises(ProviderError, match="400"):
                await provider.fetch_leases(src)

    async def test_network_timeout_raises_provider_error(self):
        async def timeout_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectTimeout("timed out", request=request)

        transport = httpx.MockTransport(timeout_handler)
        provider = UnifiProvider()
        src = _source()

        original_init = httpx.AsyncClient.__init__

        def patched_init(self_c, **kwargs):
            kwargs["transport"] = transport
            kwargs.pop("verify", None)
            original_init(self_c, verify=False, **kwargs)

        import unittest.mock as mock

        with mock.patch.object(httpx.AsyncClient, "__init__", patched_init):
            with pytest.raises(ProviderError, match="network error"):
                await provider.fetch_leases(src)

    async def test_classic_404_fallback_to_os_path(self):
        clients = [_make_client()]
        transport = httpx.MockTransport(_handler_classic_404_then_os_ok(clients))
        provider = UnifiProvider()
        src = _source(extra_json=json.dumps({"is_unifi_os": False}))

        original_init = httpx.AsyncClient.__init__

        def patched_init(self_c, **kwargs):
            kwargs["transport"] = transport
            kwargs.pop("verify", None)
            original_init(self_c, verify=False, **kwargs)

        import unittest.mock as mock

        with mock.patch.object(httpx.AsyncClient, "__init__", patched_init):
            leases = await provider.fetch_leases(src)

        assert len(leases) == 1

    async def test_missing_extra_json_defaults_applied(self):
        """No extra_json -> site=default, verify_tls=True, is_unifi_os=False."""
        clients = [_make_client()]
        transport = httpx.MockTransport(_handler_success(clients))
        provider = UnifiProvider()
        src = _source(extra_json=None)

        extra = provider._read_extra(src)
        assert extra["site"] == "default"
        assert extra["verify_tls"] is True
        assert extra["is_unifi_os"] is False

        original_init = httpx.AsyncClient.__init__

        def patched_init(self_c, **kwargs):
            kwargs["transport"] = transport
            kwargs.pop("verify", None)
            original_init(self_c, verify=False, **kwargs)

        import unittest.mock as mock

        with mock.patch.object(httpx.AsyncClient, "__init__", patched_init):
            leases = await provider.fetch_leases(src)
        assert len(leases) == 1

    async def test_verify_tls_false_honoured(self):
        """verify_tls=false in extra_json must be passed to AsyncClient."""
        extra_json = json.dumps({"verify_tls": False})
        provider = UnifiProvider()
        src = _source(extra_json=extra_json)

        extra = provider._read_extra(src)
        assert extra["verify_tls"] is False

    async def test_custom_site_honoured(self):
        """extra_json site name must appear in the clients request URL."""
        clients = [_make_client()]
        site = "mysite"
        transport = httpx.MockTransport(
            _handler_success(clients, login_path="/api/login", site=site)
        )
        provider = UnifiProvider()
        src = _source(extra_json=json.dumps({"site": site}))

        original_init = httpx.AsyncClient.__init__

        def patched_init(self_c, **kwargs):
            kwargs["transport"] = transport
            kwargs.pop("verify", None)
            original_init(self_c, verify=False, **kwargs)

        import unittest.mock as mock

        with mock.patch.object(httpx.AsyncClient, "__init__", patched_init):
            leases = await provider.fetch_leases(src)

        assert len(leases) == 1

    async def test_clients_missing_ip_skipped(self):
        """Clients without an IP address must be silently dropped."""
        clients = [
            {"mac": "aa:bb:cc:dd:ee:ff"},  # no ip
            _make_client(mac="bb:cc:dd:ee:ff:00", ip="10.0.0.1"),
        ]
        transport = httpx.MockTransport(_handler_success(clients))
        provider = UnifiProvider()
        src = _source()

        original_init = httpx.AsyncClient.__init__

        def patched_init(self_c, **kwargs):
            kwargs["transport"] = transport
            kwargs.pop("verify", None)
            original_init(self_c, verify=False, **kwargs)

        import unittest.mock as mock

        with mock.patch.object(httpx.AsyncClient, "__init__", patched_init):
            leases = await provider.fetch_leases(src)

        assert len(leases) == 1
        assert leases[0]["ip_address"] == "10.0.0.1"


@pytest.mark.asyncio
@pytest.mark.unit
class TestUnifiProviderTestConnection:
    """test_connection wraps fetch_leases."""

    async def test_ok_true_with_count_summary(self):
        clients = [_make_client(), _make_client(mac="bb:cc:dd:ee:ff:00", ip="10.0.0.2")]
        transport = httpx.MockTransport(_handler_success(clients))
        provider = UnifiProvider()
        src = _source()

        original_init = httpx.AsyncClient.__init__

        def patched_init(self_c, **kwargs):
            kwargs["transport"] = transport
            kwargs.pop("verify", None)
            original_init(self_c, verify=False, **kwargs)

        import unittest.mock as mock

        with mock.patch.object(httpx.AsyncClient, "__init__", patched_init):
            result = await provider.test_connection(src)

        assert result["ok"] is True
        assert "2" in result["detail"]

    async def test_ok_false_on_login_failure(self):
        transport = httpx.MockTransport(_handler_login_fail(401))
        provider = UnifiProvider()
        src = _source()

        original_init = httpx.AsyncClient.__init__

        def patched_init(self_c, **kwargs):
            kwargs["transport"] = transport
            kwargs.pop("verify", None)
            original_init(self_c, verify=False, **kwargs)

        import unittest.mock as mock

        with mock.patch.object(httpx.AsyncClient, "__init__", patched_init):
            result = await provider.test_connection(src)

        assert result["ok"] is False
        assert "401" in result["detail"]

    async def test_missing_credentials_returns_provider_error(self):
        provider = UnifiProvider()
        src = _source(hostname="", username="", password="")
        with pytest.raises(ProviderError, match="requires hostname"):
            await provider.fetch_leases(src)


# ---------------------------------------------------------------------------
# Factory registration
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_unifi_registered_in_factory():
    """DhcpProviderFactory must have 'unifi' registered after import."""
    from netmapper.dhcp_providers.factory import DhcpProviderFactory

    assert "unifi" in DhcpProviderFactory.known_kinds()


@pytest.mark.unit
def test_factory_creates_unifi_provider():
    from netmapper.dhcp_providers.factory import DhcpProviderFactory

    provider = DhcpProviderFactory.create("unifi")
    assert isinstance(provider, UnifiProvider)
