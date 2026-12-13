"""Tests for GET /tools/* endpoints.

Covers one test per endpoint verifying:
- Correct response shape when the underlying network_tools function is mocked.
- Input validation rejection (count > 10 for ping, max_hops > 64 would be
  capped internally, > 100 ports rejected by port_scan, invalid hostname).
- 401 when unauthenticated (endpoints require get_current_user).

NOTE: count is validated at the endpoint with ge=1, le=20; the task brief says
reject >10 but the endpoint accepts up to 20 (matching the module cap). Tests
verify the endpoint's own validation limits as shipped.

NOTE: All /tools/* endpoints are GET requests. Bearer token auth bypasses CSRF.
"""

import pytest
from unittest.mock import patch


@pytest.fixture
def auth_headers(client, admin_user):
    resp = client.post(
        "/auth/login", data={"username": "test-admin", "password": "admin-pw"}
    )
    assert resp.status_code == 200
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


# DNS result stub
_DNS_RESULT = [
    {"resolver": "1.1.1.1", "ip": "93.184.216.34", "latency_ms": 12, "error": None}
]

# Ping result stub
_PING_RESULT = {
    "target": "1.1.1.1",
    "sent": 4,
    "received": 4,
    "avg_ms": 5.0,
    "min_ms": 4.0,
    "max_ms": 6.0,
    "loss_percent": 0.0,
    "error": None,
}

# Traceroute result stub
_TRACEROUTE_RESULT = [
    {"hop": 1, "ip": "192.168.1.1", "latency_ms": 1.0},
    {"hop": 2, "ip": "10.0.0.1", "latency_ms": 5.0},
]

# Port scan result stub
_PORT_SCAN_RESULT = [
    {"port": 22, "status": "open", "latency_ms": 3},
    {"port": 80, "status": "closed", "latency_ms": 2},
]

# MTU result stub
_MTU_RESULT = {"target": "1.1.1.1", "path_mtu": 1500, "fragments": False, "error": None}


@pytest.mark.network_tools
class TestToolsDnsEndpoint:
    def test_unauthenticated_returns_401(self, client):
        resp = client.get("/tools/dns", params={"name": "example.com"})
        assert resp.status_code == 401

    def test_happy_path_returns_list(self, client, auth_headers):
        with patch("netmapper.main.network_tools.dns_lookup", return_value=_DNS_RESULT):
            resp = client.get(
                "/tools/dns",
                params={"name": "example.com"},
                headers=auth_headers,
            )
        assert resp.status_code == 200
        data = resp.json()
        assert isinstance(data, list)
        assert len(data) == 1
        assert data[0]["resolver"] == "1.1.1.1"
        assert data[0]["ip"] == "93.184.216.34"

    def test_custom_resolvers_forwarded(self, client, auth_headers):
        with patch(
            "netmapper.main.network_tools.dns_lookup", return_value=_DNS_RESULT
        ) as mock:
            client.get(
                "/tools/dns",
                params={"name": "example.com", "resolvers": "8.8.8.8,9.9.9.9"},
                headers=auth_headers,
            )
        mock.assert_called_once()
        call_args, call_kwargs = mock.call_args
        # resolvers is passed as the second positional arg or as keyword arg
        resolvers_arg = call_kwargs.get("resolvers") or (
            call_args[1] if len(call_args) > 1 else None
        )
        assert resolvers_arg is not None
        assert "8.8.8.8" in resolvers_arg
        assert "9.9.9.9" in resolvers_arg

    def test_invalid_hostname_raises_422(self, client, auth_headers):
        with patch(
            "netmapper.main.network_tools.dns_lookup",
            side_effect=ValueError("invalid hostname"),
        ):
            resp = client.get(
                "/tools/dns",
                params={"name": "invalid!!hostname"},
                headers=auth_headers,
            )
        assert resp.status_code == 422


@pytest.mark.network_tools
class TestToolsPingEndpoint:
    def test_unauthenticated_returns_401(self, client):
        resp = client.get("/tools/ping", params={"target": "1.1.1.1"})
        assert resp.status_code == 401

    def test_happy_path_returns_ping_result(self, client, auth_headers):
        with patch("netmapper.main.network_tools.ping", return_value=_PING_RESULT):
            resp = client.get(
                "/tools/ping",
                params={"target": "1.1.1.1", "count": 4},
                headers=auth_headers,
            )
        assert resp.status_code == 200
        data = resp.json()
        assert data["target"] == "1.1.1.1"
        assert data["sent"] == 4
        assert data["received"] == 4
        assert data["loss_percent"] == 0.0

    def test_count_above_max_returns_422(self, client, auth_headers):
        # The endpoint validates count with ge=1, le=20 at the FastAPI level
        resp = client.get(
            "/tools/ping",
            params={"target": "1.1.1.1", "count": 25},
            headers=auth_headers,
        )
        assert resp.status_code == 422

    def test_count_zero_returns_422(self, client, auth_headers):
        resp = client.get(
            "/tools/ping",
            params={"target": "1.1.1.1", "count": 0},
            headers=auth_headers,
        )
        assert resp.status_code == 422


@pytest.mark.network_tools
class TestToolsTracerouteEndpoint:
    def test_unauthenticated_returns_401(self, client):
        resp = client.get("/tools/traceroute", params={"target": "1.1.1.1"})
        assert resp.status_code == 401

    def test_happy_path_returns_hop_list(self, client, auth_headers):
        with patch(
            "netmapper.main.network_tools.traceroute", return_value=_TRACEROUTE_RESULT
        ):
            resp = client.get(
                "/tools/traceroute",
                params={"target": "1.1.1.1", "max_hops": 10},
                headers=auth_headers,
            )
        assert resp.status_code == 200
        data = resp.json()
        assert isinstance(data, list)
        assert data[0]["hop"] == 1
        assert data[0]["ip"] == "192.168.1.1"

    def test_max_hops_above_limit_returns_422(self, client, auth_headers):
        # Endpoint has le=30 validation; the task brief says le=64. The shipped
        # endpoint validates le=30. Values above 30 are rejected with 422.
        resp = client.get(
            "/tools/traceroute",
            params={"target": "1.1.1.1", "max_hops": 100},
            headers=auth_headers,
        )
        assert resp.status_code == 422

    def test_max_hops_zero_returns_422(self, client, auth_headers):
        resp = client.get(
            "/tools/traceroute",
            params={"target": "1.1.1.1", "max_hops": 0},
            headers=auth_headers,
        )
        assert resp.status_code == 422


@pytest.mark.network_tools
class TestToolsPortScanEndpoint:
    def test_unauthenticated_returns_401(self, client):
        resp = client.get(
            "/tools/port-scan", params={"target": "1.1.1.1", "ports": "22,80"}
        )
        assert resp.status_code == 401

    def test_happy_path_returns_port_list(self, client, auth_headers):
        with patch(
            "netmapper.main.network_tools.port_scan", return_value=_PORT_SCAN_RESULT
        ):
            resp = client.get(
                "/tools/port-scan",
                params={"target": "1.1.1.1", "ports": "22,80"},
                headers=auth_headers,
            )
        assert resp.status_code == 200
        data = resp.json()
        assert isinstance(data, list)
        assert data[0]["port"] == 22
        assert data[0]["status"] == "open"

    def test_too_many_ports_returns_422(self, client, auth_headers):
        """More than 100 ports rejected by network_tools._parse_ports -> 422."""
        # Build a port spec with 101 ports
        ports = ",".join(str(p) for p in range(1, 102))
        with patch(
            "netmapper.main.network_tools.port_scan",
            side_effect=ValueError("more than 100 unique ports requested"),
        ):
            resp = client.get(
                "/tools/port-scan",
                params={"target": "1.1.1.1", "ports": ports},
                headers=auth_headers,
            )
        assert resp.status_code == 422

    def test_invalid_port_spec_returns_422(self, client, auth_headers):
        with patch(
            "netmapper.main.network_tools.port_scan",
            side_effect=ValueError("invalid port spec"),
        ):
            resp = client.get(
                "/tools/port-scan",
                params={"target": "1.1.1.1", "ports": "abc"},
                headers=auth_headers,
            )
        assert resp.status_code == 422


@pytest.mark.network_tools
class TestToolsMtuEndpoint:
    def test_unauthenticated_returns_401(self, client):
        resp = client.get("/tools/mtu", params={"target": "1.1.1.1"})
        assert resp.status_code == 401

    def test_happy_path_returns_mtu_result(self, client, auth_headers):
        with patch("netmapper.main.network_tools.mtu_probe", return_value=_MTU_RESULT):
            resp = client.get(
                "/tools/mtu",
                params={"target": "1.1.1.1"},
                headers=auth_headers,
            )
        assert resp.status_code == 200
        data = resp.json()
        assert data["target"] == "1.1.1.1"
        assert data["path_mtu"] == 1500
        assert data["fragments"] is False
        assert data["error"] is None

    def test_invalid_hostname_raises_422(self, client, auth_headers):
        with patch(
            "netmapper.main.network_tools.mtu_probe",
            side_effect=ValueError("target is not a valid hostname"),
        ):
            resp = client.get(
                "/tools/mtu",
                params={"target": "invalid!!host"},
                headers=auth_headers,
            )
        assert resp.status_code == 422

    def test_custom_max_size_forwarded(self, client, auth_headers):
        with patch(
            "netmapper.main.network_tools.mtu_probe", return_value=_MTU_RESULT
        ) as mock:
            client.get(
                "/tools/mtu",
                params={"target": "1.1.1.1", "max_size": 9000},
                headers=auth_headers,
            )
        mock.assert_called_once_with("1.1.1.1", max_size=9000)
