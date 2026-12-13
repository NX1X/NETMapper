"""Network tools: permission, target policy, budget and time caps.

Covers:
- /tools/* needs tools:run (viewer 403; operator and admin allowed).
- Loopback, link-local, metadata and compose service names are refused.
- The tool runs against the checked IP, in a worker thread, not on the loop.
- At most MAX_RESOLVERS resolvers per DNS lookup.
- The global and per-user concurrency budget returns 429 when used up.
- Subprocess timeouts stay within MAX_CALL_SECONDS.
"""

from __future__ import annotations

import subprocess
import threading
from unittest.mock import MagicMock, patch

import pytest

from netmapper import network_tools
from netmapper.permissions import (
    ALL_PERMISSION_KEYS,
    OPERATOR_PERMISSIONS,
    VIEWER_PERMISSIONS,
)

pytestmark = pytest.mark.network_tools

_PING = {
    "target": "x",
    "sent": 1,
    "received": 1,
    "avg_ms": 1.0,
    "min_ms": 1.0,
    "max_ms": 1.0,
    "loss_percent": 0.0,
    "error": None,
}


@pytest.fixture(autouse=True)
def _fresh_gate():
    network_tools.TOOL_GATE.reset()
    yield
    network_tools.TOOL_GATE.reset()


class TestCatalog:
    def test_tools_run_seeded_for_admin_and_operator_only(self):
        assert "tools:run" in ALL_PERMISSION_KEYS
        assert "tools:run" in OPERATOR_PERMISSIONS
        assert "tools:run" not in VIEWER_PERMISSIONS

    def test_migration_seeds_admin_and_operator(self):
        import importlib.util
        from pathlib import Path

        path = (
            Path(network_tools.__file__).parent
            / "alembic"
            / "versions"
            / "20261213_030000_0052_tools_run_permission.py"
        )
        spec = importlib.util.spec_from_file_location("m0052", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        assert mod.PERMISSION_KEY == "tools:run"
        assert set(mod.ROLE_NAMES) == {"admin", "operator"}
        assert mod.revision == "0052_tools_run_permission"


class TestPermission:
    def test_viewer_forbidden(self, client, viewer_headers):
        resp = client.get(
            "/tools/ping", params={"target": "10.0.0.1"}, headers=viewer_headers
        )
        assert resp.status_code == 403
        resp = client.get("/tools/runs", headers=viewer_headers)
        assert resp.status_code == 403

    def test_operator_allowed(self, client, operator_headers):
        with patch("netmapper.main.network_tools.ping", return_value=dict(_PING)):
            resp = client.get(
                "/tools/ping", params={"target": "10.0.0.1"}, headers=operator_headers
            )
        assert resp.status_code == 200


class TestTargetPolicy:
    @pytest.mark.parametrize(
        "target",
        [
            "127.0.0.1",
            "localhost",
            "169.254.169.254",
            "fe80::1",
            "db",
            "nginx",
            "0.0.0.0",
        ],
    )
    def test_blocked_targets_422(self, client, auth_headers, target):
        with patch("netmapper.main.network_tools.ping") as ping:
            resp = client.get(
                "/tools/ping", params={"target": target}, headers=auth_headers
            )
        assert resp.status_code == 422, resp.text
        ping.assert_not_called()

    def test_blocked_target_in_async_run_422(self, client, auth_headers):
        resp = client.post(
            "/tools/ping/runs",
            json={"target": "169.254.169.254"},
            headers=auth_headers,
        )
        assert resp.status_code == 422

    def test_name_resolving_to_metadata_refused(self, client, auth_headers):
        import socket

        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]
        with patch("netmapper.outbound.socket.getaddrinfo", return_value=infos):
            resp = client.get(
                "/tools/traceroute",
                params={"target": "rebind.example.com"},
                headers=auth_headers,
            )
        assert resp.status_code == 422

    def test_tool_runs_against_checked_ip_off_the_loop(self, client, auth_headers):
        import socket

        seen = {}

        def fake_ping(target, **kwargs):
            seen["target"] = target
            seen["thread"] = threading.current_thread()
            return dict(_PING, target=target)

        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.9.8.7", 0))]
        with patch("netmapper.outbound.socket.getaddrinfo", return_value=infos):
            with patch("netmapper.main.network_tools.ping", side_effect=fake_ping):
                resp = client.get(
                    "/tools/ping",
                    params={"target": "sw1.lan.example"},
                    headers=auth_headers,
                )
        assert resp.status_code == 200
        assert seen["target"] == "10.9.8.7"
        # The response shows what the user asked for.
        assert resp.json()["target"] == "sw1.lan.example"
        assert seen["thread"] is not threading.main_thread()

    def test_private_lan_targets_allowed(self, client, auth_headers):
        with patch("netmapper.main.network_tools.ping", return_value=dict(_PING)):
            resp = client.get(
                "/tools/ping", params={"target": "192.168.1.1"}, headers=auth_headers
            )
        assert resp.status_code == 200


class TestDnsLimits:
    def test_more_than_five_resolvers_422(self, client, auth_headers):
        resolvers = ",".join(f"10.0.0.{i}" for i in range(1, 7))
        resp = client.get(
            "/tools/dns",
            params={"name": "example.com", "resolvers": resolvers},
            headers=auth_headers,
        )
        assert resp.status_code == 422

    def test_metadata_resolver_422(self, client, auth_headers):
        resp = client.get(
            "/tools/dns",
            params={"name": "example.com", "resolvers": "169.254.169.254"},
            headers=auth_headers,
        )
        assert resp.status_code == 422

    def test_dns_lookup_module_caps(self):
        with pytest.raises(ValueError):
            network_tools.dns_lookup("example.com", [f"10.0.0.{i}" for i in range(6)])
        with pytest.raises(ValueError):
            network_tools.dns_lookup("example.com", ["127.0.0.1"])


class TestConcurrency:
    def test_per_user_budget_429(self, client, auth_headers, admin_user):
        network_tools.TOOL_GATE.acquire(admin_user.id)
        resp = client.get(
            "/tools/ping", params={"target": "10.0.0.1"}, headers=auth_headers
        )
        assert resp.status_code == 429

    def test_global_budget_429(self, client, auth_headers):
        for i in range(network_tools.GLOBAL_TOOL_SLOTS):
            network_tools.TOOL_GATE.acquire(f"other-{i}")
        resp = client.post(
            "/tools/ping/runs", json={"target": "10.0.0.1"}, headers=auth_headers
        )
        assert resp.status_code == 429

    def test_slot_released_after_call(self, client, auth_headers):
        with patch("netmapper.main.network_tools.ping", return_value=dict(_PING)):
            for _ in range(3):
                resp = client.get(
                    "/tools/ping", params={"target": "10.0.0.1"}, headers=auth_headers
                )
                assert resp.status_code == 200

    def test_background_run_releases_slot(self, client, auth_headers, admin_user):
        with patch("netmapper.main.network_tools.ping", return_value=dict(_PING)):
            resp = client.post(
                "/tools/ping/runs", json={"target": "10.0.0.1"}, headers=auth_headers
            )
            assert resp.status_code == 202
            # TestClient runs background tasks before returning.
            again = client.post(
                "/tools/ping/runs", json={"target": "10.0.0.1"}, headers=auth_headers
            )
        assert again.status_code == 202
        assert network_tools.TOOL_GATE._active == 0
        run = client.get(f"/tools/runs/{resp.json()['task_id']}", headers=auth_headers)
        # The stored params keep what the user entered.
        assert run.json()["params"]["target"] == "10.0.0.1"

    def test_execute_tool_run_uses_pinned_target_and_releases(self, admin_user):
        from netmapper import main as main_mod

        network_tools.TOOL_GATE.acquire(admin_user.id)
        row = MagicMock()
        row.params_json = '{"target": "sw1.example"}'
        session = MagicMock()
        session.query.return_value.filter.return_value.first.return_value = row
        seen = {}

        def fake_ping(target, **kwargs):
            seen["target"] = target
            return dict(_PING, target=target)

        with patch.object(main_mod, "SessionLocal", return_value=session):
            with patch("netmapper.main.network_tools.ping", side_effect=fake_ping):
                main_mod._execute_tool_run(
                    1,
                    "ping",
                    {"target": "sw1.example"},
                    pinned_target="10.1.1.1",
                    slot_user_id=admin_user.id,
                )
        assert seen["target"] == "10.1.1.1"
        assert row.status == "done"
        assert '"target": "sw1.example"' in row.result_json
        assert network_tools.TOOL_GATE._active == 0

    def test_gate_unit(self):
        gate = network_tools._ToolGate()
        gate.acquire("a")
        with pytest.raises(network_tools.ToolBusyError):
            gate.acquire("a")
        gate.acquire("b")
        with pytest.raises(network_tools.ToolBusyError):
            gate.acquire("c")
        gate.release("a")
        gate.acquire("c")


class TestTimeCaps:
    def _capture(self, stdout=""):
        calls = []

        def run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            p = MagicMock()
            p.stdout = stdout
            p.stderr = ""
            p.returncode = 0
            return p

        return calls, run

    def test_ping_capped(self):
        calls, run = self._capture()
        with patch("subprocess.run", side_effect=run):
            network_tools.ping("10.0.0.1", count=20, timeout=30)
        assert calls[0][1]["timeout"] <= network_tools.MAX_CALL_SECONDS

    def test_traceroute_capped_and_single_probe(self):
        calls, run = self._capture()
        with patch("subprocess.run", side_effect=run):
            network_tools.traceroute("10.0.0.1", max_hops=30, timeout=30)
        cmd, kwargs = calls[0]
        assert kwargs["timeout"] <= network_tools.MAX_CALL_SECONDS
        if cmd[0] == "traceroute":
            assert cmd[cmd.index("-w") + 1] == "5"
            assert cmd[cmd.index("-q") + 1] == "1"

    def test_traceroute_timeout_returns_partial_hops(self):
        exc = subprocess.TimeoutExpired(
            "traceroute", 55, output=" 1  10.0.0.1  1.0 ms\n 2  *\n"
        )
        with patch("subprocess.run", side_effect=exc):
            hops = network_tools.traceroute("10.0.0.1")
        assert hops[0]["ip"] == "10.0.0.1"
        assert len(hops) == 2

    def test_mtu_probe_budget(self):
        calls, run = self._capture()
        with patch("subprocess.run", side_effect=run):
            network_tools.mtu_probe("10.0.0.1", max_size=9000)
        assert all(k["timeout"] <= 4 for _, k in calls)
        assert len(calls) * 4 <= network_tools.MAX_CALL_SECONDS + 4

    def test_mtu_probe_stops_at_deadline(self):
        times = iter([0.0] + [1000.0] * 50)
        with patch("netmapper.network_tools.time.monotonic", side_effect=times):
            with patch("subprocess.run") as run:
                result = network_tools.mtu_probe("10.0.0.1")
        run.assert_not_called()
        assert result["error"] == "timeout"

    def test_dns_capped(self):
        calls, run = self._capture(stdout="1.2.3.4\n")
        with patch("subprocess.run", side_effect=run):
            network_tools.dns_lookup("example.com", ["10.0.0.1"] * 5)
        assert sum(k["timeout"] for _, k in calls) <= network_tools.MAX_CALL_SECONDS
