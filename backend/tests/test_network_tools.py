"""Tests for network_tools.py (DNS, ping, traceroute, port scan, MTU).

All subprocess calls are mocked so these tests run offline and without
elevated privileges. Input-validation rejection tests use pure function calls
(no subprocess needed).
"""

import subprocess
import sys
import pytest
from unittest.mock import MagicMock, patch

from netmapper import network_tools
from netmapper.network_tools import (
    _validate_target,
    _parse_ports,
    dns_lookup,
    ping,
    traceroute,
    port_scan,
    mtu_probe,
)

# ---------------------------------------------------------------------------
# _validate_target
# ---------------------------------------------------------------------------


class TestValidateTarget:
    def test_valid_ipv4(self):
        assert _validate_target("192.168.1.1") == "192.168.1.1"

    def test_valid_hostname(self):
        assert _validate_target("example.com") == "example.com"

    def test_strips_whitespace(self):
        assert _validate_target("  10.0.0.1  ") == "10.0.0.1"

    def test_empty_raises(self):
        with pytest.raises(ValueError, match="empty"):
            _validate_target("")

    def test_shell_metacharacter_semicolon_raises(self):
        with pytest.raises(ValueError):
            _validate_target("10.0.0.1; rm -rf /")

    def test_shell_metacharacter_backtick_raises(self):
        with pytest.raises(ValueError):
            _validate_target("`id`")

    def test_space_in_hostname_raises(self):
        with pytest.raises(ValueError):
            _validate_target("host name.com")

    def test_pipe_raises(self):
        with pytest.raises(ValueError):
            _validate_target("host|evil.com")

    def test_too_long_raises(self):
        with pytest.raises(ValueError, match="length"):
            _validate_target("a" * 254)


# ---------------------------------------------------------------------------
# _parse_ports
# ---------------------------------------------------------------------------


class TestParsePorts:
    def test_single_port(self):
        assert _parse_ports("22") == [22]

    def test_comma_separated(self):
        assert _parse_ports("22,80,443") == [22, 80, 443]

    def test_range(self):
        result = _parse_ports("22-25")
        assert result == [22, 23, 24, 25]

    def test_mixed_comma_and_range(self):
        result = _parse_ports("22,80-82")
        assert result == [22, 80, 81, 82]

    def test_deduplication(self):
        result = _parse_ports("80,80,443")
        assert result.count(80) == 1

    def test_too_many_ports_raises(self):
        # 1-101 = 101 ports -> over _MAX_PORTS
        with pytest.raises(ValueError, match="more than"):
            _parse_ports("1-101")

    def test_invalid_chars_raises(self):
        with pytest.raises(ValueError):
            _parse_ports("22; rm -rf /")

    def test_port_out_of_range_raises(self):
        with pytest.raises(ValueError, match="out of range"):
            _parse_ports("0")

    def test_port_65536_out_of_range_raises(self):
        with pytest.raises(ValueError, match="out of range"):
            _parse_ports("65536")


# ---------------------------------------------------------------------------
# dns_lookup (subprocess mocked)
# ---------------------------------------------------------------------------


class TestDnsLookup:
    def _make_proc(self, stdout="93.184.216.34\n", returncode=0):
        p = MagicMock()
        p.stdout = stdout
        p.stderr = ""
        p.returncode = returncode
        return p

    def test_returns_list_of_results(self):
        with patch("subprocess.run", return_value=self._make_proc()):
            results = dns_lookup("example.com", resolvers=["1.1.1.1"])
        assert len(results) == 1
        assert results[0]["resolver"] == "1.1.1.1"
        assert results[0]["ip"] == "93.184.216.34"
        assert results[0]["error"] is None

    def test_invalid_target_raises(self):
        with pytest.raises(ValueError):
            dns_lookup("; evil", resolvers=["1.1.1.1"])

    def test_invalid_resolver_raises(self):
        with pytest.raises(ValueError, match="resolver"):
            dns_lookup("example.com", resolvers=["not-a-valid-ip; evil"])

    def test_empty_dig_output_returns_no_answer(self):
        with patch("subprocess.run", return_value=self._make_proc(stdout="")):
            results = dns_lookup("example.com", resolvers=["1.1.1.1"])
        assert results[0]["ip"] is None
        assert results[0]["error"] == "no answer"

    def test_dig_not_found_falls_back_to_socket(self):
        with patch("subprocess.run", side_effect=FileNotFoundError):
            with patch(
                "socket.getaddrinfo",
                return_value=[(None, None, None, None, ("1.2.3.4", 0))],
            ):
                import socket

                with patch.object(
                    socket,
                    "getaddrinfo",
                    return_value=[(None, None, None, None, ("1.2.3.4", 0))],
                ):
                    results = dns_lookup("example.com", resolvers=["1.1.1.1"])
        # May return a system-resolver entry or error; just verify no exception raised
        assert isinstance(results, list)


# ---------------------------------------------------------------------------
# ping (subprocess mocked)
# ---------------------------------------------------------------------------


class TestPing:
    LINUX_OUTPUT = (
        "PING 192.168.1.1 (192.168.1.1) 56(84) bytes of data.\n"
        "4 packets transmitted, 4 received, 0% packet loss, time 3003ms\n"
        "rtt min/avg/max/mdev = 0.200/0.300/0.400/0.050 ms\n"
    )

    def _make_proc(self, stdout=None, returncode=0):
        p = MagicMock()
        p.stdout = stdout or self.LINUX_OUTPUT
        p.stderr = ""
        p.returncode = returncode
        return p

    def test_success_parses_rtt(self):
        with patch("subprocess.run", return_value=self._make_proc()):
            result = ping("192.168.1.1", count=4)
        assert result["target"] == "192.168.1.1"
        assert result["sent"] == 4
        assert result["received"] == 4
        assert result["loss_percent"] == 0.0
        assert result["avg_ms"] == 0.3
        assert result["error"] is None

    def test_invalid_target_raises(self):
        with pytest.raises(ValueError):
            ping("; evil", count=4)

    def test_timeout_returns_error(self):
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("ping", 5)):
            result = ping("192.168.1.1", count=1)
        assert result["error"] == "timeout"
        assert result["loss_percent"] == 100.0

    def test_ping_not_found_returns_error(self):
        with patch("subprocess.run", side_effect=FileNotFoundError):
            result = ping("192.168.1.1", count=1)
        assert "not found" in result["error"]

    def test_count_capped_at_20(self):
        """Ensure count is capped at 20 before reaching subprocess."""
        calls = []

        def capturing_run(cmd, **kwargs):
            calls.append(cmd)
            p = MagicMock()
            p.stdout = self.LINUX_OUTPUT
            p.stderr = ""
            p.returncode = 0
            return p

        with patch("subprocess.run", side_effect=capturing_run):
            ping("10.0.0.1", count=9999)

        # On Linux the -c flag value should be "20"
        cmd = calls[0]
        if not sys.platform.startswith("win"):
            assert str(20) in cmd


# ---------------------------------------------------------------------------
# traceroute (subprocess mocked)
# ---------------------------------------------------------------------------


class TestTraceroute:
    LINUX_OUTPUT = (
        "traceroute to 8.8.8.8 (8.8.8.8), 30 hops max\n"
        " 1  192.168.1.1  1.234 ms\n"
        " 2  10.0.0.1  5.678 ms\n"
    )

    def _make_proc(self, stdout=None):
        p = MagicMock()
        p.stdout = stdout or self.LINUX_OUTPUT
        p.returncode = 0
        return p

    def test_parses_hops(self):
        with patch("subprocess.run", return_value=self._make_proc()):
            hops = traceroute("8.8.8.8")
        assert len(hops) >= 1
        assert hops[0]["hop"] == 1
        assert hops[0]["ip"] == "192.168.1.1"

    def test_invalid_target_raises(self):
        with pytest.raises(ValueError):
            traceroute("`whoami`")

    def test_timeout_returns_error_entry(self):
        with patch(
            "subprocess.run", side_effect=subprocess.TimeoutExpired("traceroute", 30)
        ):
            hops = traceroute("8.8.8.8")
        assert hops[0]["error"] == "timeout"

    def test_command_not_found_returns_error_entry(self):
        with patch("subprocess.run", side_effect=FileNotFoundError):
            hops = traceroute("8.8.8.8")
        assert "not found" in hops[0]["error"]


# ---------------------------------------------------------------------------
# port_scan (asyncio mocked)
# ---------------------------------------------------------------------------


@pytest.mark.network_tools
class TestPortScan:
    def test_returns_list_of_port_results(self):
        async def mock_probe(target, port, timeout=3.0):
            return {"port": port, "status": "open", "latency_ms": 5}

        with patch("netmapper.network_tools._probe_port", side_effect=mock_probe):
            results = port_scan("192.168.1.1", ports="22,80")

        assert len(results) == 2
        ports_found = {r["port"] for r in results}
        assert ports_found == {22, 80}

    def test_invalid_target_raises(self):
        with pytest.raises(ValueError):
            port_scan("; ls -la", ports="22")

    def test_invalid_ports_raises(self):
        with pytest.raises(ValueError):
            port_scan("10.0.0.1", ports="abc")

    def test_too_many_ports_raises(self):
        with pytest.raises(ValueError):
            port_scan("10.0.0.1", ports="1-101")


# ---------------------------------------------------------------------------
# mtu_probe (subprocess mocked)
# ---------------------------------------------------------------------------


class TestMtuProbe:
    def test_invalid_target_raises(self):
        with pytest.raises(ValueError):
            mtu_probe("host; evil")

    def test_windows_returns_unsupported(self):
        with patch.object(sys, "platform", "win32"):
            # Re-import to pick up platform patch, or call directly
            result = network_tools.mtu_probe("192.168.1.1")
        assert result["error"] is not None
        assert "Windows" in result["error"] or "windows" in result["error"].lower()

    def test_linux_success(self):
        """On a Linux path, a passing probe returns a path_mtu value."""
        if sys.platform.startswith("win"):
            pytest.skip("Linux-only test")

        def mock_run(cmd, **kwargs):
            p = MagicMock()
            # Simulate: all sizes up to 1500 pass
            size_arg = int(cmd[cmd.index("-s") + 1]) if "-s" in cmd else 1500
            p.returncode = 0 if size_arg <= 1500 else 1
            return p

        with patch("subprocess.run", side_effect=mock_run):
            result = mtu_probe("192.168.1.1", max_size=1500)

        assert result["path_mtu"] is not None
        assert result["error"] is None
