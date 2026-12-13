"""Shared outbound target policy (netmapper.outbound).

Covers the always-blocked set (link-local, metadata, unspecified, compose
service names), the optional loopback / private switches, URL shape checks,
DNS resolution with every address checked, and the two pinning helpers
(aiohttp resolver, httpx URL rewrite).
"""

from __future__ import annotations

import asyncio
import socket
from unittest.mock import patch

import pytest

from netmapper import outbound
from netmapper.outbound import OutboundBlockedError

pytestmark = pytest.mark.unit


def _infos(*ips):
    out = []
    for ip in ips:
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        out.append((fam, socket.SOCK_STREAM, 6, "", (ip, 0)))
    return out


class TestIpBlockReason:
    @pytest.mark.parametrize(
        "ip",
        [
            "169.254.169.254",
            "169.254.1.1",
            "fe80::1",
            "fd00:ec2::254",
            "100.100.100.200",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "255.255.255.255",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
        ],
    )
    def test_always_blocked(self, ip):
        assert (
            outbound.ip_block_reason(ip, allow_private=True, allow_loopback=True)
            is not None
        )

    def test_loopback_switch(self):
        assert outbound.ip_block_reason("127.0.0.1") is not None
        assert outbound.ip_block_reason("::1") is not None
        assert outbound.ip_block_reason("127.0.0.1", allow_loopback=True) is None
        assert outbound.ip_block_reason("::ffff:127.0.0.1") is not None

    def test_private_switch(self):
        assert outbound.ip_block_reason("10.1.2.3", allow_private=True) is None
        assert outbound.ip_block_reason("192.168.1.1", allow_private=False)
        assert outbound.ip_block_reason("100.64.0.1", allow_private=False)

    def test_public_allowed(self):
        assert outbound.ip_block_reason("1.1.1.1", allow_private=False) is None


class TestCheckHost:
    @pytest.mark.parametrize(
        "host", ["db", "backend", "frontend", "nginx", "postgres", "DB.", "metadata"]
    )
    def test_compose_and_metadata_names_blocked(self, host):
        with pytest.raises(OutboundBlockedError):
            outbound.check_host(host, allow_private=True, allow_loopback=True)

    def test_localhost_follows_loopback_switch(self):
        with pytest.raises(OutboundBlockedError):
            outbound.check_host("localhost")
        with pytest.raises(OutboundBlockedError):
            outbound.check_host("app.localhost")
        assert outbound.check_host("localhost", allow_loopback=True) == "localhost"

    def test_ordinary_name_passes_without_dns(self):
        assert outbound.check_host("Switch-01.Example.com.") == "switch-01.example.com"

    def test_empty_rejected(self):
        with pytest.raises(OutboundBlockedError):
            outbound.check_host("  ")


class TestValidateUrl:
    def test_https_ok(self):
        t = outbound.validate_url("https://hooks.example.com:8443/x?y=1")
        assert (t.scheme, t.host, t.port) == ("https", "hooks.example.com", 8443)

    def test_http_refused_unless_allowed(self):
        with pytest.raises(OutboundBlockedError):
            outbound.validate_url("http://example.com/hook")
        t = outbound.validate_url(
            "http://example.com/hook", allowed_schemes=("https", "http")
        )
        assert t.port == 80

    @pytest.mark.parametrize(
        "url",
        [
            "ftp://example.com/",
            "https://user:pw@example.com/",
            "https:///nohost",
            "https://169.254.169.254/latest/meta-data/",
            "https://[fe80::1]/",
            "https://db:5432/",
            "https://127.0.0.1/",
            "https://example.com:99999/",
            "https://exa mple.com/",
            "",
        ],
    )
    def test_refused(self, url):
        with pytest.raises(OutboundBlockedError):
            outbound.validate_url(url)

    def test_private_switch(self):
        outbound.validate_url("https://10.0.0.5/hook", allow_private=True)
        with pytest.raises(OutboundBlockedError):
            outbound.validate_url("https://10.0.0.5/hook", allow_private=False)

    def test_describe_url_has_no_path(self):
        d = outbound.describe_url("https://hooks.slack.com/services/T/B/SECRET?x=1")
        assert d == "https://hooks.slack.com"


class TestResolveAndCheck:
    def test_every_address_is_checked(self):
        with patch(
            "netmapper.outbound.socket.getaddrinfo",
            return_value=_infos("93.184.216.34", "169.254.169.254"),
        ):
            with pytest.raises(OutboundBlockedError, match="resolves to"):
                outbound.resolve_and_check("rebind.example")

    def test_returns_checked_ips(self):
        with patch(
            "netmapper.outbound.socket.getaddrinfo",
            return_value=_infos("10.0.0.7", "10.0.0.7"),
        ):
            assert outbound.resolve_and_check("sw.lan") == ["10.0.0.7"]

    def test_unresolvable(self):
        with patch(
            "netmapper.outbound.socket.getaddrinfo",
            side_effect=socket.gaierror("nope"),
        ):
            with pytest.raises(OutboundBlockedError, match="could not resolve"):
                outbound.resolve_and_check("nx.example")

    def test_literal_ip_skips_dns(self):
        with patch("netmapper.outbound.socket.getaddrinfo") as gai:
            assert outbound.resolve_and_check("10.1.1.1") == ["10.1.1.1"]
        gai.assert_not_called()


class TestPinning:
    def test_httpx_pin_rewrites_to_checked_ip(self):
        async def fake_gai(host, port, type=0):  # noqa: A002
            return _infos("93.184.216.34")

        async def run():
            loop = asyncio.get_running_loop()
            with patch.object(loop, "getaddrinfo", side_effect=fake_gai):
                return await outbound.pin_url_for_httpx(
                    "https://api.example.com/v1/chat?x=1"
                )

        url, headers, ext = asyncio.run(run())
        assert url == "https://93.184.216.34/v1/chat?x=1"
        assert headers == {"Host": "api.example.com"}
        assert ext == {"sni_hostname": "api.example.com"}

    def test_httpx_pin_keeps_port_and_brackets_ipv6(self):
        async def fake_gai(host, port, type=0):  # noqa: A002
            return _infos("2606:4700::1111")

        async def run():
            loop = asyncio.get_running_loop()
            with patch.object(loop, "getaddrinfo", side_effect=fake_gai):
                return await outbound.pin_url_for_httpx(
                    "https://api.example.com:8443/v1"
                )

        url, headers, _ = asyncio.run(run())
        assert url == "https://[2606:4700::1111]:8443/v1"
        assert headers == {"Host": "api.example.com:8443"}

    def test_httpx_pin_refuses_rebinding(self):
        async def fake_gai(host, port, type=0):  # noqa: A002
            return _infos("169.254.169.254")

        async def run():
            loop = asyncio.get_running_loop()
            with patch.object(loop, "getaddrinfo", side_effect=fake_gai):
                await outbound.pin_url_for_httpx("https://evil.example/")

        with pytest.raises(OutboundBlockedError):
            asyncio.run(run())

    def test_aiohttp_resolver_answers_only_pinned_host(self):
        resolver = outbound._build_pinned_resolver({"hooks.example.com": ["1.2.3.4"]})

        async def run():
            ok = await resolver.resolve("hooks.example.com", 443)
            with pytest.raises(OSError):
                await resolver.resolve("other.example.com", 443)
            await resolver.close()
            return ok

        res = asyncio.run(run())
        assert res[0]["host"] == "1.2.3.4"
        assert res[0]["port"] == 443
        assert res[0]["hostname"] == "hooks.example.com"
