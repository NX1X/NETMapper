"""outbound.py - shared validation for outbound network targets.

Every place where a user-supplied host or URL makes the backend open a
connection (network tools, notification webhooks, AI provider base URLs)
goes through this module, so one policy decides what the backend may reach.

Always blocked, whatever the caller allows:

* link-local addresses (169.254.0.0/16, fe80::/10), which hold the cloud
  metadata services;
* known metadata addresses outside link-local (``fd00:ec2::254``,
  ``100.100.100.200``) and metadata host names;
* unspecified (``0.0.0.0``, ``::``), multicast and broadcast addresses;
* the compose service names of the NETMapper stack (``db``, ``backend``,
  ``frontend``, ``nginx``, ``postgres``).

Optional, per caller:

* loopback (``127.0.0.0/8``, ``::1``, ``localhost``): blocked unless
  ``allow_loopback``;
* private and other non-global addresses: blocked unless ``allow_private``.

``resolve_and_check`` resolves a host name once and checks every address,
so a name that resolves to one public and one internal address is refused.
The callers then connect to the checked address (``PinnedResolver`` for
aiohttp, ``pin_url_for_httpx`` for httpx, the IP itself for subprocess
tools), so a second DNS answer cannot swap the target after the check.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple, Union
from urllib.parse import urlsplit, urlunsplit

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


class OutboundBlockedError(ValueError):
    """The requested outbound target is not allowed."""


# Compose service names of the NETMapper stack plus well-known metadata host
# names. Matched on the full host name, case-insensitive, trailing dot removed.
BLOCKED_HOSTNAMES = frozenset(
    {
        "db",
        "backend",
        "frontend",
        "nginx",
        "postgres",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
    }
)

_LOOPBACK_NAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost"})

METADATA_ADDRESSES = frozenset(
    ipaddress.ip_address(a)
    for a in (
        "169.254.169.254",  # AWS, GCP, Azure, OpenStack, DigitalOcean
        "169.254.170.2",  # AWS ECS task metadata
        "fd00:ec2::254",  # AWS IMDS over IPv6
        "100.100.100.200",  # Alibaba Cloud
        "192.0.0.192",  # Oracle Cloud (classic)
    )
)

_BROADCAST = ipaddress.ip_address("255.255.255.255")


_NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")


def _normalise_ip(ip: IPAddress) -> IPAddress:
    """Unwrap IPv6 forms that embed an IPv4 address (mapped, 6to4, NAT64)."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if ip.sixtofour is not None:
            return ip.sixtofour
        if ip in _NAT64_PREFIX:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip


def ip_block_reason(
    ip: Union[str, IPAddress],
    *,
    allow_private: bool = True,
    allow_loopback: bool = False,
) -> Optional[str]:
    """Return why ``ip`` is blocked, or ``None`` when it is allowed."""
    addr = _normalise_ip(ipaddress.ip_address(ip) if isinstance(ip, str) else ip)
    if addr in METADATA_ADDRESSES:
        return "cloud metadata address"
    if addr.is_link_local:
        return "link-local address"
    if addr.is_unspecified:
        return "unspecified address"
    if addr.is_multicast or addr == _BROADCAST:
        return "multicast or broadcast address"
    if addr.is_loopback:
        return None if allow_loopback else "loopback address"
    if not allow_private and not addr.is_global:
        return "private or non-public address"
    return None


def _normalise_host(host: str) -> str:
    return (host or "").strip().lower().rstrip(".")


def _literal_ip(host: str) -> Optional[IPAddress]:
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


def check_host(
    host: str,
    *,
    allow_private: bool = True,
    allow_loopback: bool = False,
) -> str:
    """Check a host name or literal IP without DNS. Returns the normalised host.

    Raises ``OutboundBlockedError`` for blocked names, blocked literal IPs and
    empty hosts. A host name that passes may still resolve to a blocked
    address; use ``resolve_and_check`` before connecting.
    """
    name = _normalise_host(host)
    if not name:
        raise OutboundBlockedError("host must not be empty")
    ip = _literal_ip(name)
    if ip is not None:
        reason = ip_block_reason(
            ip, allow_private=allow_private, allow_loopback=allow_loopback
        )
        if reason:
            raise OutboundBlockedError(f"target {name} is a {reason}")
        return str(ip)
    if name in BLOCKED_HOSTNAMES:
        raise OutboundBlockedError(f"target {name!r} is an internal service name")
    if name in _LOOPBACK_NAMES or name.endswith(".localhost"):
        if not allow_loopback:
            raise OutboundBlockedError(f"target {name!r} is a loopback name")
    return name


def resolve_and_check(
    host: str,
    *,
    port: Optional[int] = None,
    allow_private: bool = True,
    allow_loopback: bool = False,
) -> List[str]:
    """Resolve ``host`` and check every address. Returns the checked IPs.

    Blocking (``socket.getaddrinfo``); async callers use
    ``resolve_and_check_async``.
    """
    name = check_host(host, allow_private=allow_private, allow_loopback=allow_loopback)
    if _literal_ip(name) is not None:
        return [name]
    try:
        infos = socket.getaddrinfo(name, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as exc:
        raise OutboundBlockedError(f"could not resolve {name!r}") from exc
    return _check_infos(name, infos, allow_private, allow_loopback)


async def resolve_and_check_async(
    host: str,
    *,
    port: Optional[int] = None,
    allow_private: bool = True,
    allow_loopback: bool = False,
) -> List[str]:
    """Async form of ``resolve_and_check`` (uses the loop's resolver)."""
    name = check_host(host, allow_private=allow_private, allow_loopback=allow_loopback)
    if _literal_ip(name) is not None:
        return [name]
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(name, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as exc:
        raise OutboundBlockedError(f"could not resolve {name!r}") from exc
    return _check_infos(name, infos, allow_private, allow_loopback)


def _check_infos(
    name: str, infos: Sequence, allow_private: bool, allow_loopback: bool
) -> List[str]:
    ips: List[str] = []
    for info in infos:
        ip = str(info[4][0]).split("%", 1)[0]
        reason = ip_block_reason(
            ip, allow_private=allow_private, allow_loopback=allow_loopback
        )
        if reason:
            raise OutboundBlockedError(f"{name!r} resolves to a {reason}")
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise OutboundBlockedError(f"could not resolve {name!r}")
    return ips


# ---------------------------------------------------------------------------
# URLs
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OutboundURL:
    """A parsed and checked outbound URL."""

    url: str
    scheme: str
    host: str
    port: int


def validate_url(
    url: str,
    *,
    allowed_schemes: Sequence[str] = ("https",),
    allow_private: bool = True,
    allow_loopback: bool = False,
) -> OutboundURL:
    """Check the shape of an outbound URL without DNS.

    Rejects other schemes, missing hosts, credentials in the URL, bad ports,
    blocked names and blocked literal IPs.
    """
    if not isinstance(url, str) or not url.strip():
        raise OutboundBlockedError("URL must be a non-empty string")
    if any(c in url for c in "\r\n\t ") or len(url) > 2048:
        raise OutboundBlockedError("URL contains whitespace or is too long")
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError as exc:
        raise OutboundBlockedError("URL is not valid") from exc
    scheme = (parts.scheme or "").lower()
    if scheme not in allowed_schemes:
        allowed = " or ".join(f"{s}://" for s in allowed_schemes)
        raise OutboundBlockedError(f"URL must start with {allowed}")
    if parts.username is not None or parts.password is not None:
        raise OutboundBlockedError("URL must not contain credentials")
    host = parts.hostname or ""
    if not host:
        raise OutboundBlockedError("URL has no host")
    checked = check_host(
        host, allow_private=allow_private, allow_loopback=allow_loopback
    )
    if port is None:
        port = 443 if scheme == "https" else 80
    return OutboundURL(url=url.strip(), scheme=scheme, host=checked, port=port)


def describe_url(url: str) -> str:
    """``scheme://host`` of a URL, safe to log. Never includes path or query."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or "?"
        return f"{parts.scheme or '?'}://{host}"
    except ValueError:
        return "<invalid url>"


# ---------------------------------------------------------------------------
# Connection pinning
# ---------------------------------------------------------------------------


def _build_pinned_resolver(pins: Dict[str, List[str]]):
    """Return an aiohttp resolver that only answers with the checked IPs."""
    from aiohttp.abc import AbstractResolver

    class PinnedResolver(AbstractResolver):
        """aiohttp resolver that answers only for pre-checked hosts."""

        def __init__(self, mapping: Dict[str, List[str]]) -> None:
            self._pins = {_normalise_host(k): list(v) for k, v in mapping.items()}

        async def resolve(  # type: ignore[override]
            self, host: str, port: int = 0, family: int = socket.AF_INET
        ) -> list:
            ips = self._pins.get(_normalise_host(host))
            if not ips:
                raise OSError(f"host {host!r} was not checked for outbound use")
            return [
                {
                    "hostname": host,
                    "host": ip,
                    "port": port,
                    "family": socket.AF_INET6 if ":" in ip else socket.AF_INET,
                    "proto": 0,
                    "flags": socket.AI_NUMERICHOST,
                }
                for ip in ips
            ]

        async def close(self) -> None:
            return None

    return PinnedResolver(pins)


async def pinned_aiohttp_connector(
    url: str,
    *,
    allowed_schemes: Sequence[str] = ("https", "http"),
    allow_private: bool = True,
    allow_loopback: bool = False,
):
    """Check ``url``, resolve it once and return a connector pinned to it.

    Returns an ``aiohttp.TCPConnector`` whose resolver only knows the checked
    addresses of the URL's host. Raises ``OutboundBlockedError``.
    """
    import aiohttp

    target = validate_url(
        url,
        allowed_schemes=allowed_schemes,
        allow_private=allow_private,
        allow_loopback=allow_loopback,
    )
    ips = await resolve_and_check_async(
        target.host,
        port=target.port,
        allow_private=allow_private,
        allow_loopback=allow_loopback,
    )
    resolver = _build_pinned_resolver({target.host: ips})
    return aiohttp.TCPConnector(resolver=resolver, use_dns_cache=False)


async def pin_url_for_httpx(
    url: str,
    *,
    allowed_schemes: Sequence[str] = ("https",),
    allow_private: bool = False,
    allow_loopback: bool = False,
) -> Tuple[str, Dict[str, str], Dict[str, str]]:
    """Check ``url``, resolve it once and rewrite it to the checked IP.

    Returns ``(pinned_url, headers, extensions)``. Send the request to
    ``pinned_url`` with the extra ``Host`` header and the ``sni_hostname``
    extension, so TLS still verifies the certificate against the real name.
    Raises ``OutboundBlockedError``.
    """
    target = validate_url(
        url,
        allowed_schemes=allowed_schemes,
        allow_private=allow_private,
        allow_loopback=allow_loopback,
    )
    ips = await resolve_and_check_async(
        target.host,
        port=target.port,
        allow_private=allow_private,
        allow_loopback=allow_loopback,
    )
    ip = ips[0]
    parts = urlsplit(target.url)
    ip_host = f"[{ip}]" if ":" in ip else ip
    default_port = 443 if target.scheme == "https" else 80
    netloc = (
        ip_host if parts.port in (None, default_port) else f"{ip_host}:{parts.port}"
    )
    pinned = urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    host_header = parts.netloc.rsplit("@", 1)[-1]
    extensions: Dict[str, str] = {}
    if target.scheme == "https" and _literal_ip(target.host) is None:
        extensions["sni_hostname"] = target.host
    return pinned, {"Host": host_header}, extensions
