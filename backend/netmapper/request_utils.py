"""Request helpers shared by Core routes and edition plugins.

Kept out of ``main.py`` so a plugin router can import them while ``main`` is
still being imported.

Client IP source
----------------
NETMapper never parses ``X-Forwarded-For`` itself. Any client can send that
header, so trusting it here would let a caller pick the IP that lands in the
audit log and in the rate-limit key. Behind a reverse proxy, uvicorn runs
with ``--proxy-headers --forwarded-allow-ips=$NETMAPPER_FORWARDED_ALLOW_IPS``.
Uvicorn then rewrites ``request.client.host`` (the ASGI ``scope["client"]``)
to the real client IP, and only for requests that come from a trusted proxy.
Every IP-based decision (audit rows, login rate limits, the admin IP
allowlist) reads that one value.
"""

from __future__ import annotations

from typing import Optional

from fastapi import Request


def _request_ip(request: Optional[Request]) -> Optional[str]:
    """Client IP for AuditLog rows and rate-limit keys.

    Returns ``request.client.host``, which uvicorn fills from trusted proxy
    headers only (see the module docstring). Returns None when there is no
    request or no client address. Tests that use TestClient get
    ``"testclient"``.
    """
    if request is None:
        return None
    try:
        return request.client.host if request.client else None
    except Exception:  # noqa: BLE001
        return None


def _request_ip_from_scope(request: Request) -> Optional[str]:
    """Client IP from the request; same source as ``_request_ip``.

    Kept as a separate name because edition plugins import it. It does NOT
    read ``X-Forwarded-For``: uvicorn has already applied trusted proxy
    headers to ``request.client``.
    """
    return _request_ip(request)
