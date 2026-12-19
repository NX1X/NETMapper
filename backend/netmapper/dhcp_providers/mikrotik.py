"""MikroTik RouterOS DHCP provider.

Polls the RouterOS REST API (introduced in v7.1+) for DHCP leases.
Uses `httpx` which is already a backend dep, so no new install.

Source row contract for kind='mikrotik':
    hostname:     Router hostname or IP. REST is over HTTPS by default
                  on port 443/8443; HTTP also works for testing.
                  Set `scheme` in extra_json to override the default
                  (https). e.g. "http://10.0.0.1" or "https://10.0.0.1:8443"
    port:         (optional) override port; if not set we use 443 for
                  https and 80 for http.
    username:     RouterOS user with read access to /ip/dhcp-server/lease
    password_enc: RouterOS user password
    transport:    (unused)
    extra_json:   (optional)
                  {"scheme": "https"|"http",     # default https
                   "verify_tls": true}           # default true
                  Set verify_tls=false ONLY for self-signed certs on a
                  trusted network. The default refuses to talk to a
                  cert it can't verify.

REST endpoint: GET /rest/ip/dhcp-server/lease
Response shape: a JSON array of lease objects. Each object has roughly:
    {
      ".id": "*1",
      "active-address": "10.0.0.42",
      "active-mac-address": "AA:BB:CC:DD:EE:FF",
      "host-name": "my-laptop",
      "status": "bound" | "waiting" | "offered" | "expired",
      "expires-after": "12h45m30s",
      "server": "default",
      ...
    }
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import httpx

from .base import DhcpProvider, LeaseDict, ProviderError
from .factory import DhcpProviderFactory

logger = logging.getLogger(__name__)

# RouterOS status -> canonical state.
_STATUS_MAP = {
    "bound": "active",
    "waiting": "active",  # negotiating; still "active" from inventory view
    "offered": "active",
    "expired": "expired",
}

# Parse RouterOS time strings like "1w2d3h4m5s" or "12h45m30s" into a
# timedelta. RouterOS omits units that are zero (e.g. "45s").
_TIME_PART_RE = re.compile(r"(\d+)([wdhms])")


def _parse_routeros_duration(text: str) -> Optional[timedelta]:
    """Parse RouterOS time-spec into a timedelta. None on unparseable."""
    if not text:
        return None
    units = {
        "w": ("weeks", 1),
        "d": ("days", 1),
        "h": ("hours", 1),
        "m": ("minutes", 1),
        "s": ("seconds", 1),
    }
    delta = timedelta()
    found_any = False
    for match in _TIME_PART_RE.finditer(text):
        amount = int(match.group(1))
        unit = match.group(2)
        key, _ = units[unit]
        delta += timedelta(**{key: amount})
        found_any = True
    return delta if found_any else None


def _parse_lease(raw: dict) -> Optional[LeaseDict]:
    """Convert a RouterOS lease object to the canonical shape."""
    ip = raw.get("active-address") or raw.get("address")
    mac = raw.get("active-mac-address") or raw.get("mac-address")
    if not ip or not mac:
        return None
    hostname = raw.get("host-name") or raw.get("comment") or None
    status = (raw.get("status") or "bound").lower()
    state = _STATUS_MAP.get(status, "active")

    expires_at: Optional[datetime] = None
    expires_after = raw.get("expires-after")
    if isinstance(expires_after, str):
        delta = _parse_routeros_duration(expires_after)
        if delta is not None:
            expires_at = datetime.now(timezone.utc) + delta

    return {
        "ip_address": str(ip),
        "mac_address": str(mac).lower(),
        "hostname": hostname.strip() if hostname else None,
        "subnet_id": None,
        "client_id": raw.get("client-id"),
        "valid_lifetime": None,
        "expires_at": expires_at,
        "state": state,
        "source": "mikrotik",
    }


class MikrotikProvider(DhcpProvider):
    """RouterOS v7 REST API provider."""

    kind = "mikrotik"

    async def fetch_leases(self, source: Any) -> List[LeaseDict]:
        host = source.hostname
        user = source.username
        password = source.password_enc

        if not host or not user or not password:
            raise ProviderError(
                "mikrotik source requires hostname, username, and password."
            )

        scheme = "https"
        verify_tls = True
        if source.extra_json:
            try:
                extra = json.loads(source.extra_json)
                if isinstance(extra, dict):
                    if extra.get("scheme") in ("http", "https"):
                        scheme = extra["scheme"]
                    if isinstance(extra.get("verify_tls"), bool):
                        verify_tls = extra["verify_tls"]
            except (ValueError, TypeError):
                logger.debug("mikrotik: extra_json is not valid JSON; using defaults")

        # If the hostname already carries a scheme, respect it.
        if host.startswith(("http://", "https://")):
            base = host.rstrip("/")
        else:
            port_suffix = f":{source.port}" if source.port else ""
            base = f"{scheme}://{host}{port_suffix}"

        url = f"{base}/rest/ip/dhcp-server/lease"
        auth = httpx.BasicAuth(user, password)

        try:
            async with httpx.AsyncClient(
                verify=verify_tls, timeout=15.0, auth=auth
            ) as client:
                resp = await client.get(url)
                if resp.status_code == 401:
                    raise ProviderError(
                        "RouterOS rejected credentials (401). Check the "
                        "username/password and that the user has read "
                        "access to the REST API."
                    )
                resp.raise_for_status()
                data = resp.json()
        except httpx.RequestError as exc:
            raise ProviderError(f"RouterOS REST error: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise ProviderError(f"RouterOS REST returned non-JSON: {exc}") from exc

        if not isinstance(data, list):
            raise ProviderError(
                f"RouterOS REST response unexpected shape: {type(data)!r}"
            )

        leases: List[LeaseDict] = []
        for raw in data:
            if not isinstance(raw, dict):
                continue
            parsed = _parse_lease(raw)
            if parsed is not None:
                leases.append(parsed)
        return leases

    async def test_connection(self, source: Any) -> Dict[str, Any]:
        try:
            leases = await self.fetch_leases(source)
            return {
                "ok": True,
                "detail": f"Connected to RouterOS REST. {len(leases)} lease(s) returned.",
            }
        except ProviderError as exc:
            return {"ok": False, "detail": str(exc)}


DhcpProviderFactory.register("mikrotik", MikrotikProvider)
