"""OPNsense DHCP provider.

Polls the OPNsense REST API for DHCPv4 leases.

OPNsense exposes a REST API protected by HTTP Basic authentication
using an API key + API secret pair.  The leases endpoint returns a
paginated JSON envelope.

Source row contract for kind='opnsense':
    hostname:     OPNsense host IP or FQDN (no scheme - HTTPS assumed)
    port:         (optional, default 443) HTTPS port
    username:     OPNsense API key
    password_enc: OPNsense API secret (Fernet-encrypted at rest)
    transport:    (ignored - OPNsense is always HTTPS for the REST API)
    extra_json:   (optional)
                  {
                    "verify_tls": false   // default true; false for self-signed certs
                  }

REST endpoint: GET /api/dhcpv4/leases/searchLease
Response shape:
    {
      "rows": [
        {
          "address":  "192.168.1.42",
          "hwaddr":   "aa:bb:cc:dd:ee:ff",
          "hostname": "my-host",
          "ends":     "2026-05-28 12:00:00",   // may be absent
          "state":    "active"                  // "active"|"free"|"expired"|"abandoned"
        },
        ...
      ],
      "rowCount": N
    }

``state`` is coerced: "active" -> "active"; anything else -> "expired".
"""

from __future__ import annotations

import json
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional

import httpx

from .base import DhcpProvider, LeaseDict, ProviderError
from .factory import DhcpProviderFactory

logger = logging.getLogger(__name__)

# OPNsense state strings that map to our "active" canonical state.
_ACTIVE_STATES = {"active"}

# Endpoint path on the OPNsense host.
_LEASES_PATH = "/api/dhcpv4/leases/searchLease"


def _normalize_mac(mac: str) -> str:
    """Lowercase MAC and normalise separator to colons."""
    mac = mac.lower().replace("-", ":").replace(".", ":")
    if len(mac) == 12 and ":" not in mac:
        mac = ":".join(mac[i : i + 2] for i in range(0, 12, 2))
    return mac


def _parse_expires(raw_ends: Any) -> Optional[datetime]:
    """Parse OPNsense 'ends' timestamp string into a datetime."""
    if not raw_ends or not isinstance(raw_ends, str):
        return None
    raw_ends = raw_ends.strip()
    for fmt in (
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%SZ",
    ):
        try:
            return datetime.strptime(raw_ends, fmt)
        except ValueError:
            continue
    return None


def _parse_lease(row: dict) -> Optional[LeaseDict]:
    """Convert one OPNsense lease row to the canonical LeaseDict shape."""
    ip = row.get("address")
    mac = row.get("hwaddr")
    if not ip or not mac:
        return None

    hostname = row.get("hostname") or None
    if hostname and isinstance(hostname, str):
        hostname = hostname.strip() or None

    raw_state = str(row.get("state", "")).lower()
    state = "active" if raw_state in _ACTIVE_STATES else "expired"
    expires_at = _parse_expires(row.get("ends"))

    return {
        "ip_address": str(ip),
        "mac_address": _normalize_mac(str(mac)),
        "hostname": hostname,
        "subnet_id": None,
        "client_id": None,
        "valid_lifetime": None,
        "expires_at": expires_at,
        "state": state,
        "source": "opnsense",
    }


class OpnsenseProvider(DhcpProvider):
    """OPNsense REST API DHCP provider.

    Authenticates with API key + secret via HTTP Basic auth.
    """

    kind = "opnsense"

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _build_url(self, source: Any) -> str:
        host = source.hostname or ""
        if host.startswith(("http://", "https://")):
            return host.rstrip("/") + _LEASES_PATH
        port = source.port or 443
        return f"https://{host}:{port}{_LEASES_PATH}"

    def _read_verify_tls(self, source: Any) -> bool:
        if not source.extra_json:
            return True
        try:
            extra = json.loads(source.extra_json)
            if isinstance(extra, dict) and isinstance(extra.get("verify_tls"), bool):
                return extra["verify_tls"]
        except (ValueError, TypeError):
            logger.debug("opnsense: extra_json is not valid JSON; using defaults")
        return True

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    async def fetch_leases(self, source: Any) -> List[LeaseDict]:
        host = source.hostname
        api_key = source.username
        api_secret = source.password_enc

        if not host or not api_key or not api_secret:
            raise ProviderError(
                "opnsense source requires hostname, username (API key), "
                "and password (API secret)."
            )

        url = self._build_url(source)
        verify_tls = self._read_verify_tls(source)

        try:
            async with httpx.AsyncClient(
                verify=verify_tls,
                timeout=30.0,
            ) as client:
                resp = await client.get(
                    url,
                    auth=(api_key, api_secret),
                )
        except httpx.RequestError as exc:
            raise ProviderError(f"opnsense: network error: {exc}") from exc

        if resp.status_code == 401:
            raise ProviderError(
                "opnsense: authentication rejected (401). "
                "Check the API key and secret."
            )
        if not resp.is_success:
            raise ProviderError(
                f"opnsense: leases endpoint returned HTTP {resp.status_code}."
            )

        try:
            body = resp.json()
        except Exception as exc:  # noqa: BLE001
            raise ProviderError(
                f"opnsense: non-JSON response from leases endpoint: {exc}"
            ) from exc

        if not isinstance(body, dict):
            raise ProviderError(f"opnsense: unexpected response shape: {type(body)!r}")

        rows = body.get("rows", [])
        if not isinstance(rows, list):
            raise ProviderError(f"opnsense: 'rows' field is not a list: {type(rows)!r}")

        leases: List[LeaseDict] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            parsed = _parse_lease(row)
            if parsed is not None:
                leases.append(parsed)
        return leases

    async def test_connection(self, source: Any) -> Dict[str, Any]:
        try:
            leases = await self.fetch_leases(source)
            return {
                "ok": True,
                "detail": (f"Connected to OPNsense. {len(leases)} lease(s) returned."),
            }
        except ProviderError as exc:
            return {"ok": False, "detail": str(exc)}


DhcpProviderFactory.register("opnsense", OpnsenseProvider)
