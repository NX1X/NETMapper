"""Kea Control Agent DHCP provider.

Refactor of the env-var-driven `dhcp_kea.py` into the plugin shape. The
old `dhcp_kea.py` module is kept as a transitional facade so the existing
endpoints and tests keep working; this provider is what new
`DhcpSource(kind='kea')` rows go through.

Source row contract for kind='kea':
    hostname:     Kea Control Agent base URL (e.g. http://kea:8000)
    port:         (optional) ignored - the URL on `hostname` includes
                  the port; kept on the row for symmetry with other
                  providers and future use.
    username:     (optional) HTTP Basic auth username
    password_enc: (optional) HTTP Basic auth password (Fernet-encrypted)
    extra_json:   (unused for Kea)
    transport:    (unused for Kea)
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import aiohttp

from .base import DhcpProvider, LeaseDict, ProviderError
from .factory import DhcpProviderFactory

logger = logging.getLogger(__name__)

_TIMEOUT_SECONDS = 10


def _parse_kea_epoch(epoch: Any) -> Optional[datetime]:
    """Convert a Kea epoch (integer Unix seconds) to a naive UTC datetime."""
    if epoch is None:
        return None
    try:
        # Naive parity with DhcpLease.expires_at DB column.
        return datetime.fromtimestamp(int(epoch), tz=timezone.utc).replace(tzinfo=None)
    except (ValueError, TypeError, OSError):
        return None


def _kea_state_to_str(state: Any) -> str:
    """Convert a Kea lease state integer to a human-readable string."""
    _MAP = {0: "active", 1: "declined", 2: "expired", 3: "reserved"}
    try:
        return _MAP.get(int(state), "active")
    except (ValueError, TypeError):
        return "active"


def _parse_lease(raw: dict) -> LeaseDict:
    """Parse one Kea lease dict into the canonical LeaseDict shape."""
    ip = raw.get("ip-address", "")
    mac = raw.get("hw-address", "")
    hostname = raw.get("hostname") or None
    subnet_id = raw.get("subnet-id")
    client_id = raw.get("client-id") or None
    valid_lifetime = raw.get("valid-lft")
    cltt = raw.get("cltt")

    expires_at: Optional[datetime] = None
    if cltt is not None and valid_lifetime is not None:
        try:
            # Naive parity with DhcpLease.expires_at DB column.
            expires_at = datetime.fromtimestamp(
                int(cltt) + int(valid_lifetime), tz=timezone.utc
            ).replace(tzinfo=None)
        except (ValueError, TypeError, OSError):
            expires_at = None

    return {
        "ip_address": ip,
        "mac_address": mac,
        "hostname": hostname,
        "subnet_id": int(subnet_id) if subnet_id is not None else None,
        "client_id": client_id,
        "valid_lifetime": int(valid_lifetime) if valid_lifetime is not None else None,
        "expires_at": expires_at,
        "state": _kea_state_to_str(raw.get("state", 0)),
        "source": "kea",
    }


class KeaProvider(DhcpProvider):
    """Kea Control Agent provider."""

    kind = "kea"

    async def fetch_leases(self, source: Any) -> List[LeaseDict]:
        """POST `lease4-get-all` to the Control Agent and parse the response."""
        url = source.hostname
        if not url:
            raise ProviderError("Kea source has no hostname")

        endpoint = url.rstrip("/") + "/"
        username: Optional[str] = source.username
        # source.password_enc reads through the EncryptedString TypeDecorator
        # so we get plaintext here without touching Fernet directly.
        password: Optional[str] = source.password_enc

        auth = None
        if username and password:
            auth = aiohttp.BasicAuth(username, password)

        payload = {"command": "lease4-get-all", "service": ["dhcp4"]}
        timeout = aiohttp.ClientTimeout(total=_TIMEOUT_SECONDS)

        try:
            async with aiohttp.ClientSession(auth=auth, timeout=timeout) as session:
                async with session.post(endpoint, json=payload) as resp:
                    resp.raise_for_status()
                    data = await resp.json(content_type=None)
        except aiohttp.ClientError as exc:
            raise ProviderError(f"Kea HTTP error: {exc}") from exc
        except Exception as exc:  # noqa: BLE001
            raise ProviderError(f"Kea unexpected error: {exc}") from exc

        if not isinstance(data, list) or not data:
            raise ProviderError(f"Unexpected Kea response shape: {type(data)!r}")

        result = data[0]
        result_code = result.get("result", -1)

        # 0 = success, 3 = empty (no leases - not an error).
        if result_code not in (0, 3):
            text = result.get("text", "")
            raise ProviderError(
                f"Kea lease4-get-all returned result={result_code}: {text!r}"
            )

        if result_code == 3:
            return []

        arguments = result.get("arguments", {})
        raw_leases = arguments.get("leases", [])
        if not isinstance(raw_leases, list):
            raise ProviderError(
                f"Kea arguments.leases is not a list: {type(raw_leases)!r}"
            )
        return [_parse_lease(r) for r in raw_leases]

    async def test_connection(self, source: Any) -> Dict[str, Any]:
        """Probe the CA endpoint - count leases and return success/failure."""
        try:
            leases = await self.fetch_leases(source)
            return {
                "ok": True,
                "detail": f"Connected. {len(leases)} lease(s) returned.",
            }
        except ProviderError as exc:
            return {"ok": False, "detail": str(exc)}


# Register on import (factory.py imports this module).
DhcpProviderFactory.register("kea", KeaProvider)
