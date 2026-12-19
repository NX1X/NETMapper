"""UniFi Controller DHCP provider.

Polls the UniFi Network controller for active wireless/wired clients which
carry DHCP-assigned IP addresses.  Two login paths exist depending on the
controller generation:

  - **UniFi Cloud Key / classic NVR** (gen1/gen2): POST to
    ``/api/login`` with ``{username, password}``.  The response sets a
    ``unifises`` session cookie.  No CSRF token is used on classic
    controllers.

  - **UniFi OS (UDM-Pro, UDM-SE, Cloud Key Gen2 Plus running UniFi OS)**:
    POST to ``/api/auth/login``.  On success the response includes an
    ``X-CSRF-Token`` header that must be echoed in subsequent requests.

The provider tries the cloud-key path first unless ``is_unifi_os=true`` is
set in ``extra_json``.  If the cloud-key path returns 404 the provider
automatically retries against the OS endpoint.

Source row contract for kind='unifi':
    hostname:     Controller IP or FQDN (no scheme - HTTPS assumed)
    port:         (optional, default 443) HTTPS port
    username:     Local admin username
    password_enc: Local admin password (Fernet-encrypted at rest)
    transport:    (ignored - UniFi is always HTTPS)
    extra_json:   (optional)
                  {
                    "site":         "default",   // UniFi site name, default "default"
                    "verify_tls":   true,         // default true; false for self-signed certs
                    "is_unifi_os":  false         // force OS login path without 404 probe
                  }

Active clients endpoint: GET /api/s/<site>/stat/sta
Each client object (abbreviated):
    {
      "mac":         "aa:bb:cc:dd:ee:ff",
      "ip":          "192.168.1.42",
      "fixed_ip":    "192.168.1.42",   // alternative key
      "hostname":    "my-laptop",
      "name":        "John Laptop",    // user-assigned name
      "network_id":  "5a3b...",        // maps to subnet_id (string)
      "assoc_time":  1700000000,       // UNIX timestamp of last association
      "is_online":   true
    }

``expires_at`` is omitted (None) because UniFi does not expose raw DHCP
lease expiry timestamps in the client-stats endpoint; ``assoc_time`` is an
association time, not a lease expiry.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional

import httpx

from .base import DhcpProvider, LeaseDict, ProviderError
from .factory import DhcpProviderFactory

logger = logging.getLogger(__name__)

# Login endpoint for classic UniFi Network Application (Cloud Key, NVR).
_LOGIN_PATH_CLASSIC = "/api/login"
# Login endpoint for UniFi OS (UDM-Pro, UDM-SE, etc.).
_LOGIN_PATH_OS = "/api/auth/login"


def _normalize_mac(mac: str) -> str:
    """Lowercase MAC and normalise separator to colons."""
    mac = mac.lower().replace("-", ":").replace(".", ":")
    # Re-normalise if someone handed us a 12-char hex string (no separators).
    if len(mac) == 12 and ":" not in mac:
        mac = ":".join(mac[i : i + 2] for i in range(0, 12, 2))
    return mac


def _parse_client(raw: dict) -> Optional[LeaseDict]:
    """Convert a UniFi active-client object to the canonical LeaseDict shape."""
    mac = raw.get("mac")
    ip = raw.get("ip") or raw.get("fixed_ip")
    if not mac or not ip:
        # Clients without an IP are not useful as DHCP leases.
        return None

    hostname = raw.get("hostname") or raw.get("name") or None
    if hostname:
        hostname = hostname.strip() or None

    state = "active" if raw.get("is_online") else "expired"

    return {
        "ip_address": str(ip),
        "mac_address": _normalize_mac(str(mac)),
        "hostname": hostname,
        "subnet_id": raw.get("network_id"),  # string BSON id from UniFi
        "client_id": _normalize_mac(str(mac)),  # use MAC as client-id
        "valid_lifetime": None,  # not exposed by UniFi
        "expires_at": None,  # assoc_time is NOT lease expiry; skip
        "state": state,
        "source": "unifi",
    }


class UnifiProvider(DhcpProvider):
    """UniFi Network Controller active-client DHCP provider.

    Supports both classic UniFi Network Application (Cloud Key) and
    UniFi OS (UDM-Pro / UDM-SE) controller generations.
    """

    kind = "unifi"

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _build_base_url(self, source: Any) -> str:
        host = source.hostname
        if host.startswith(("http://", "https://")):
            return host.rstrip("/")
        port = source.port or 443
        return f"https://{host}:{port}"

    def _read_extra(self, source: Any) -> Dict[str, Any]:
        """Parse extra_json safely; return defaults if absent or broken."""
        defaults: Dict[str, Any] = {
            "site": "default",
            "verify_tls": True,
            "is_unifi_os": False,
        }
        if not source.extra_json:
            return defaults
        try:
            extra = json.loads(source.extra_json)
            if isinstance(extra, dict):
                if isinstance(extra.get("site"), str) and extra["site"]:
                    defaults["site"] = extra["site"]
                if isinstance(extra.get("verify_tls"), bool):
                    defaults["verify_tls"] = extra["verify_tls"]
                if isinstance(extra.get("is_unifi_os"), bool):
                    defaults["is_unifi_os"] = extra["is_unifi_os"]
        except (ValueError, TypeError):
            logger.debug("unifi: extra_json is not valid JSON; using defaults")
        return defaults

    async def _login(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        username: str,
        password: str,
        force_os: bool,
    ) -> None:
        """Log in to the UniFi controller; mutates ``client.cookies`` in place.

        For UniFi OS controllers the CSRF token returned in the
        ``X-CSRF-Token`` response header is stored on the client as a
        default header so subsequent GET requests carry it automatically.

        Raises:
            ProviderError: on authentication failure or unexpected HTTP status.
        """
        payload = {"username": username, "password": password}

        login_path = _LOGIN_PATH_OS if force_os else _LOGIN_PATH_CLASSIC

        try:
            resp = await client.post(
                f"{base_url}{login_path}",
                json=payload,
            )
        except httpx.RequestError as exc:
            raise ProviderError(f"UniFi: network error during login: {exc}") from exc

        # Cloud-key path returned 404 -> fall back to UniFi OS path.
        if resp.status_code == 404 and not force_os:
            logger.debug(
                "UniFi: %s returned 404; retrying with OS path %s",
                login_path,
                _LOGIN_PATH_OS,
            )
            try:
                resp = await client.post(
                    f"{base_url}{_LOGIN_PATH_OS}",
                    json=payload,
                )
            except httpx.RequestError as exc:
                raise ProviderError(
                    f"UniFi: network error during OS-path login: {exc}"
                ) from exc

        if resp.status_code == 400:
            raise ProviderError("UniFi: login rejected (400). Check username/password.")
        if resp.status_code == 401:
            raise ProviderError("UniFi: login rejected (401). Check username/password.")
        if not resp.is_success:
            raise ProviderError(
                f"UniFi: login returned unexpected status {resp.status_code}."
            )

        # Persist CSRF token for UniFi OS controllers.
        csrf = resp.headers.get("X-CSRF-Token")
        if csrf:
            client.headers["X-CSRF-Token"] = csrf

    async def _fetch_clients(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        site: str,
    ) -> List[dict]:
        """Fetch active client list from the controller.

        Raises:
            ProviderError: on HTTP errors or unexpected response shape.
        """
        url = f"{base_url}/api/s/{site}/stat/sta"
        try:
            resp = await client.get(url)
        except httpx.RequestError as exc:
            raise ProviderError(
                f"UniFi: network error fetching clients: {exc}"
            ) from exc

        if resp.status_code == 401:
            raise ProviderError(
                "UniFi: session expired or credentials invalid when fetching clients (401)."
            )
        if not resp.is_success:
            raise ProviderError(
                f"UniFi: clients endpoint returned status {resp.status_code}."
            )

        try:
            body = resp.json()
        except Exception as exc:
            raise ProviderError(
                f"UniFi: non-JSON response from clients endpoint: {exc}"
            ) from exc

        # UniFi wraps responses in {"meta": {...}, "data": [...]}
        if isinstance(body, dict):
            data = body.get("data", [])
        elif isinstance(body, list):
            data = body
        else:
            raise ProviderError(
                f"UniFi: unexpected response shape from clients endpoint: {type(body)!r}"
            )

        if not isinstance(data, list):
            raise ProviderError(f"UniFi: 'data' field is not a list: {type(data)!r}")
        return data

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    async def fetch_leases(self, source: Any) -> List[LeaseDict]:
        host = source.hostname
        username = source.username
        password = source.password_enc

        if not host or not username or not password:
            raise ProviderError(
                "UniFi source requires hostname, username, and password."
            )

        extra = self._read_extra(source)
        site: str = extra["site"]
        verify_tls: bool = extra["verify_tls"]
        is_unifi_os: bool = extra["is_unifi_os"]

        base_url = self._build_base_url(source)

        try:
            async with httpx.AsyncClient(
                verify=verify_tls,
                timeout=15.0,
                follow_redirects=True,
            ) as client:
                await self._login(
                    client, base_url, username, password, force_os=is_unifi_os
                )
                raw_clients = await self._fetch_clients(client, base_url, site)
        except ProviderError:
            raise
        except httpx.RequestError as exc:
            raise ProviderError(f"UniFi: connection error: {exc}") from exc

        leases: List[LeaseDict] = []
        for raw in raw_clients:
            if not isinstance(raw, dict):
                continue
            parsed = _parse_client(raw)
            if parsed is not None:
                leases.append(parsed)
        return leases

    async def test_connection(self, source: Any) -> Dict[str, Any]:
        try:
            leases = await self.fetch_leases(source)
            return {
                "ok": True,
                "detail": (
                    f"Connected to UniFi controller. "
                    f"{len(leases)} active client(s) returned."
                ),
            }
        except ProviderError as exc:
            return {"ok": False, "detail": str(exc)}


DhcpProviderFactory.register("unifi", UnifiProvider)
