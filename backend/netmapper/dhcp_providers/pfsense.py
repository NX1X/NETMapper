"""pfSense DHCP provider.

Polls a pfSense firewall for DHCP leases via XML-RPC over HTTPS.

pfSense exposes a ``/xmlrpc.php`` endpoint that accepts XML-RPC calls
authenticated via HTTP Basic.  The ``exec_php`` method executes an
arbitrary PHP fragment server-side; we use it to call
``system_get_dhcpd_dhcp_lease_data()`` which returns the full DHCP
lease table as a JSON-encoded array.

Source row contract for kind='pfsense':
    hostname:     pfSense host IP or FQDN (no scheme - HTTPS assumed)
    port:         (optional, default 443) HTTPS port
    username:     pfSense admin username (usually "admin")
    password_enc: pfSense admin password (Fernet-encrypted at rest)
    transport:    (ignored - pfSense is always HTTPS for XML-RPC)
    extra_json:   (optional)
                  {
                    "verify_tls": false   // default true; false for self-signed certs
                  }

XML-RPC method: ``pfsense.exec_php``
PHP fragment injected:
    $leases = system_get_dhcpd_dhcp_lease_data();
    return json_encode($leases);

Response shape (JSON-decoded from the XML-RPC string return):
    [
      {
        "ip":       "192.168.1.42",
        "mac":      "aa:bb:cc:dd:ee:ff",
        "hostname": "my-host",
        "end":      "2026-05-28T12:00:00",   // ISO-8601, may be absent
        "act":      "active"                 // "active" | "expired" | ...
      },
      ...
    ]

``expires_at`` is parsed from ``lease['end']`` (ISO-8601).
``state`` is "active" if ``lease['act'] == 'active'`` else "expired".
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

# The PHP fragment that pfSense exec_php will evaluate.
_FETCH_PHP = (
    "$leases = system_get_dhcpd_dhcp_lease_data(); return json_encode($leases);"
)


def _normalize_mac(mac: str) -> str:
    """Lowercase MAC and normalise separator to colons."""
    mac = mac.lower().replace("-", ":").replace(".", ":")
    # Bare 12-char hex with no separators.
    if len(mac) == 12 and ":" not in mac:
        mac = ":".join(mac[i : i + 2] for i in range(0, 12, 2))
    return mac


def _parse_expires(raw_end: Any) -> Optional[datetime]:
    """Parse an ISO-8601 string (or None) into a datetime."""
    if not raw_end:
        return None
    if isinstance(raw_end, str):
        raw_end = raw_end.strip()
        for fmt in (
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%SZ",
        ):
            try:
                return datetime.strptime(raw_end, fmt)
            except ValueError:
                continue
    return None


def _parse_lease(raw: dict) -> Optional[LeaseDict]:
    """Convert one pfSense lease dict to the canonical LeaseDict shape."""
    ip = raw.get("ip")
    mac = raw.get("mac")
    if not ip or not mac:
        return None

    hostname = raw.get("hostname") or None
    if hostname and isinstance(hostname, str):
        hostname = hostname.strip() or None

    state = "active" if str(raw.get("act", "")).lower() == "active" else "expired"
    expires_at = _parse_expires(raw.get("end"))

    return {
        "ip_address": str(ip),
        "mac_address": _normalize_mac(str(mac)),
        "hostname": hostname,
        "subnet_id": None,
        "client_id": None,
        "valid_lifetime": None,
        "expires_at": expires_at,
        "state": state,
        "source": "pfsense",
    }


class PfsenseProvider(DhcpProvider):
    """pfSense XML-RPC DHCP provider.

    Uses the ``exec_php`` XML-RPC method over HTTPS with HTTP Basic auth.
    """

    kind = "pfsense"

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _build_url(self, source: Any) -> str:
        host = source.hostname or ""
        if host.startswith(("http://", "https://")):
            return host.rstrip("/") + "/xmlrpc.php"
        port = source.port or 443
        return f"https://{host}:{port}/xmlrpc.php"

    def _read_verify_tls(self, source: Any) -> bool:
        if not source.extra_json:
            return True
        try:
            extra = json.loads(source.extra_json)
            if isinstance(extra, dict) and isinstance(extra.get("verify_tls"), bool):
                return extra["verify_tls"]
        except (ValueError, TypeError):
            logger.debug("pfsense: extra_json is not valid JSON; using defaults")
        return True

    def _build_xmlrpc_body(self, php: str) -> bytes:
        """Build the minimal XML-RPC body for exec_php."""
        # Escape XML special characters in the PHP fragment.
        escaped = php.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<methodCall>"
            "<methodName>pfsense.exec_php</methodName>"
            "<params><param><value><string>"
            f"{escaped}"
            "</string></value></param></params>"
            "</methodCall>"
        )
        return xml.encode("utf-8")

    def _parse_xmlrpc_response(self, text: str) -> str:
        """Extract the string value from an XML-RPC methodResponse."""
        # We use stdlib xml.etree for lightweight parsing rather than the
        # legacy xmlrpc.client ServerProxy which requires a socket
        # connection.  This keeps the provider testable with httpx mocks.
        #
        # defusedxml.ElementTree mirrors xml.etree.ElementTree's API but blocks
        # XXE / billion-laughs / external-entity attacks. Already in the dep
        # tree via py-serializable; no new direct dep needed.
        import defusedxml.ElementTree as ET  # noqa: PLC0415

        try:
            root = ET.fromstring(text)
        except ET.ParseError as exc:
            raise ProviderError(f"pfSense: malformed XML-RPC response: {exc}") from exc

        # Check for fault.
        fault = root.find(".//fault")
        if fault is not None:
            fault_str = ET.tostring(fault, encoding="unicode")
            raise ProviderError(f"pfSense: XML-RPC fault: {fault_str[:300]}")

        # Extract the first <string> under <methodResponse>.
        string_el = root.find(".//params/param/value/string")
        if string_el is None:
            # Fallback: maybe the value element has direct text (no <string> child).
            value_el = root.find(".//params/param/value")
            if value_el is not None and value_el.text:
                return value_el.text.strip()
            raise ProviderError("pfSense: XML-RPC response has no string return value.")
        return (string_el.text or "").strip()

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    async def fetch_leases(self, source: Any) -> List[LeaseDict]:
        host = source.hostname
        username = source.username
        password = source.password_enc

        if not host or not username or not password:
            raise ProviderError(
                "pfSense source requires hostname, username, and password."
            )

        url = self._build_url(source)
        verify_tls = self._read_verify_tls(source)
        body = self._build_xmlrpc_body(_FETCH_PHP)

        try:
            async with httpx.AsyncClient(
                verify=verify_tls,
                timeout=30.0,
            ) as client:
                resp = await client.post(
                    url,
                    content=body,
                    headers={"Content-Type": "text/xml"},
                    auth=(username, password),
                )
        except httpx.RequestError as exc:
            raise ProviderError(f"pfSense: network error: {exc}") from exc

        if resp.status_code == 401:
            raise ProviderError(
                "pfSense: authentication rejected (401). Check username/password."
            )
        if not resp.is_success:
            raise ProviderError(
                f"pfSense: XML-RPC endpoint returned HTTP {resp.status_code}."
            )

        try:
            raw_json = self._parse_xmlrpc_response(resp.text)
        except ProviderError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise ProviderError(f"pfSense: response parse error: {exc}") from exc

        try:
            lease_list = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise ProviderError(f"pfSense: exec_php returned non-JSON: {exc}") from exc

        if not isinstance(lease_list, list):
            raise ProviderError(
                f"pfSense: expected lease list, got {type(lease_list)!r}."
            )

        leases: List[LeaseDict] = []
        for raw in lease_list:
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
                "detail": (f"Connected to pfSense. {len(leases)} lease(s) returned."),
            }
        except ProviderError as exc:
            return {"ok": False, "detail": str(exc)}


DhcpProviderFactory.register("pfsense", PfsenseProvider)
