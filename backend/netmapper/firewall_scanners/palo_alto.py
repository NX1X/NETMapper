"""
palo_alto.py - PAN-OS XML API firewall scanner.

Auth (two-step key generation at every poll start):
  GET /api/?type=keygen&user=<u>&password=<p>
  Returns XML: <response><result><key>...</key></result></response>
  Subsequent calls use ?key=<key> (query param, not header).

ARP fetch:
  GET /api/?type=op&cmd=<show><arp><entry name='all'/></arp></show>&key=<key>
  Returns XML with structure:
    <response><result><entries><entry>
      <ip>...</ip><mac>...</mac><interface>...</interface>
    </entry>...</entries></result></response>

VLAN derivation:
  PAN-OS sub-interface names encode the VLAN as a numeric suffix after the
  last dot (e.g. ``ethernet1/1.100`` -> vlan_id=100).  Physical interfaces
  without a dot suffix are mapped to vlan_id=0.

Config keys:
  hostname    - Panorama or NGFW host (FQDN or IP)
  username    - API user  (never logged)
  password    - API password  (never logged)
  verify_ssl  - bool, default True
"""

from __future__ import annotations

import logging

# defusedxml.ElementTree mirrors xml.etree.ElementTree's API but blocks
# XXE / billion-laughs / external-entity attacks. Already in the dep tree
# via py-serializable; no new direct dep needed.
import defusedxml.ElementTree as ET
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlencode

import aiohttp

from netmapper.arp_resolver import ArpEntry
from netmapper.firewall_scanners.base import FirewallArpResult, FirewallScanner

logger = logging.getLogger(__name__)

_ARP_CMD = "<show><arp><entry name='all'/></arp></show>"


class PaloAltoScanner(FirewallScanner):
    vendor_name = "palo_alto"

    def _base_url(self) -> str:
        return f"https://{self.config['hostname']}/api/"

    async def authenticate(self, session: aiohttp.ClientSession) -> None:
        """GET /api/?type=keygen to obtain an API key; store on self._session_token."""
        params = {
            "type": "keygen",
            "user": self.config["username"],
            "password": self.config["password"],
        }
        ssl = self.config.get("verify_ssl", True)
        url = self._base_url() + "?" + urlencode(params)
        try:
            async with session.get(url, ssl=ssl) as resp:
                if resp.status == 403 or resp.status == 401:
                    raise RuntimeError(f"PAN-OS keygen failed: HTTP {resp.status}")
                if resp.status != 200:
                    raise RuntimeError(f"PAN-OS keygen failed: HTTP {resp.status}")
                text = await resp.text()
                key = _parse_keygen_response(text)
                if not key:
                    raise RuntimeError("PAN-OS keygen response missing key")
                self._session_token = key
                logger.info(
                    "firewall.palo_alto: keygen success hostname=%s",
                    self.config.get("hostname"),
                )
        except aiohttp.ClientError as exc:
            logger.warning(
                "firewall.palo_alto: keygen network error hostname=%s: %s",
                self.config.get("hostname"),
                type(exc).__name__,
            )
            raise

    async def fetch_arp_table(
        self,
        session: aiohttp.ClientSession,
        vlan_filter: Optional[int] = None,
    ) -> FirewallArpResult:
        """GET /api/ with type=op cmd=show arp all and return parsed ArpEntry list."""
        if not self._session_token:
            return FirewallArpResult(
                success=False,
                error="no api key; authenticate() must be called first",
            )

        params = {
            "type": "op",
            "cmd": _ARP_CMD,
            "key": self._session_token,
        }
        ssl = self.config.get("verify_ssl", True)
        url = self._base_url() + "?" + urlencode(params)

        try:
            async with session.get(url, ssl=ssl) as resp:
                if resp.status in (401, 403):
                    self._session_token = None
                    return FirewallArpResult(
                        success=False,
                        http_status=resp.status,
                        error="api key expired or unauthorized",
                    )
                if resp.status >= 500:
                    return FirewallArpResult(
                        success=False,
                        http_status=resp.status,
                        error=f"server error {resp.status}",
                    )
                if resp.status != 200:
                    return FirewallArpResult(
                        success=False,
                        http_status=resp.status,
                        error=f"unexpected status {resp.status}",
                    )

                text = await resp.text()
                entries = self._parse_arp_response(text, vlan_filter)
                return FirewallArpResult(
                    success=True,
                    entries=entries,
                    http_status=200,
                )
        except aiohttp.ClientError as exc:
            return FirewallArpResult(
                success=False,
                error=f"network error: {type(exc).__name__}",
            )

    def _parse_arp_response(
        self, xml_text: str, vlan_filter: Optional[int]
    ) -> list[ArpEntry]:
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        source = self.source_kind()
        entries: list[ArpEntry] = []
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError as exc:
            logger.warning("firewall.palo_alto: XML parse error: %s", exc)
            return entries

        for entry in root.iter("entry"):
            ip_el = entry.find("ip")
            mac_el = entry.find("mac")
            iface_el = entry.find("interface")
            if ip_el is None or mac_el is None:
                continue
            ip = (ip_el.text or "").strip() or None
            mac = (mac_el.text or "").strip()
            if not mac:
                continue
            iface = (iface_el.text or "").strip() if iface_el is not None else ""
            vlan_id = _vlan_from_interface(iface)
            if vlan_filter is not None and vlan_id != vlan_filter:
                continue
            entries.append(
                ArpEntry(
                    mac_address=mac,
                    ip_address=ip,
                    vlan_id=vlan_id,
                    source_kind=source,
                    observed_at=now,
                )
            )
        return entries


def _parse_keygen_response(xml_text: str) -> Optional[str]:
    """Extract the API key from a PAN-OS keygen XML response.

    Returns the key string or None if not found or parse fails.
    """
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    key_el = root.find(".//key")
    if key_el is not None and key_el.text:
        return key_el.text.strip()
    return None


def _vlan_from_interface(interface: str) -> int:
    """Derive a VLAN ID from a PAN-OS interface name.

    Sub-interface convention: ``<base>.<vlan>`` where <vlan> is a
    non-negative integer (e.g. ``ethernet1/1.100`` -> 100,
    ``ae1.20`` -> 20).

    Loopback, management, and tunnel interfaces use the dotted-decimal
    suffix as a logical unit number, not a VLAN tag.  These are mapped
    to 0.

    Physical interfaces without a dot suffix -> 0.
    """
    _NON_VLAN_PREFIXES = ("loopback", "tunnel", "mgmt", "vlan", "vsys")
    lower = interface.lower()
    for prefix in _NON_VLAN_PREFIXES:
        if lower.startswith(prefix):
            return 0
    if "." in interface:
        suffix = interface.rsplit(".", 1)[-1]
        try:
            return int(suffix)
        except ValueError:
            pass
    return 0
