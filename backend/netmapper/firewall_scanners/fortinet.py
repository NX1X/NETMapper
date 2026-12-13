"""
fortinet.py - FortiOS REST API firewall scanner.

Auth: API token via ``Authorization: Bearer <token>`` header per request.
No session state; authenticate() is a no-op validation step.

ARP fetch: GET /api/v2/monitor/network/arp
  Optional ?vdom=<vdom> query parameter (default "root").

Response: { "results": [{ "ip": "...", "mac": "...", "interface": "...",
                          "vlan": <int>, ... }] }

Config keys:
  hostname    - FortiGate host (FQDN or IP)
  api_token   - REST API token  (never logged)
  vdom        - virtual domain, default "root"
  verify_ssl  - bool, default True
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Optional

import aiohttp

from netmapper.arp_resolver import ArpEntry
from netmapper.firewall_scanners.base import FirewallArpResult, FirewallScanner

logger = logging.getLogger(__name__)


class FortinetScanner(FirewallScanner):
    vendor_name = "fortinet"

    def _base_url(self) -> str:
        return f"https://{self.config['hostname']}"

    def _auth_headers(self) -> dict:
        return {"Authorization": f"Bearer {self.config['api_token']}"}

    async def authenticate(self, session: aiohttp.ClientSession) -> None:
        """No-op: Fortinet uses per-request bearer tokens.

        Called by the base run() entrypoint; we simply mark ourselves
        authenticated so the token is ready for fetch_arp_table().
        """
        self._session_token = self.config.get("api_token", "")
        logger.info(
            "firewall.fortinet: bearer auth ready hostname=%s",
            self.config.get("hostname"),
        )

    async def fetch_arp_table(
        self,
        session: aiohttp.ClientSession,
        vlan_filter: Optional[int] = None,
    ) -> FirewallArpResult:
        """GET /api/v2/monitor/network/arp and return parsed ArpEntry list."""
        url = f"{self._base_url()}/api/v2/monitor/network/arp"
        vdom = self.config.get("vdom", "root")
        params = {"vdom": vdom}
        ssl = self.config.get("verify_ssl", True)
        headers = self._auth_headers()

        try:
            async with session.get(
                url, headers=headers, params=params, ssl=ssl
            ) as resp:
                if resp.status == 401:
                    return FirewallArpResult(
                        success=False,
                        http_status=401,
                        error="unauthorized: check api_token",
                    )
                if resp.status == 403:
                    return FirewallArpResult(
                        success=False,
                        http_status=403,
                        error="forbidden: insufficient api_token scope",
                    )
                if resp.status == 404:
                    return FirewallArpResult(
                        success=False,
                        http_status=404,
                        error=f"not found: check vdom '{vdom}'",
                    )
                if resp.status == 429:
                    retry_after = resp.headers.get("Retry-After", "1")
                    return FirewallArpResult(
                        success=False,
                        http_status=429,
                        error=retry_after,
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

                body = await resp.json()
                entries = self._parse_arp_entries(body, vlan_filter)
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

    def _parse_arp_entries(
        self, body: dict, vlan_filter: Optional[int]
    ) -> list[ArpEntry]:
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        raw = body.get("results", [])
        entries: list[ArpEntry] = []
        source = self.source_kind()
        for item in raw:
            vlan_id = item.get("vlan", 0)
            if vlan_id is None:
                vlan_id = 0
            try:
                vlan_id = int(vlan_id)
            except (ValueError, TypeError):
                vlan_id = 0
            if vlan_filter is not None and vlan_id != vlan_filter:
                continue
            mac = item.get("mac", "")
            ip = item.get("ip", "") or None
            if not mac:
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
