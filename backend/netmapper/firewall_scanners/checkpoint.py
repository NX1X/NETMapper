"""
checkpoint.py - Checkpoint Gaia REST API firewall scanner.

Auth flow:
  POST /web_api/login  -> { "sid": "..." }
  POST /web_api/show-arp  with X-chkp-sid header -> { "arp-entries": [...] }
  POST /web_api/logout  with X-chkp-sid header (best-effort, at end of poll)

Config keys:
  hostname     - Gaia management host (FQDN or IP)
  username     - API user
  password     - API password  (never logged)
  verify_ssl   - bool, default True

Session IDs are cached and reused across calls within a single run().
Sessions are limited on the appliance, so we always log out after polling.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Optional

import aiohttp

from netmapper.arp_resolver import ArpEntry
from netmapper.firewall_scanners.base import FirewallArpResult, FirewallScanner

logger = logging.getLogger(__name__)


class CheckpointScanner(FirewallScanner):
    vendor_name = "checkpoint"

    def _base_url(self) -> str:
        return f"https://{self.config['hostname']}/web_api"

    async def authenticate(self, session: aiohttp.ClientSession) -> None:
        """POST /web_api/login -> cache the sid."""
        url = f"{self._base_url()}/login"
        payload = {
            "user": self.config["username"],
            "password": self.config["password"],
        }
        ssl = self.config.get("verify_ssl", True)
        try:
            async with session.post(url, json=payload, ssl=ssl) as resp:
                if resp.status == 200:
                    body = await resp.json()
                    self._session_token = body.get("sid")
                    logger.info(
                        "firewall.checkpoint: authenticated hostname=%s",
                        self.config.get("hostname"),
                    )
                else:
                    logger.warning(
                        "firewall.checkpoint: login failed status=%d hostname=%s",
                        resp.status,
                        self.config.get("hostname"),
                    )
                    raise RuntimeError(f"Checkpoint login failed: HTTP {resp.status}")
        except aiohttp.ClientError as exc:
            logger.warning(
                "firewall.checkpoint: login network error hostname=%s: %s",
                self.config.get("hostname"),
                type(exc).__name__,
            )
            raise

    async def fetch_arp_table(
        self,
        session: aiohttp.ClientSession,
        vlan_filter: Optional[int] = None,
    ) -> FirewallArpResult:
        """POST /web_api/show-arp and return parsed ArpEntry list."""
        if not self._session_token:
            return FirewallArpResult(
                success=False,
                error="no session token; authenticate() must be called first",
            )

        url = f"{self._base_url()}/show-arp"
        headers = {"X-chkp-sid": self._session_token}
        ssl = self.config.get("verify_ssl", True)
        try:
            async with session.post(url, json={}, headers=headers, ssl=ssl) as resp:
                if resp.status == 401:
                    self._session_token = None
                    return FirewallArpResult(
                        success=False,
                        http_status=401,
                        error="session expired",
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
                await self._logout(session)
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
        raw = body.get("arp-entries", [])
        entries: list[ArpEntry] = []
        source = self.source_kind()
        for item in raw:
            vlan_id = item.get("vlan-tag", 0)
            if vlan_id is None:
                vlan_id = 0
            try:
                vlan_id = int(vlan_id)
            except (ValueError, TypeError):
                vlan_id = 0
            if vlan_filter is not None and vlan_id != vlan_filter:
                continue
            mac = item.get("mac-address", "")
            ip = item.get("ip-address", "") or None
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

    async def _logout(self, session: aiohttp.ClientSession) -> None:
        """Best-effort logout to free up the session slot on the appliance."""
        if not self._session_token:
            return
        url = f"{self._base_url()}/logout"
        headers = {"X-chkp-sid": self._session_token}
        ssl = self.config.get("verify_ssl", True)
        try:
            async with session.post(url, json={}, headers=headers, ssl=ssl) as resp:
                logger.debug(
                    "firewall.checkpoint: logout status=%d hostname=%s",
                    resp.status,
                    self.config.get("hostname"),
                )
        except Exception:
            logger.debug(
                "firewall.checkpoint: logout failed (best-effort) hostname=%s",
                self.config.get("hostname"),
            )
        finally:
            self._session_token = None
