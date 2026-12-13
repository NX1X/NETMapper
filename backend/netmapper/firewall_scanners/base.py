"""
base.py - FirewallScanner ABC and FirewallArpResult.

Each vendor scanner subclasses FirewallScanner, implements authenticate()
and fetch_arp_table(), and returns a FirewallArpResult containing a list
of ArpEntry objects (from arp_resolver.py).

Retry policy:
  - 401 from fetch_arp_table -> re-authenticate once and retry.
  - 5xx -> exponential backoff: 1 s / 5 s / 30 s, max 3 retries.
  - network errors -> same exponential schedule.
  - 400, 403 -> permanent failure, no retry.
  - 429 -> honour Retry-After (or default 1 s).

Secrets inside self.config are never logged.
"""

from __future__ import annotations

import asyncio
import logging
import random
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import ClassVar, List, Optional

import aiohttp

from netmapper.arp_resolver import ArpEntry

logger = logging.getLogger(__name__)

_BACKOFF_SCHEDULE = (1.0, 5.0, 30.0)
_MAX_RETRIES = 3


@dataclass
class FirewallArpResult:
    """Result of a single (or final) ARP poll attempt."""

    success: bool
    entries: List[ArpEntry] = field(default_factory=list)
    http_status: Optional[int] = None
    error: Optional[str] = None
    retry_count: int = 0


class FirewallScanner(ABC):
    """Abstract base class for all firewall ARP scanners.

    Subclass and set ``vendor_name``; implement authenticate() and
    fetch_arp_table().  Call ``await scanner.run(vlan_filter)`` to get a
    FirewallArpResult with the retry policy applied.
    """

    vendor_name: ClassVar[str]

    def __init__(self, config: dict) -> None:
        self.config = config
        self._session_token: Optional[str] = None

    # ------------------------------------------------------------------
    # Abstract interface - vendors must implement
    # ------------------------------------------------------------------

    @abstractmethod
    async def authenticate(self, session: aiohttp.ClientSession) -> None:
        """Obtain or refresh the session token; store on self._session_token."""

    @abstractmethod
    async def fetch_arp_table(
        self,
        session: aiohttp.ClientSession,
        vlan_filter: Optional[int] = None,
    ) -> FirewallArpResult:
        """One HTTP attempt for the ARP table.  Returns FirewallArpResult.

        Must never raise on HTTP errors; encode them in the result.
        On success, populate result.entries with ArpEntry objects whose
        source_kind equals self.source_kind().
        """

    def source_kind(self) -> str:
        """Return the ``firewall:<vendor>:<hostname>`` key used by the ARP source resolver."""
        hostname = self.config.get("hostname", "unknown")
        return f"firewall:{self.vendor_name}:{hostname}"

    # ------------------------------------------------------------------
    # Public entrypoint with retry policy
    # ------------------------------------------------------------------

    async def run(self, vlan_filter: Optional[int] = None) -> FirewallArpResult:
        """Poll the ARP table with the standard retry policy.

        Retry policy:
          - 401 -> re-authenticate once then retry; second 401 = permanent.
          - 429 -> honour Retry-After (default 1 s).
          - 5xx -> exponential backoff, max 3 retries.
          - network error -> same exponential schedule.
          - 400, 403 -> permanent failure.
        """
        ssl_verify = self.config.get("verify_ssl", True)
        connector = aiohttp.TCPConnector(ssl=ssl_verify)
        async with aiohttp.ClientSession(connector=connector) as session:
            await self.authenticate(session)

            retry_count = 0
            reauthed = False

            while True:
                logger.info(
                    "firewall.%s: arp poll attempt %d hostname=%s",
                    self.vendor_name,
                    retry_count + 1,
                    self.config.get("hostname"),
                )

                try:
                    result = await self.fetch_arp_table(session, vlan_filter)
                except Exception as exc:
                    logger.warning(
                        "firewall.%s: network error attempt=%d: %s",
                        self.vendor_name,
                        retry_count + 1,
                        type(exc).__name__,
                    )
                    if retry_count >= _MAX_RETRIES:
                        return FirewallArpResult(
                            success=False,
                            error=f"network error after {retry_count} retries: {type(exc).__name__}",
                            retry_count=retry_count,
                        )
                    await _backoff(retry_count)
                    retry_count += 1
                    continue

                result.retry_count = retry_count

                if result.success:
                    return result

                status = result.http_status

                if status == 401:
                    if reauthed:
                        logger.warning(
                            "firewall.%s: second 401 after re-auth; permanent failure",
                            self.vendor_name,
                        )
                        return result
                    logger.info(
                        "firewall.%s: 401 received; re-authenticating",
                        self.vendor_name,
                    )
                    await self.authenticate(session)
                    reauthed = True
                    continue

                if status == 429:
                    retry_after = result.error or ""
                    try:
                        delay = max(float(retry_after), 1.0)
                    except (ValueError, TypeError):
                        delay = 1.0
                    logger.info(
                        "firewall.%s: 429 rate-limited; sleeping %.1f s",
                        self.vendor_name,
                        delay,
                    )
                    await asyncio.sleep(delay)
                    retry_count += 1
                    if retry_count > _MAX_RETRIES:
                        return result
                    continue

                if status in (400, 403):
                    logger.warning(
                        "firewall.%s: permanent failure status=%s",
                        self.vendor_name,
                        status,
                    )
                    return result

                if status is not None and status >= 500:
                    if retry_count >= _MAX_RETRIES:
                        logger.warning(
                            "firewall.%s: max retries reached for 5xx",
                            self.vendor_name,
                        )
                        return result
                    await _backoff(retry_count)
                    retry_count += 1
                    continue

                return result


async def _backoff(attempt: int) -> None:
    """Sleep for the backoff schedule delay at ``attempt``, with 30% jitter."""
    delay = _BACKOFF_SCHEDULE[min(attempt, len(_BACKOFF_SCHEDULE) - 1)]
    jitter = random.uniform(0, delay * 0.3)
    total = delay + jitter
    logger.debug("firewall backoff: attempt=%d sleeping=%.2f s", attempt, total)
    await asyncio.sleep(total)
