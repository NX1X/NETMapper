"""arp_resolver.py - VLAN-aware ARP source priority resolver.

When the scan path collects ARP/MAC entries from multiple sources for the same
VLAN (e.g. a core switch and a perimeter firewall), this module picks the
authoritative entry based on the operator-configured priority table
(``vlan_arp_source_priority``).

Public API
----------
``resolve_arp_for_vlan(db, vlan_id, candidates)``
    Given a list of candidate ARP entries for a VLAN, return the one that the
    priority table designates as authoritative.  Falls back to the most-recent
    entry (by ``observed_at``) when no priority rule is configured.

``ArpEntry``
    A lightweight dataclass used as the exchange type.  Scan-path code
    populates this from whatever scanner output it has; the resolver does not
    touch the database models directly.

Wiring status
-------------
Available today:

  1. ``vlan_arp_source_priority`` table + migration 0033.
  2. Admin endpoints GET/POST/DELETE /admin/vlan-arp-priority (in main.py).
  3. This resolver module (``resolve_arp_for_vlan``).

The resolver is not yet wired into the scan persistence path.  The scan
persistence code in main.py is large and interleaved with device-state
diffing logic, so the wiring plan is documented at the bottom of this
module instead.  See: ``_SCAN_PERSISTENCE_WIRING_NOTE`` below.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy.orm import Session

from netmapper.database import VlanArpSourcePriority

logger = logging.getLogger(__name__)


@dataclass
class ArpEntry:
    """A single MAC-IP-VLAN observation from a scanner source.

    ``source_kind`` identifies which device reported this entry.  The
    convention mirrors ``VlanArpSourcePriority.source_kind``:
    ``'switch:<name>'`` or ``'firewall:<name>'``.

    ``observed_at`` is used as the tiebreaker when no priority rule exists
    (most-recent wins).  If not supplied, the resolver treats the entry as
    having been observed at epoch (i.e. it will lose to any entry with a real
    timestamp).
    """

    mac_address: str
    ip_address: Optional[str]
    vlan_id: int
    source_kind: str
    observed_at: datetime = field(
        default_factory=lambda: datetime.fromtimestamp(0, tz=timezone.utc)
    )

    def __repr__(self) -> str:
        return (
            f"<ArpEntry mac={self.mac_address} ip={self.ip_address} "
            f"vlan={self.vlan_id} src={self.source_kind!r}>"
        )


def resolve_arp_for_vlan(
    db: Session,
    vlan_id: int,
    candidates: List[ArpEntry],
) -> Optional[ArpEntry]:
    """Pick the winning ARP entry for a VLAN per the source priority table.

    Algorithm
    ---------
    1. Query ``vlan_arp_source_priority`` for all rows matching ``vlan_id``,
       ordered by ``priority`` ascending (lower number wins).
    2. Walk the priority list in order.  Return the first candidate whose
       ``source_kind`` matches a row.
    3. If no candidate matches any priority row (or the table has no rows for
       this VLAN), fall back to most-recent observation (``observed_at`` desc).
    4. If ``candidates`` is empty, return ``None``.

    The function never modifies the database.

    Args:
        db:         SQLAlchemy session (read-only use within this function).
        vlan_id:    Integer VLAN ID to resolve.
        candidates: All ARP entries collected from all sources for this VLAN.

    Returns:
        The winning ``ArpEntry``, or ``None`` when ``candidates`` is empty.
    """
    if not candidates:
        return None

    # Fast path: single candidate - no resolution needed.
    if len(candidates) == 1:
        return candidates[0]

    # Fetch priority rules for this VLAN, lowest priority value first.
    priority_rows: List[VlanArpSourcePriority] = (
        db.query(VlanArpSourcePriority)
        .filter(VlanArpSourcePriority.vlan_id == vlan_id)
        .order_by(VlanArpSourcePriority.priority.asc())
        .all()
    )

    if not priority_rows:
        # No configuration for this VLAN; fall back to most-recent.
        winner = max(candidates, key=lambda e: e.observed_at)
        logger.debug(
            "arp_resolver: vlan_id=%d has no priority rules; "
            "fell back to most-recent entry from source=%r at=%s",
            vlan_id,
            winner.source_kind,
            winner.observed_at,
        )
        return winner

    # Build a quick-lookup index: source_kind -> lowest (best) priority rank.
    # A source may appear multiple times in candidates (multiple MACs from the
    # same device); the priority rank is a property of the source, not the entry.
    source_rank: dict[str, int] = {
        row.source_kind: row.priority for row in priority_rows
    }

    # Score each candidate.  Sources not in the priority table get a high
    # fallback rank so they lose to any configured source.
    _FALLBACK_RANK = 10_000

    def _rank(entry: ArpEntry) -> tuple[int, float]:
        rank = source_rank.get(entry.source_kind, _FALLBACK_RANK)
        # Secondary sort: most-recent observation wins among same-priority sources.
        # Negate observed_at seconds for ascending sort (lower = more recent = wins).
        return (rank, -entry.observed_at.timestamp())

    winner = min(candidates, key=_rank)
    logger.debug(
        "arp_resolver: vlan_id=%d selected source=%r priority=%s (from %d candidates)",
        vlan_id,
        winner.source_kind,
        source_rank.get(winner.source_kind, _FALLBACK_RANK),
        len(candidates),
    )
    return winner


# ---------------------------------------------------------------------------
# Scan persistence wiring note (not yet implemented)
# ---------------------------------------------------------------------------
#
# To wire ``resolve_arp_for_vlan`` into the scan persistence path:
#
# 1. Locate the scan worker in ``main.py`` (search for ``_scan_switch_worker``
#    or ``_run_scan``).  The function receives scanner output that includes
#    ARP/MAC entries per VLAN.
#
# 2. After collecting ARP entries from all switches/sources for a given MAC+VLAN
#    combination, call:
#
#        from arp_resolver import ArpEntry, resolve_arp_for_vlan
#
#        candidates = [
#            ArpEntry(
#                mac_address=entry.mac,
#                ip_address=entry.ip,
#                vlan_id=int(entry.vlan),
#                source_kind=f"switch:{switch.name}",
#                observed_at=now,
#            )
#            for entry in raw_entries
#        ]
#        winning = resolve_arp_for_vlan(db, vlan_id, candidates)
#        if winning:
#            device.ip_address = winning.ip_address
#
# 3. Pass the winning entry's IP address (and source) to the ``Device`` upsert
#    so the most authoritative source wins instead of last-write.
#
# The complexity here is that the current scan worker processes devices one at a
# time rather than grouping by MAC+VLAN first, so a small refactor is needed to
# collect all sources before applying the resolver.
_SCAN_PERSISTENCE_WIRING_NOTE = "See module docstring for wiring plan."
