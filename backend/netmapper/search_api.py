"""Global search for the command palette: ``GET /search?q=``.

One read-only route that looks for a short text in the objects an operator
searches most: switches (name, IP, hostname), devices (MAC, IP, hostname,
vendor), switch ports (name, alias), VLANs (from the devices) and alerts
(title, message).

Rules:

* A signed-in user is required. Each group needs the permission of its own
  list route: switches and ports need ``switches:read``, devices and VLANs
  need ``devices:read``, alerts need ``alerts:read``. A group the user
  cannot read is left out; it is not an error.
* ``q`` is 2 to 100 characters. Each group returns at most ``limit`` rows
  (default 5, at most 10).
* Queries are built with SQLAlchemy only (bound parameters). ``%`` and
  ``_`` in the input are escaped, so they match themselves.
* Rate limited per client IP (``SEARCH_RATE_LIMIT``), on top of the general
  API token limit that applies to every route.
* The search text is never logged.
"""

from __future__ import annotations

import re
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from netmapper.auth import get_current_user, limiter, user_has_permission
from netmapper.database import Alert, Device, Switch, SwitchPort, User, get_db

router = APIRouter(tags=["search"])

# Per client IP. The palette waits for a pause in typing before it asks, so
# one person stays far below this.
SEARCH_RATE_LIMIT = "120/minute"

MIN_QUERY_LENGTH = 2
MAX_QUERY_LENGTH = 100
DEFAULT_LIMIT = 5
MAX_LIMIT = 10

# Input that can be part of a MAC address: hex digits and the usual
# separators. Separators are removed before the compare, so "aabb.cc",
# "AA-BB-CC" and "aa:bb:cc" all find "aa:bb:cc:dd:ee:ff".
_MAC_INPUT = re.compile(r"^[0-9a-fA-F:.\-]+$")
_LIKE_ESCAPE = "\\"

HitType = Literal["switch", "device", "port", "vlan", "alert"]


class SearchHit(BaseModel):
    """One search result."""

    type: HitType
    # Row id for switches, devices, ports and alerts. None for a VLAN.
    id: Optional[int] = None
    label: str
    detail: Optional[str] = None
    # Switch that a port belongs to, or the switch a device was seen on.
    switch_id: Optional[int] = None
    # VLAN id for a VLAN hit.
    vlan: Optional[str] = None
    ip_address: Optional[str] = None
    mac_address: Optional[str] = None
    severity: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class SearchResponse(BaseModel):
    """Results grouped by type, in the order switches, devices, ports, VLANs, alerts."""

    query: str
    results: List[SearchHit]


def _like_pattern(text: str, *, prefix_only: bool = False) -> str:
    escaped = (
        text.replace(_LIKE_ESCAPE, _LIKE_ESCAPE * 2)
        .replace("%", _LIKE_ESCAPE + "%")
        .replace("_", _LIKE_ESCAPE + "_")
    )
    return f"{escaped}%" if prefix_only else f"%{escaped}%"


def _mac_hex(text: str) -> Optional[str]:
    """Hex digits of a MAC-like input, or None if the input is not MAC-like."""
    if not _MAC_INPUT.match(text):
        return None
    digits = re.sub(r"[^0-9a-fA-F]", "", text).lower()
    # Fewer than 4 hex digits would match almost every MAC.
    return digits if len(digits) >= 4 else None


def _bare_mac(column):
    """SQL expression: the column in lower case without separators."""
    return func.replace(
        func.replace(func.replace(func.lower(column), ":", ""), "-", ""), ".", ""
    )


def _switch_hits(db: Session, pattern: str, limit: int) -> List[SearchHit]:
    rows = (
        db.query(Switch)
        .filter(
            or_(
                Switch.name.ilike(pattern, escape=_LIKE_ESCAPE),
                Switch.ip_address.ilike(pattern, escape=_LIKE_ESCAPE),
                Switch.hostname.ilike(pattern, escape=_LIKE_ESCAPE),
            )
        )
        .order_by(Switch.name)
        .limit(limit)
        .all()
    )
    return [
        SearchHit(
            type="switch",
            id=s.id,
            label=s.name,
            detail=s.hostname or None,
            switch_id=s.id,
            ip_address=s.ip_address,
        )
        for s in rows
    ]


def _device_hits(
    db: Session, pattern: str, mac_hex: Optional[str], limit: int
) -> List[SearchHit]:
    conditions = [
        Device.mac_address.ilike(pattern, escape=_LIKE_ESCAPE),
        Device.ip_address.ilike(pattern, escape=_LIKE_ESCAPE),
        Device.hostname.ilike(pattern, escape=_LIKE_ESCAPE),
        Device.vendor.ilike(pattern, escape=_LIKE_ESCAPE),
        Device.vendor_label.ilike(pattern, escape=_LIKE_ESCAPE),
    ]
    if mac_hex:
        conditions.append(_bare_mac(Device.mac_address).like(f"%{mac_hex}%"))
    rows = (
        db.query(Device)
        .filter(or_(*conditions))
        .order_by(Device.last_seen.desc())
        .limit(limit)
        .all()
    )
    return [
        SearchHit(
            type="device",
            id=d.id,
            label=d.hostname or d.ip_address or d.mac_address,
            detail=d.vendor_label or d.vendor or None,
            switch_id=d.switch_id,
            ip_address=d.ip_address,
            mac_address=d.mac_address,
        )
        for d in rows
    ]


def _port_hits(db: Session, pattern: str, limit: int) -> List[SearchHit]:
    rows = (
        db.query(SwitchPort, Switch.name)
        .join(Switch, Switch.id == SwitchPort.switch_id)
        .filter(
            or_(
                SwitchPort.name.ilike(pattern, escape=_LIKE_ESCAPE),
                SwitchPort.alias.ilike(pattern, escape=_LIKE_ESCAPE),
            )
        )
        .order_by(Switch.name, SwitchPort.if_index)
        .limit(limit)
        .all()
    )
    hits: List[SearchHit] = []
    for port, switch_name in rows:
        detail = switch_name
        if port.alias:
            detail = f"{switch_name} - {port.alias}"
        hits.append(
            SearchHit(
                type="port",
                id=port.id,
                label=port.name,
                detail=detail,
                switch_id=port.switch_id,
            )
        )
    return hits


def _vlan_hits(db: Session, q: str, limit: int) -> List[SearchHit]:
    # VLAN ids are short; match from the start ("10" finds 10, 100, 1001).
    count = func.count(Device.id)
    rows = (
        db.query(Device.vlan, count)
        .filter(Device.vlan.isnot(None))
        .filter(
            Device.vlan.ilike(_like_pattern(q, prefix_only=True), escape=_LIKE_ESCAPE)
        )
        .group_by(Device.vlan)
        .all()
    )
    # Exact match first, then shorter ids, then by value.
    rows.sort(key=lambda r: (r[0] != q, len(r[0]), r[0]))
    return [
        SearchHit(
            type="vlan",
            label=f"VLAN {vlan}",
            detail=f"{n} device{'s' if n != 1 else ''}",
            vlan=vlan,
        )
        for vlan, n in rows[:limit]
    ]


def _alert_hits(db: Session, pattern: str, limit: int) -> List[SearchHit]:
    rows = (
        db.query(Alert)
        .filter(
            or_(
                Alert.title.ilike(pattern, escape=_LIKE_ESCAPE),
                Alert.message.ilike(pattern, escape=_LIKE_ESCAPE),
            )
        )
        .order_by(Alert.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        SearchHit(
            type="alert",
            id=a.id,
            label=a.title,
            detail=a.alert_type,
            severity=a.severity,
        )
        for a in rows
    ]


@router.get(
    "/search",
    response_model=SearchResponse,
    summary="Search switches, devices, ports, VLANs and alerts",
)
@limiter.limit(SEARCH_RATE_LIMIT)
def search(
    request: Request,
    q: str = Query(..., min_length=MIN_QUERY_LENGTH, max_length=MAX_QUERY_LENGTH),
    limit: int = Query(default=DEFAULT_LIMIT, ge=1, le=MAX_LIMIT),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> SearchResponse:
    """Find objects whose name, address or text contains ``q``.

    Case-insensitive substring match. Groups the user has no read
    permission for are left out. Read-only; no CSRF token needed.
    """
    text = q.strip()
    if len(text) < MIN_QUERY_LENGTH:
        return SearchResponse(query=text, results=[])
    pattern = _like_pattern(text)
    results: List[SearchHit] = []

    can_switches = user_has_permission(current_user, "switches:read", db)
    can_devices = user_has_permission(current_user, "devices:read", db)
    if can_switches:
        results.extend(_switch_hits(db, pattern, limit))
    if can_devices:
        results.extend(_device_hits(db, pattern, _mac_hex(text), limit))
    if can_switches:
        results.extend(_port_hits(db, pattern, limit))
    if can_devices:
        results.extend(_vlan_hits(db, text, limit))
    if user_has_permission(current_user, "alerts:read", db):
        results.extend(_alert_hits(db, pattern, limit))

    return SearchResponse(query=text, results=results)
