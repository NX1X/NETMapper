""" "New since your last visit": per-user visit state and summary.

Routes (signed-in user, CSRF on both):

``POST /me/visit``            Record that the user is here (throttled) and
                              return the previous visit time plus counts of
                              what changed since then.
``POST /me/visit/mark-seen``  Move the previous visit time to now, so
                              nothing shows as new any more.

Storage: one ``user_view_preferences`` row per user with
``kind = "last_visit"``. No schema change. The value holds:

- ``last_seen_at``: the last time the user was active (ISO 8601, UTC).
  It is written at most once per ``TOUCH_INTERVAL``, not on every request.
- ``previous_visit_at``: the baseline for "new". When the user comes back
  after a gap of at least ``VISIT_GAP``, it becomes the old
  ``last_seen_at``.
- ``seen_switch_status`` / ``baseline_switch_status``: switch id -> status,
  so the summary can tell which switches changed state. Switches have no
  "status changed at" column, so this snapshot is the only way to see a
  change without a migration.

Nothing here is audited: recording a visit is a read, and the stored data
is only timestamps and switch states, no personal data beyond the time.
The counts respect RBAC: a count the user may not read is null.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends
from pydantic import Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from netmapper.api_datetime import ApiModel
from netmapper.auth import get_current_user, require_csrf, user_has_permission
from netmapper.database import (
    Alert,
    Device,
    ScanHistory,
    Switch,
    User,
    UserViewPreference,
    get_db,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["me"])

PREF_KIND = "last_visit"

# Write last_seen_at at most this often per user.
TOUCH_INTERVAL = timedelta(minutes=5)
# A gap this long since last_seen_at starts a new visit.
VISIT_GAP = timedelta(minutes=30)
# Cap on the switch ids listed in the summary.
_MAX_SWITCH_IDS = 200


class NewSinceSummary(ApiModel):
    """Counts of what changed since ``since``. Null = no permission."""

    since: Optional[datetime] = Field(
        default=None,
        description="The previous visit. Null on the first visit.",
    )
    devices_new: Optional[int] = Field(
        default=None, description="Devices first seen since then (devices:read)"
    )
    alerts_new: Optional[int] = Field(
        default=None, description="Alerts created since then (alerts:read)"
    )
    alerts_resolved: Optional[int] = Field(
        default=None, description="Alerts acknowledged since then (alerts:read)"
    )
    switches_changed: Optional[int] = Field(
        default=None,
        description="Switches whose status changed, or that were added (switches:read)",
    )
    switch_ids_changed: List[int] = Field(
        default_factory=list, description="Ids of those switches (at most 200)"
    )
    scans_finished: Optional[int] = Field(
        default=None, description="Scans that finished since then (devices:read)"
    )


class VisitStateResponse(ApiModel):
    """The caller's visit state."""

    previous_visit_at: Optional[datetime] = Field(
        default=None,
        description="Baseline for 'new'. Null on the first visit.",
    )
    last_seen_at: datetime
    new_visit: bool = Field(description="True when this call started a new visit")
    summary: NewSinceSummary


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _now() -> datetime:
    """Naive UTC now (the DateTime columns store naive UTC)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _parse(value: Any) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value is not None else None


def _status_map(value: Any) -> Dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): str(v) for k, v in value.items()}


def _switch_snapshot(db: Session) -> Dict[str, str]:
    rows = db.query(Switch.id, Switch.status).filter(Switch.retired_at.is_(None)).all()
    return {str(sw_id): str(status or "unknown") for sw_id, status in rows}


def _load(db: Session, user: User) -> Optional[UserViewPreference]:
    return (
        db.query(UserViewPreference)
        .filter(
            UserViewPreference.user_id == user.id,
            UserViewPreference.kind == PREF_KIND,
        )
        .first()
    )


def _save(
    db: Session,
    user: User,
    row: Optional[UserViewPreference],
    value: Dict[str, Any],
) -> None:
    """Upsert the state row and commit. A lost insert race is harmless."""
    now = _now()
    if row is None:
        db.add(
            UserViewPreference(
                user_id=user.id,
                kind=PREF_KIND,
                value_json=value,
                created_at=now,
                updated_at=now,
            )
        )
    else:
        row.value_json = value
        row.updated_at = now
    try:
        db.commit()
    except IntegrityError:
        # Two first calls at the same time: the other one wrote the row.
        db.rollback()


def summarize(
    db: Session,
    user: User,
    since: Optional[datetime],
    baseline: Dict[str, str],
) -> NewSinceSummary:
    """Count what changed since *since*, for what *user* may read."""
    can_devices = user_has_permission(user, "devices:read", db)
    can_alerts = user_has_permission(user, "alerts:read", db)
    can_switches = user_has_permission(user, "switches:read", db)
    out = NewSinceSummary(since=since)
    if since is None:
        # First visit: nothing to compare with yet.
        out.devices_new = 0 if can_devices else None
        out.scans_finished = 0 if can_devices else None
        out.alerts_new = 0 if can_alerts else None
        out.alerts_resolved = 0 if can_alerts else None
        out.switches_changed = 0 if can_switches else None
        return out

    if can_devices:
        out.devices_new = (
            db.query(Device)
            .filter(Device.first_seen > since, Device.retired_at.is_(None))
            .count()
        )
        out.scans_finished = (
            db.query(ScanHistory).filter(ScanHistory.completed_at > since).count()
        )
    if can_alerts:
        out.alerts_new = db.query(Alert).filter(Alert.created_at > since).count()
        out.alerts_resolved = (
            db.query(Alert).filter(Alert.acknowledged_at > since).count()
        )
    if can_switches:
        changed: List[int] = []
        rows = (
            db.query(Switch.id, Switch.status, Switch.created_at)
            .filter(Switch.retired_at.is_(None))
            .order_by(Switch.id)
            .all()
        )
        for sw_id, status, created_at in rows:
            before = baseline.get(str(sw_id))
            if before is None:
                # Not in the snapshot: count it only if it is new.
                if created_at is not None and created_at > since:
                    changed.append(sw_id)
            elif before != str(status or "unknown"):
                changed.append(sw_id)
        out.switches_changed = len(changed)
        out.switch_ids_changed = changed[:_MAX_SWITCH_IDS]
    return out


def record_visit(db: Session, user: User, now: Optional[datetime] = None) -> Dict:
    """Apply the visit rules and return the state (see module docstring)."""
    now = now or _now()
    row = _load(db, user)
    value: Dict[str, Any] = (
        dict(row.value_json)
        if row is not None and isinstance(row.value_json, dict)
        else {}
    )
    last_seen = _parse(value.get("last_seen_at"))
    previous = _parse(value.get("previous_visit_at"))
    baseline = _status_map(value.get("baseline_switch_status"))
    new_visit = False
    write = False

    if last_seen is None:
        # First visit ever (or the state row was reset).
        previous, baseline = None, {}
        new_visit = write = True
    elif now - last_seen >= VISIT_GAP:
        previous = last_seen
        baseline = _status_map(value.get("seen_switch_status"))
        new_visit = write = True
    elif now - last_seen >= TOUCH_INTERVAL:
        write = True

    if write:
        last_seen = now
        value = {
            "last_seen_at": _iso(last_seen),
            "previous_visit_at": _iso(previous),
            "seen_switch_status": _switch_snapshot(db),
            "baseline_switch_status": baseline,
        }
        _save(db, user, row, value)

    return {
        "previous_visit_at": previous,
        "last_seen_at": last_seen,
        "new_visit": new_visit,
        "baseline": baseline,
    }


def mark_seen(db: Session, user: User, now: Optional[datetime] = None) -> Dict:
    """Make "now" the baseline, so nothing shows as new."""
    now = now or _now()
    row = _load(db, user)
    snapshot = _switch_snapshot(db)
    value = {
        "last_seen_at": _iso(now),
        "previous_visit_at": _iso(now),
        "seen_switch_status": snapshot,
        "baseline_switch_status": snapshot,
    }
    _save(db, user, row, value)
    return {
        "previous_visit_at": now,
        "last_seen_at": now,
        "new_visit": False,
        "baseline": snapshot,
    }


def _response(db: Session, user: User, state: Dict) -> VisitStateResponse:
    return VisitStateResponse(
        previous_visit_at=state["previous_visit_at"],
        last_seen_at=state["last_seen_at"],
        new_visit=state["new_visit"],
        summary=summarize(db, user, state["previous_visit_at"], state["baseline"]),
    )


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.post(
    "/me/visit",
    response_model=VisitStateResponse,
    summary="Record a visit and get what is new since the previous one",
)
def post_visit(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _csrf: None = Depends(require_csrf),
) -> VisitStateResponse:
    """Record that the caller is here and return the "new since" summary.

    The web app calls this when it opens, when its tab becomes visible and
    every few minutes while visible. The server writes ``last_seen_at`` at
    most once per 5 minutes. After a gap of 30 minutes or more the call
    starts a new visit: ``previous_visit_at`` becomes the old
    ``last_seen_at``. Not audited.
    """
    return _response(db, current_user, record_visit(db, current_user))


@router.post(
    "/me/visit/mark-seen",
    response_model=VisitStateResponse,
    summary="Mark everything as seen",
)
def post_visit_mark_seen(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _csrf: None = Depends(require_csrf),
) -> VisitStateResponse:
    """Set ``previous_visit_at`` to now, so nothing shows as new. Not audited."""
    return _response(db, current_user, mark_seen(db, current_user))
