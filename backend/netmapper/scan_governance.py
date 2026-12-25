"""Scan governance.

Central place for the "how often can somebody hit the scan API" rules so
`main.py` doesn't accumulate ad-hoc guards that drift out of sync with
each other. Also carries the env-var reader for the auto-scan kill
switch that the scheduler consults.

Rules implemented here:

  1. Manual-scan cooldown / debounce
     Block (return HTTP 429) any ``POST /scan`` request that arrives
     less than ``NETMAPPER_SCAN_COOLDOWN_SECONDS`` (default 30) after
     the last manual scan the same user triggered. Applies per-user;
     admins are not exempt. The cross-user global concurrency lock in
     ``POST /scan`` still runs on top of this.

  2. Per-user hourly scan budget
     A single user may not trigger more than
     ``NETMAPPER_SCAN_USER_HOURLY_LIMIT`` (default 30) manual scans in
     a rolling 60-minute window. Returns HTTP 429 with a
     ``Retry-After`` header on the next allowed slot.

  3. Auto-scan global kill switch
     ``NETMAPPER_AUTO_SCAN_ENABLED`` (default ``true``) - when set to a
     falsy string (``false`` / ``0`` / ``no``) the APScheduler tick
     that fires scheduled scans returns immediately without minting a
     scan. Manual triggers via the UI still work.

The whole-app rate limit (slowapi) is applied at the FastAPI route
level in ``main.py`` via ``@limiter.limit(...)`` decorators - the
governance module only exposes the limit string helpers so operators
have one source of truth.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from netmapper import settings_registry as _settings

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Environment variables
# ---------------------------------------------------------------------------

ENV_SCAN_COOLDOWN_SECONDS = "NETMAPPER_SCAN_COOLDOWN_SECONDS"
ENV_SCAN_USER_HOURLY_LIMIT = "NETMAPPER_SCAN_USER_HOURLY_LIMIT"
ENV_AUTO_SCAN_ENABLED = "NETMAPPER_AUTO_SCAN_ENABLED"

# The defaults for these settings live in ``settings_registry``.


def scan_cooldown_seconds() -> int:
    """Return the configured cooldown between two manual scans by one user.

    Resolved through the settings registry: the environment variable wins,
    then the value stored from Settings > Advanced, then the default.
    """
    return _settings.get_int("scan_cooldown_seconds")


def scan_user_hourly_limit() -> int:
    """Return the max number of manual scans a user may trigger per hour."""
    return _settings.get_int("scan_user_hourly_limit")


def auto_scan_enabled() -> bool:
    """Return True unless the auto-scan kill switch is explicitly set falsy.

    The scheduler consults this on every tick so the operator can disable
    ALL auto-triggered scans without restarting the container: flip it in
    Settings > Advanced, or set the env var, and the next tick honours it.
    """
    return _settings.get_bool("auto_scan_enabled")


# ---------------------------------------------------------------------------
# Cooldown + per-user budget checks
# ---------------------------------------------------------------------------


class ScanGovernanceViolation(Exception):
    """Raised when a scan request is blocked by governance rules.

    The FastAPI handler catches this and maps it to HTTP 429 with a
    ``Retry-After`` header.
    """

    def __init__(self, detail: str, retry_after_seconds: int):
        super().__init__(detail)
        self.detail = detail
        self.retry_after_seconds = max(1, int(retry_after_seconds))


def _now_utc() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _query_recent_manual_scans(db: Session, user_id: int, since: datetime, ScanHistory):
    """Fetch ScanHistory rows the given user manually triggered since ``since``.

    Uses AuditLog to identify the triggering user for each scan rather
    than a direct FK because ScanHistory does not carry ``actor_id``
    today. ``scan.trigger`` audit rows record ``{scan_id, trigger}`` in
    ``context`` and the actor in ``actor_id``.
    """
    from netmapper.database import AuditLog  # local import to avoid a circular

    rows = (
        db.query(AuditLog)
        .filter(AuditLog.action == "scan.trigger")
        .filter(AuditLog.actor_id == user_id)
        .filter(AuditLog.occurred_at >= since)
        .order_by(AuditLog.occurred_at.desc())
        .all()
    )
    return rows


def enforce_manual_scan_cooldown(db: Session, user_id: int) -> None:
    """Raise ``ScanGovernanceViolation`` if this user just triggered a scan.

    Uses the AuditLog to look up the most recent ``scan.trigger`` action
    attributed to the user. Returns silently when the cooldown has
    elapsed or when there is no prior trigger.
    """
    cooldown = scan_cooldown_seconds()
    if cooldown <= 0:
        return
    since = _now_utc() - timedelta(seconds=cooldown)
    from netmapper.database import AuditLog  # local import

    row = (
        db.query(AuditLog)
        .filter(AuditLog.action == "scan.trigger")
        .filter(AuditLog.actor_id == user_id)
        .filter(AuditLog.occurred_at >= since)
        .order_by(AuditLog.occurred_at.desc())
        .first()
    )
    if row is None:
        return
    elapsed = (_now_utc() - row.occurred_at).total_seconds()
    remaining = int(cooldown - elapsed) + 1
    raise ScanGovernanceViolation(
        detail=(
            f"Scan cooldown active. Try again in {remaining}s "
            f"(cooldown={cooldown}s)."
        ),
        retry_after_seconds=remaining,
    )


def enforce_user_hourly_budget(db: Session, user_id: int) -> None:
    """Raise ``ScanGovernanceViolation`` if the user hit their hourly budget.

    Uses the AuditLog to count ``scan.trigger`` rows attributed to the
    user in the last 60 minutes. ``POST /scan`` writes exactly one such row
    per request; the end of the scan is ``scan.complete``, which does not
    count, so a manual scan counts once.
    """
    limit = scan_user_hourly_limit()
    if limit <= 0:
        return
    since = _now_utc() - timedelta(hours=1)
    from netmapper.database import AuditLog  # local import

    count = (
        db.query(AuditLog)
        .filter(AuditLog.action == "scan.trigger")
        .filter(AuditLog.actor_id == user_id)
        .filter(AuditLog.occurred_at >= since)
        .count()
    )
    if count < limit:
        return
    # Retry-After: seconds until the oldest scan.trigger row exits the
    # 60-minute window.
    oldest = (
        db.query(AuditLog)
        .filter(AuditLog.action == "scan.trigger")
        .filter(AuditLog.actor_id == user_id)
        .filter(AuditLog.occurred_at >= since)
        .order_by(AuditLog.occurred_at.asc())
        .first()
    )
    if oldest is not None:
        expires_at = oldest.occurred_at + timedelta(hours=1)
        retry = int((expires_at - _now_utc()).total_seconds()) + 1
    else:
        retry = 60
    raise ScanGovernanceViolation(
        detail=(
            f"Per-user scan budget exhausted ({count}/{limit} in the "
            f"last hour). Try again in {retry}s."
        ),
        retry_after_seconds=retry,
    )


def enforce_scan_governance(db: Session, user_id: int) -> None:
    """Run the full governance check chain used by ``POST /scan``.

    Order: cooldown first (cheaper, per-user), then hourly budget.
    Either raises ``ScanGovernanceViolation`` or returns None.
    """
    enforce_manual_scan_cooldown(db, user_id)
    enforce_user_hourly_budget(db, user_id)


# ---------------------------------------------------------------------------
# Whole-app rate-limit strings
# ---------------------------------------------------------------------------
#
# The mutating admin endpoints (POST /switches, POST /notification-channels,
# POST /alert-rules, POST /devices/bulk-action, POST /scan) share a common
# per-user + per-IP throttle floor so a burst against any one of them
# cannot exhaust the whole surface.  main.py reads these via the helper
# functions below when decorating the routes.

ENV_MUTATION_RATE_LIMIT = "NETMAPPER_MUTATION_RATE_LIMIT"
# Default ("60/minute") lives in ``settings_registry`` (mutation_rate_limit).


def mutation_rate_limit() -> str:
    """Return the shared slowapi limit string for mutating admin routes."""
    return _settings.get_str("mutation_rate_limit")
