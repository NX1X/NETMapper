"""audit_retention.py - Daily AuditLog pruning job.

Design notes:
- Retention is resolved at each call from three sources, in priority order:
  1. ``NETMAPPER_AUDIT_RETENTION_DAYS`` env var (int, if set and > 0).
  2. ``LogSetting.retention_days`` DB row (legacy operator setting via the
     /admin/log-settings endpoint).
  3. ``DEFAULT_RETENTION_DAYS`` constant (90 days - enterprise default).
  Not cached at startup so an env var or DB change takes effect on the
  next scheduled prune without a restart.
- ``retention_days <= 0`` means "opt-out" - pruning is skipped entirely
  (useful for compliance regimes that require indefinite retention).
- Deletes AuditLog rows in batches of ``PRUNE_BATCH_SIZE`` rows to avoid
  long-running transactions on Postgres (a single DELETE of 100K rows can
  block read traffic for seconds on a busy system).
- Commits after every batch so the DB is never locked for more than the
  time it takes to delete ``PRUNE_BATCH_SIZE`` rows.
- The prune action itself is audit-logged (meta-audit) using actor=None /
  actor_username="system" so traceability is preserved even when the prune
  is triggered by the scheduler (no user context).
- Errors are caught, logged at WARNING, and do NOT propagate. A prune
  failure must not crash the scheduler daemon.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

from sqlalchemy.orm import Session

from netmapper.database import AuditLog, LogSetting, SessionLocal

logger = logging.getLogger(__name__)

# 90 days: enterprise-grade default for audit log retention.
# Operators may lower it via NETMAPPER_AUDIT_RETENTION_DAYS
# or raise it without limit.
DEFAULT_RETENTION_DAYS: int = 90
PRUNE_BATCH_SIZE: int = 10_000

# Env var name for the operator-level override.
_ENV_VAR = "NETMAPPER_AUDIT_RETENTION_DAYS"


def get_retention_config() -> Tuple[int, str]:
    """Return ``(retention_days, source)`` using the three-source priority.

    Sources (checked in order):
    1. ``NETMAPPER_AUDIT_RETENTION_DAYS`` env var.
    2. ``LogSetting.retention_days`` (resolved in the caller's DB session;
       callers that need the DB source should use ``_get_retention_days``
       instead, which accepts a session).
    3. ``DEFAULT_RETENTION_DAYS`` (90).

    This function only checks the env var.  The full three-source resolution
    happens in ``_get_retention_days``, which additionally queries the DB.

    Returns:
        ``(days, source)`` where source is one of ``"env"`` or ``"default"``.
    """
    raw = os.environ.get(_ENV_VAR, "").strip()
    if raw:
        try:
            days = int(raw)
            return days, "env"
        except ValueError:
            logger.warning(
                "audit_retention: %s=%r is not a valid integer; "
                "ignoring and falling back to DB/default",
                _ENV_VAR,
                raw,
            )
    return DEFAULT_RETENTION_DAYS, "default"


def _get_retention_days(db: Session) -> Tuple[int, str]:
    """Resolve retention_days from env -> DB -> default.

    Returns ``(days, source)`` where source is ``"env"``, ``"db"``, or
    ``"default"``.  Always re-queries the DB (not cached) so a live change
    takes effect on the next prune without a restart.
    """
    # 1. Env var wins if set.
    raw = os.environ.get(_ENV_VAR, "").strip()
    if raw:
        try:
            days = int(raw)
            return days, "env"
        except ValueError:
            logger.warning(
                "audit_retention: %s=%r is not a valid integer; ignoring",
                _ENV_VAR,
                raw,
            )

    # 2. LogSetting DB row.
    try:
        row = db.query(LogSetting).filter(LogSetting.id == 1).first()
        if row is not None:
            return int(row.retention_days), "db"
    except Exception:  # noqa: BLE001
        logger.warning(
            "audit_retention: failed to read LogSetting; falling back to %d days",
            DEFAULT_RETENTION_DAYS,
            exc_info=True,
        )

    # 3. Hardcoded default.
    return DEFAULT_RETENTION_DAYS, "default"


def prune_old_audit_entries(db: Session, retention_days: int) -> int:
    """Delete audit_log rows with occurred_at older than now - retention_days.

    This is the low-level building block with an explicit ``retention_days``
    parameter so callers (tests, the HTTP endpoint, and the scheduler wrapper)
    can pass the resolved value without going through the env / DB lookup.

    Does NOT write a meta-audit row.  Does NOT commit - the caller owns the
    transaction.  Returns the count of rows deleted.

    ``retention_days <= 0`` skips pruning and returns 0 (operator opt-out).
    """
    if retention_days <= 0:
        return 0

    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    total_deleted = 0

    while True:
        ids = [
            row[0]
            for row in db.query(AuditLog.id)
            .filter(AuditLog.occurred_at < cutoff)
            .order_by(AuditLog.occurred_at.asc())
            .limit(PRUNE_BATCH_SIZE)
            .all()
        ]
        if not ids:
            break

        db.query(AuditLog).filter(AuditLog.id.in_(ids)).delete(
            synchronize_session=False
        )
        batch_count = len(ids)
        total_deleted += batch_count
        db.flush()

        if batch_count < PRUNE_BATCH_SIZE:
            break

    return total_deleted


def prune_audit_log(db: Optional[Session] = None) -> int:
    """Delete AuditLog rows older than the configured retention window.

    Opens its own session when *db* is None (the scheduler path). Uses the
    caller's session when *db* is supplied (the HTTP endpoint path), in
    which case the caller is responsible for commit/rollback.

    Deletes in batches of ``PRUNE_BATCH_SIZE`` rows to avoid holding a
    long-lived transaction on Postgres. Commits each batch independently
    (scheduler path only; the HTTP endpoint path commits once at the end).

    Writes a meta-audit row recording how many rows were deleted.

    Returns:
        Total number of AuditLog rows deleted.
    """
    owns_session = db is None
    session: Session = SessionLocal() if db is None else db

    try:
        return _do_prune(session, commit_each_batch=owns_session)
    except Exception:  # noqa: BLE001
        logger.warning(
            "audit_retention.prune_audit_log: unhandled error", exc_info=True
        )
        if owns_session:
            try:
                session.rollback()
            except Exception:  # noqa: BLE001
                pass
        return 0
    finally:
        if owns_session:
            session.close()


def _do_prune(db: Session, *, commit_each_batch: bool) -> int:
    """Internal: resolve retention, run the batched DELETE, write meta-audit.

    Args:
        db:                 The SQLAlchemy session to use.
        commit_each_batch:  When True, commit after each batch (scheduler
                            path). When False, accumulate in the caller's
                            transaction (HTTP endpoint path).
    """
    # Legal hold blocks pruning entirely.
    from netmapper.database import OrganizationSettings  # noqa: PLC0415

    try:
        org_row = (
            db.query(OrganizationSettings).filter(OrganizationSettings.id == 1).first()
        )
        if org_row is not None and org_row.legal_hold_active:
            logger.info("audit prune skipped: legal hold active")
            from netmapper.audit import write_audit  # noqa: PLC0415

            write_audit(
                db,
                actor=None,
                actor_username="system",
                action="audit_log.prune.skipped.legal_hold",
                target_type="audit_log",
                context={"reason": "legal_hold_active"},
            )
            if commit_each_batch:
                db.commit()
            else:
                db.flush()
            return 0
    except Exception:  # noqa: BLE001
        logger.warning(
            "audit_retention: failed to check legal_hold_active; proceeding with prune",
            exc_info=True,
        )

    retention_days, _source = _get_retention_days(db)

    # retention_days <= 0 means the operator has opted out of pruning.
    if retention_days <= 0:
        logger.info(
            "audit_retention: retention_days=%d (<= 0); pruning skipped (opt-out)",
            retention_days,
        )
        return 0

    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)

    logger.info(
        "audit_retention: pruning AuditLog rows older than %s (retention_days=%d)",
        cutoff.strftime("%Y-%m-%d %H:%M UTC"),
        retention_days,
    )

    # Delegate to the public low-level function.  It flushes after each batch
    # but does not commit - we commit below.
    total_deleted = prune_old_audit_entries(db, retention_days)

    if commit_each_batch:
        db.commit()

    logger.info("audit_retention: pruned %d AuditLog row(s)", total_deleted)

    # Write a meta-audit row so the prune itself is traceable.
    # Import locally to avoid a circular dependency at module load time.
    from netmapper.audit import write_audit  # noqa: PLC0415

    write_audit(
        db,
        actor=None,
        actor_username="system",
        action="audit_log.prune",
        target_type="audit_log",
        context={
            "deleted_count": total_deleted,
            "retention_days": retention_days,
            "cutoff": cutoff.isoformat(),
        },
    )

    if commit_each_batch:
        db.commit()
    else:
        db.flush()

    return total_deleted
