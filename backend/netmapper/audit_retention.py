"""audit_retention.py - Daily AuditLog pruning job.

Design notes:
- Retention is resolved at each call, in priority order:
  1. ``LogSetting.retention_days``, when an admin saved it through
     /admin/log-settings. A value saved in the UI wins.
  2. ``NETMAPPER_AUDIT_RETENTION_DAYS`` env var (the start value).
  3. ``LogSetting.retention_days`` that nobody saved (the seeded row).
  4. ``DEFAULT_RETENTION_DAYS`` constant (90 days).
  With ``NETMAPPER_SETTINGS_ENV_LOCK`` on, step 1 is skipped, so the env
  var wins as in releases before 0.3.0.
  Not cached at startup so an env var or DB change takes effect on the
  next scheduled prune without a restart.
- Why a saved marker. Migration 0017 seeds the ``LogSetting`` row, so the
  row exists on every install whether or not an admin chose its value.
  Letting the seeded row win would silently replace an env value such as
  365 with the seeded 90 on upgrade, and delete audit history. So a save
  through the API also writes the SystemSettings key
  ``audit_retention_saved``, and only a marked row wins over the env var.
  Saving the env value itself, or clearing with ``null``, removes the mark.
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

# Env var name for the start value.
_ENV_VAR = "NETMAPPER_AUDIT_RETENTION_DAYS"

# SystemSettings key that marks LogSetting.retention_days as saved by an
# admin, so it wins over the env var. See the module notes.
SAVED_KEY = "audit_retention_saved"


def get_retention_config() -> Tuple[int, str]:
    """Return ``(retention_days, source)`` from the env var or the default.

    This function only checks ``NETMAPPER_AUDIT_RETENTION_DAYS``, then falls
    back to ``DEFAULT_RETENTION_DAYS`` (90).  It ignores the database, so it
    is not the value in force: a value saved through the API wins over the
    env var.  Use ``_get_retention_days`` with a session for the full order
    (see the module notes).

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


def env_retention_days() -> Optional[int]:
    """The ``NETMAPPER_AUDIT_RETENTION_DAYS`` value, or None if unset or invalid."""
    raw = os.environ.get(_ENV_VAR, "").strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        logger.warning(
            "audit_retention: %s=%r is not a valid integer; ignoring",
            _ENV_VAR,
            raw,
        )
        return None


def retention_saved(db: Session) -> bool:
    """True when an admin saved ``LogSetting.retention_days`` (see the module notes)."""
    from netmapper.database import SystemSettings  # noqa: PLC0415

    row = db.query(SystemSettings).filter(SystemSettings.key == SAVED_KEY).first()
    return row is not None and row.value == "true"


def mark_retention_saved(db: Session, saved: bool) -> None:
    """Set or remove the saved mark. The caller commits."""
    from netmapper.database import SystemSettings  # noqa: PLC0415

    row = db.query(SystemSettings).filter(SystemSettings.key == SAVED_KEY).first()
    if saved:
        if row is None:
            db.add(SystemSettings(key=SAVED_KEY, value="true"))
        else:
            row.value = "true"
    elif row is not None:
        db.delete(row)


def _get_retention_days(db: Session) -> Tuple[int, str]:
    """Resolve retention_days: saved row -> env -> seeded row -> default.

    Returns ``(days, source)`` where source is ``"env"``, ``"db"``, or
    ``"default"``.  With ``NETMAPPER_SETTINGS_ENV_LOCK`` on, the env var
    wins over a saved row.  Always re-queries the DB (not cached) so a live
    change takes effect on the next prune without a restart.
    """
    from netmapper import settings_registry  # noqa: PLC0415

    env_days = env_retention_days()

    row = None
    saved = False
    try:
        row = db.query(LogSetting).filter(LogSetting.id == 1).first()
        if row is not None and env_days is not None:
            saved = retention_saved(db)
    except Exception:  # noqa: BLE001
        logger.warning(
            "audit_retention: failed to read LogSetting; falling back to %s",
            "the env var" if env_days is not None else f"{DEFAULT_RETENTION_DAYS} days",
            exc_info=True,
        )
        row = None

    # 1. A value saved in the UI wins, unless the lock is on.
    if row is not None and saved and not settings_registry.env_lock_enabled():
        return int(row.retention_days), "db"

    # 2. The env var.
    if env_days is not None:
        return env_days, "env"

    # 3. The LogSetting row, saved or seeded.
    if row is not None:
        return int(row.retention_days), "db"

    # 4. Hardcoded default.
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
