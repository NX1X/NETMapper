"""tool_run_retention.py - Daily ToolRun pruning job.

Keeps the `tool_runs` table bounded with two rules:

  1. **14-day TTL**: any tool_run row in a terminal state (status in
     {"done", "error"}) older than 14 days is deleted. Rows still
     "running" are never pruned by time alone (a stuck row stays so an
     admin can investigate).

  2. **50 most recent per user**: for each user, keep the 50 newest rows
     (by started_at); older rows are deleted regardless of status.

The rules compose: rule 1 caps storage growth over time, rule 2 caps it
per-user so one busy operator can't fill the table.

Runs from `scheduler.py` once a day. Errors are caught + logged, never
crash the scheduler daemon. Failures during prune do not propagate.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy.orm import Session

from netmapper.database import SessionLocal, ToolRun

logger = logging.getLogger(__name__)

TTL_DAYS: int = 14
PER_USER_KEEP: int = 50
PRUNE_BATCH_SIZE: int = 10_000


def prune_tool_runs(db: Optional[Session] = None) -> int:
    """Delete tool_runs rows per the TTL + per-user-cap rules.

    Opens its own session when *db* is None (scheduler path). Returns the
    total number of rows deleted across both rules.
    """
    owns_session = db is None
    session: Session = SessionLocal() if db is None else db

    try:
        return _do_prune(session, commit=owns_session)
    except Exception:  # noqa: BLE001
        logger.warning(
            "tool_run_retention.prune_tool_runs: unhandled error", exc_info=True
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


def _do_prune(db: Session, *, commit: bool) -> int:
    """Internal: run both prune rules. Caller controls commit."""

    # Rule 1: TTL. Delete terminal rows older than the cutoff in batches
    # to avoid long-running transactions on Postgres at scale.
    cutoff = datetime.now(timezone.utc) - timedelta(days=TTL_DAYS)
    ttl_deleted = 0

    while True:
        ids = [
            row[0]
            for row in db.query(ToolRun.id)
            .filter(
                ToolRun.status.in_(("done", "error")),
                ToolRun.started_at < cutoff,
            )
            .order_by(ToolRun.started_at.asc())
            .limit(PRUNE_BATCH_SIZE)
            .all()
        ]
        if not ids:
            break
        db.query(ToolRun).filter(ToolRun.id.in_(ids)).delete(synchronize_session=False)
        ttl_deleted += len(ids)
        if commit:
            db.commit()
        else:
            db.flush()
        if len(ids) < PRUNE_BATCH_SIZE:
            break

    # Rule 2: per-user cap. For each user with >PER_USER_KEEP rows,
    # delete the oldest beyond the cap. We use a per-user pass instead of
    # a fancy window-function delete so the query stays portable to
    # SQLite (no DELETE ... USING ... ROW_NUMBER OVER ...).
    cap_deleted = 0
    user_ids = [row[0] for row in db.query(ToolRun.user_id).distinct().all()]
    for uid in user_ids:
        # Pick the IDs of rows beyond the keep cap (newest -> oldest, skip
        # the first PER_USER_KEEP, delete the rest).
        ids = [
            row[0]
            for row in db.query(ToolRun.id)
            .filter(ToolRun.user_id == uid)
            .order_by(ToolRun.started_at.desc())
            .offset(PER_USER_KEEP)
            .limit(PRUNE_BATCH_SIZE)
            .all()
        ]
        if not ids:
            continue
        db.query(ToolRun).filter(ToolRun.id.in_(ids)).delete(synchronize_session=False)
        cap_deleted += len(ids)
        if commit:
            db.commit()
        else:
            db.flush()

    total = ttl_deleted + cap_deleted
    logger.info(
        "tool_run_retention: pruned %d row(s) (ttl=%d, per_user_cap=%d)",
        total,
        ttl_deleted,
        cap_deleted,
    )
    return total
