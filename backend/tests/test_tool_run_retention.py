"""Tests for tool_run_retention.prune_tool_runs.

Covers both prune rules (14-day TTL on terminal rows, 50-most-recent
per-user cap), the own-session path, and the error-swallowing contract.
tool_runs.user_id is a foreign key to users.id, and the test engine
enforces foreign keys on SQLite as Postgres does, so each test user_id is
backed by a real User row (see _ensure_user).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from netmapper import tool_run_retention
from netmapper.database import ToolRun, User

pytestmark = pytest.mark.unit


def _ensure_user(db, user_id):
    """Create the User row that a ToolRun's user_id points at, once."""
    if db.get(User, user_id) is None:
        db.add(
            User(
                id=user_id,
                username=f"tool-run-user-{user_id}",
                hashed_password="not-a-real-hash",
                role="viewer",
                is_active=True,
            )
        )
        db.flush()


def _mk_run(db, *, user_id, status, age_days, kind="ping"):
    """Insert a ToolRun started `age_days` in the past."""
    _ensure_user(db, user_id)
    started = datetime.now(timezone.utc) - timedelta(days=age_days)
    row = ToolRun(
        user_id=user_id,
        tool_kind=kind,
        params_json="{}",
        started_at=started,
        status=status,
    )
    db.add(row)
    db.flush()
    return row


def _count(db):
    return db.query(ToolRun).count()


class TestTtlRule:
    def test_terminal_rows_past_ttl_deleted(self, test_db):
        _mk_run(test_db, user_id=1, status="done", age_days=20)
        _mk_run(test_db, user_id=1, status="error", age_days=30)
        deleted = tool_run_retention.prune_tool_runs(test_db)
        assert deleted == 2
        assert _count(test_db) == 0

    def test_running_rows_never_pruned_by_ttl(self, test_db):
        """A stuck 'running' row older than the TTL is kept for investigation."""
        _mk_run(test_db, user_id=1, status="running", age_days=100)
        deleted = tool_run_retention.prune_tool_runs(test_db)
        assert deleted == 0
        assert _count(test_db) == 1

    def test_terminal_rows_within_ttl_kept(self, test_db):
        _mk_run(test_db, user_id=1, status="done", age_days=5)
        _mk_run(test_db, user_id=1, status="error", age_days=13)
        deleted = tool_run_retention.prune_tool_runs(test_db)
        assert deleted == 0
        assert _count(test_db) == 2


class TestPerUserCap:
    def test_oldest_beyond_cap_deleted(self, test_db, monkeypatch):
        # Shrink the cap so the test stays fast and obvious.
        monkeypatch.setattr(tool_run_retention, "PER_USER_KEEP", 3)
        # 5 recent (within TTL) rows for one user -> 2 oldest beyond the cap go.
        for age in (1, 2, 3, 4, 5):
            _mk_run(test_db, user_id=7, status="done", age_days=age)
        deleted = tool_run_retention.prune_tool_runs(test_db)
        assert deleted == 2
        assert _count(test_db) == 3

    def test_cap_is_per_user(self, test_db, monkeypatch):
        monkeypatch.setattr(tool_run_retention, "PER_USER_KEEP", 2)
        for age in (1, 2, 3):
            _mk_run(test_db, user_id=1, status="done", age_days=age)
        for age in (1, 2, 3):
            _mk_run(test_db, user_id=2, status="done", age_days=age)
        deleted = tool_run_retention.prune_tool_runs(test_db)
        # Each user keeps 2, drops 1 -> 2 deleted total.
        assert deleted == 2
        assert _count(test_db) == 4

    def test_user_under_cap_untouched(self, test_db, monkeypatch):
        monkeypatch.setattr(tool_run_retention, "PER_USER_KEEP", 50)
        _mk_run(test_db, user_id=1, status="done", age_days=1)
        deleted = tool_run_retention.prune_tool_runs(test_db)
        assert deleted == 0
        assert _count(test_db) == 1


class TestOwnSessionAndErrors:
    def test_none_db_opens_own_session(self, monkeypatch):
        """prune_tool_runs(None) opens + closes its own session, returns int."""
        closed = {"v": False}

        class _FakeSession:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def close(self):
                closed["v"] = True

        fake = _FakeSession()
        monkeypatch.setattr(tool_run_retention, "SessionLocal", lambda: fake)
        # _do_prune would hit .query on the fake and raise -> swallowed -> 0.
        result = tool_run_retention.prune_tool_runs(None)
        assert result == 0
        assert closed["v"] is True

    def test_error_is_swallowed_returns_zero(self, test_db, monkeypatch):
        """An unexpected error inside _do_prune returns 0, does not raise."""

        def _boom(*a, **k):
            raise RuntimeError("boom")

        monkeypatch.setattr(tool_run_retention, "_do_prune", _boom)
        assert tool_run_retention.prune_tool_runs(test_db) == 0
