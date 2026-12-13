"""test_force_rotation_cli.py - Additional CLI tests for coverage push.

Extends the force_rotation CLI coverage to cover branches that
test_force_rotation.py does not reach:
  - force_rotation_all_admins: no-candidates path (empty DB).
  - force_rotation_all_admins: some already flagged (skipped count > 0).
  - force_rotation_single: already-flagged path (no change needed).
  - force_rotation_single: DB error path (exception returns exit code 2).
  - force_rotation_all_admins: DB error path.
  - main(): --all-admins (non-dry-run) end-to-end.
  - _parse_args: missing required group raises SystemExit.
  - _candidates_for_all_admins: returns only active admins/superusers.
"""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from netmapper.database import User, create_all_for_sqlite_tests
from netmapper.security import hash_password

# ============================================
# Shared fixture
# ============================================


@pytest.fixture
def _cli_db():
    """Fresh in-memory SQLite engine + SessionFactory for CLI tests."""
    eng = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    create_all_for_sqlite_tests(bind=eng)
    TestSession = sessionmaker(autocommit=False, autoflush=False, bind=eng)
    yield TestSession
    eng.dispose()


def _seed(
    session_factory, username: str, role: str = "admin", active=True, must_change=False
) -> User:
    session = session_factory()
    try:
        user = User(
            username=username,
            hashed_password=hash_password("TestP@ss123!"),
            role=role,
            is_superuser=(role == "admin"),
            is_active=active,
            must_change_password=must_change,
        )
        session.add(user)
        session.commit()
        session.refresh(user)
        return user
    finally:
        session.close()


def _read_flag(session_factory, username: str) -> bool:
    session = session_factory()
    try:
        user = session.query(User).filter(User.username == username).first()
        if user is None:
            raise LookupError(f"user {username!r} not found")
        return bool(user.must_change_password)
    finally:
        session.close()


# ============================================
# force_rotation_all_admins paths
# ============================================


@pytest.mark.unit
class TestForceRotationAllAdminsPaths:
    def test_no_candidates_prints_message(self, _cli_db, monkeypatch, capsys):
        """Empty DB -> message about no admin accounts found."""
        import scripts.force_rotation as cli

        monkeypatch.setattr(cli, "SessionLocal", _cli_db)
        rc = cli.force_rotation_all_admins(dry_run=False)
        assert rc == 0
        out = capsys.readouterr().out
        assert "No active admin" in out

    def test_some_already_flagged_counted_in_skipped(
        self, _cli_db, monkeypatch, capsys
    ):
        """Admin already flagged: skipped count > 0, updated count can be 0."""
        import scripts.force_rotation as cli

        monkeypatch.setattr(cli, "SessionLocal", _cli_db)
        _seed(_cli_db, "admin_already_flagged", role="admin", must_change=True)
        _seed(_cli_db, "admin_needs_flagging", role="admin", must_change=False)

        rc = cli.force_rotation_all_admins(dry_run=False)
        assert rc == 0
        out = capsys.readouterr().out
        # 1 updated, 1 already had it set.
        assert "1 updated" in out
        assert "1 already had" in out

    def test_all_admins_inactive_skipped(self, _cli_db, monkeypatch, capsys):
        """Inactive admin is not a candidate."""
        import scripts.force_rotation as cli

        monkeypatch.setattr(cli, "SessionLocal", _cli_db)
        _seed(_cli_db, "inactive_admin", role="admin", active=False)
        rc = cli.force_rotation_all_admins(dry_run=False)
        assert rc == 0
        out = capsys.readouterr().out
        assert "No active admin" in out

    def test_viewer_not_flagged_by_all_admins(self, _cli_db, monkeypatch, capsys):
        """Viewer role is not a candidate for --all-admins."""
        import scripts.force_rotation as cli

        monkeypatch.setattr(cli, "SessionLocal", _cli_db)
        _seed(_cli_db, "just_a_viewer", role="viewer")
        rc = cli.force_rotation_all_admins(dry_run=False)
        assert rc == 0
        assert _read_flag(_cli_db, "just_a_viewer") is False

    def test_db_error_returns_exit_code_2(self, _cli_db, monkeypatch):
        """DB error in force_rotation_all_admins returns 2."""
        import scripts.force_rotation as cli

        # Replace SessionLocal with a factory that raises on query.
        class _BadSession:
            def query(self, *a, **kw):
                raise RuntimeError("simulated DB failure")

            def close(self):
                pass

        monkeypatch.setattr(cli, "SessionLocal", lambda: _BadSession())
        rc = cli.force_rotation_all_admins(dry_run=False)
        assert rc == 2

    def test_dry_run_with_already_set_note(self, _cli_db, monkeypatch, capsys):
        """Dry-run output shows '(already set)' for pre-flagged users."""
        import scripts.force_rotation as cli

        monkeypatch.setattr(cli, "SessionLocal", _cli_db)
        _seed(_cli_db, "already_set_admin", role="admin", must_change=True)
        rc = cli.force_rotation_all_admins(dry_run=True)
        assert rc == 0
        out = capsys.readouterr().out
        assert "(already set)" in out


# ============================================
# force_rotation_single paths
# ============================================


@pytest.mark.unit
class TestForceRotationSinglePaths:
    def test_already_flagged_no_change(self, _cli_db, monkeypatch, capsys):
        """User already flagged: message printed, DB unchanged."""
        import scripts.force_rotation as cli

        monkeypatch.setattr(cli, "SessionLocal", _cli_db)
        _seed(_cli_db, "already_flagged_user", must_change=True)
        rc = cli.force_rotation_single("already_flagged_user", dry_run=False)
        assert rc == 0
        out = capsys.readouterr().out
        assert "already has must_change_password=True" in out

    def test_dry_run_would_set(self, _cli_db, monkeypatch, capsys):
        """Dry-run on unflagged user prints '(would set)' and returns 0."""
        import scripts.force_rotation as cli

        monkeypatch.setattr(cli, "SessionLocal", _cli_db)
        _seed(_cli_db, "dry_run_user", must_change=False)
        rc = cli.force_rotation_single("dry_run_user", dry_run=True)
        assert rc == 0
        out = capsys.readouterr().out
        assert "(would set)" in out
        # No DB write.
        assert _read_flag(_cli_db, "dry_run_user") is False

    def test_dry_run_already_set(self, _cli_db, monkeypatch, capsys):
        """Dry-run on already-flagged user prints '(already set)'."""
        import scripts.force_rotation as cli

        monkeypatch.setattr(cli, "SessionLocal", _cli_db)
        _seed(_cli_db, "dry_already_set", must_change=True)
        rc = cli.force_rotation_single("dry_already_set", dry_run=True)
        assert rc == 0
        out = capsys.readouterr().out
        assert "(already set)" in out

    def test_db_error_returns_exit_code_2(self, _cli_db, monkeypatch):
        """DB error in force_rotation_single returns 2."""
        import scripts.force_rotation as cli

        class _BadSession:
            def query(self, *a, **kw):
                raise RuntimeError("simulated DB failure")

            def close(self):
                pass

        monkeypatch.setattr(cli, "SessionLocal", lambda: _BadSession())
        rc = cli.force_rotation_single("whoever", dry_run=False)
        assert rc == 2


# ============================================
# main() end-to-end
# ============================================


@pytest.mark.unit
class TestForceRotationMain:
    def test_main_all_admins_non_dry_run(self, _cli_db, monkeypatch, capsys):
        """main(--all-admins) end-to-end with two admins."""
        import scripts.force_rotation as cli

        monkeypatch.setattr(cli, "SessionLocal", _cli_db)
        _seed(_cli_db, "main_admin_1", role="admin")
        _seed(_cli_db, "main_admin_2", role="admin")

        rc = cli.main(["--all-admins"])
        assert rc == 0
        out = capsys.readouterr().out
        assert "2 updated" in out

    def test_main_username_single(self, _cli_db, monkeypatch, capsys):
        import scripts.force_rotation as cli

        monkeypatch.setattr(cli, "SessionLocal", _cli_db)
        _seed(_cli_db, "main_single_user", role="viewer")
        rc = cli.main(["--username", "main_single_user"])
        assert rc == 0
        assert _read_flag(_cli_db, "main_single_user") is True

    def test_main_missing_required_arg_raises_systemexit(self):
        """Calling main with no --username or --all-admins raises SystemExit."""
        import scripts.force_rotation as cli

        with pytest.raises(SystemExit) as exc_info:
            cli.main([])
        assert exc_info.value.code != 0

    def test_candidates_for_all_admins_superuser(self, _cli_db):
        """_candidates_for_all_admins includes is_superuser=True users."""
        import scripts.force_rotation as cli

        session = _cli_db()
        try:
            # Superuser with role='viewer' but is_superuser=True should be included.
            user = User(
                username="superuser_special",
                hashed_password=hash_password("TestP@ss123!"),
                role="viewer",
                is_superuser=True,
                is_active=True,
                must_change_password=False,
            )
            session.add(user)
            session.commit()

            candidates = cli._candidates_for_all_admins(session)
            usernames = [c.username for c in candidates]
            assert "superuser_special" in usernames
        finally:
            session.close()
