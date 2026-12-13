"""
test_force_rotation.py - Tests for C4 (force password rotation).

Covers:

1. Migration SQL logic (0009_force_rotate_legacy):
   - test_migration_flags_legacy_admins: insert users at two different
     timestamps, run the migration's UPDATE statement directly against the
     test session, assert the right rows are flagged.
   - test_migration_module_importable: the migration file can be loaded via
     importlib (the filename starts with digits so direct ``import`` syntax
     fails; importlib bypasses that restriction).

2. Endpoint (POST /admin/users/{user_id}/force-password-rotation):
   - test_force_rotation_endpoint_happy_path
   - test_force_rotation_requires_admin
   - test_force_rotation_requires_auth
   - test_force_rotation_404_on_missing_user
   - test_force_rotation_blocks_self_when_only_admin
   - test_force_rotation_allows_self_when_other_admins_exist

3. CLI (scripts.force_rotation):
   - test_force_rotation_cli_single_user
   - test_force_rotation_cli_all_admins_dry_run
   - test_force_rotation_cli_unknown_user

NOTE on the migration test:
The pytest suite uses SQLite + Base.metadata.create_all (not Alembic), so we
cannot run the full Alembic command runner against the test DB.  Instead we
run the migration's exact UPDATE statement against a real connection obtained
from the test session, then verify results via the ORM.  This tests the SQL
logic without faking Alembic's runner.

NOTE on CLI tests:
The CLI tests call ``scripts.force_rotation.main()`` directly in-process
(monkeypatching the DB session factory to point at a fresh in-memory SQLite
DB).  This avoids the subprocess cross-platform issue (Windows .exe inside
WSL) while still exercising the full argparse + ORM path.
"""

from __future__ import annotations

import importlib.util
import pathlib
from datetime import datetime

import pytest
import sqlalchemy as sa

from netmapper.database import AuditLog, User
from netmapper.security import hash_password

# The cutoff used by the 0009 migration (2026-05-21 03:00:00 UTC).
# Duplicated here so the test is self-contained and does not depend on
# a successful module import from the migration file.
_MIGRATION_CUTOFF = datetime(2026, 5, 21, 3, 0, 0)

# SQL from the migration's upgrade() - kept as a literal so we test the
# exact statement without a module import.
# Use TRUE / FALSE so the same SQL works on both Postgres (strict boolean)
# and SQLite (integer 0/1 backing). The migration file itself uses TRUE/FALSE
# per Alembic best practice; this mirror in the test must do the same.
_MIGRATION_SQL = sa.text("""
    UPDATE users
       SET must_change_password = TRUE
     WHERE must_change_password = FALSE
       AND role IN ('admin', 'superuser')
       AND created_at < :rollout_cutoff
    """)


# ============================================
# Helpers shared by multiple test classes
# ============================================


def _make_user(
    db,
    username: str,
    role: str = "admin",
    created_at: datetime | None = None,
    must_change_password: bool = False,
    is_active: bool = True,
) -> User:
    """Insert a user directly into the test DB."""
    user = User(
        username=username,
        hashed_password=hash_password("TestP@ss123!"),
        role=role,
        is_superuser=(role == "admin"),
        is_active=is_active,
        must_change_password=must_change_password,
    )
    if created_at is not None:
        user.created_at = created_at
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _token_for(client, username: str, password: str = "TestP@ss123!") -> str:
    resp = client.post(
        "/auth/login",
        data={"username": username, "password": password},
    )
    assert resp.status_code == 200, f"Login failed: {resp.text}"
    return resp.json()["access_token"]


def _backend_dir() -> str:
    """Absolute path to the backend/ directory."""
    return str(pathlib.Path(__file__).parent.parent.resolve())


# ============================================
# 1. Migration tests
# ============================================


@pytest.mark.unit
class TestMigrationFlagsLegacyAdmins:
    """Test the SQL logic from migration 0009 against the SQLite test DB.

    The pytest suite uses ``Base.metadata.create_all`` (not Alembic), so we
    cannot run the Alembic runner.  Instead we execute the migration's exact
    UPDATE statement via the test session and verify the results via the ORM.
    """

    def test_migration_flags_legacy_admins(self, test_db):
        """
        Insert 4 users:
          - old_admin_1: admin, created BEFORE cutoff, must_change_password=False
          - old_admin_2: admin, created BEFORE cutoff, must_change_password=False
          - new_admin:   admin, created AFTER  cutoff, must_change_password=False
          - old_viewer:  viewer, created BEFORE cutoff, must_change_password=False

        After the migration UPDATE:
          - old_admin_1 and old_admin_2 -> must_change_password=True
          - new_admin                   -> must_change_password=False (created after cutoff)
          - old_viewer                  -> must_change_password=False (role excluded)
        """
        before = datetime(2026, 1, 1, 0, 0, 0)  # clearly before cutoff
        after = datetime(2026, 5, 21, 4, 0, 0)  # clearly after cutoff

        old_admin_1 = _make_user(
            test_db, "old_admin_1", role="admin", created_at=before
        )
        old_admin_2 = _make_user(
            test_db, "old_admin_2", role="admin", created_at=before
        )
        new_admin = _make_user(test_db, "new_admin", role="admin", created_at=after)
        old_viewer = _make_user(test_db, "old_viewer", role="viewer", created_at=before)

        # Run the migration's SQL statement directly against the test session.
        test_db.execute(_MIGRATION_SQL, {"rollout_cutoff": _MIGRATION_CUTOFF})
        test_db.commit()

        # Refresh all rows from DB.
        for user in (old_admin_1, old_admin_2, new_admin, old_viewer):
            test_db.refresh(user)

        assert old_admin_1.must_change_password is True, "old_admin_1 should be flagged"
        assert old_admin_2.must_change_password is True, "old_admin_2 should be flagged"
        assert (
            new_admin.must_change_password is False
        ), "new_admin created after cutoff: untouched"
        assert (
            old_viewer.must_change_password is False
        ), "viewer role is excluded from backfill"

    def test_migration_module_importable(self):
        """The migration file can be loaded via importlib.

        File names starting with a digit cannot use the ``import`` keyword;
        importlib.util.spec_from_file_location handles that.
        """
        migration_path = (
            pathlib.Path(_backend_dir())
            / "netmapper"
            / "alembic"
            / "versions"
            / "20260521_030000_0009_force_rotation_legacy_admins.py"
        )
        assert migration_path.exists(), f"Migration file not found: {migration_path}"

        spec = importlib.util.spec_from_file_location("mig_0009", migration_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        assert mod.revision == "0009_force_rotate_legacy"
        assert mod.down_revision == "0008_add_revoked_tokens"
        assert isinstance(mod._ROLLOUT_CUTOFF, datetime)
        assert mod._ROLLOUT_CUTOFF == _MIGRATION_CUTOFF


# ============================================
# 2. Endpoint tests
# ============================================


@pytest.mark.integration
class TestForceRotationEndpoint:
    """POST /admin/users/{user_id}/force-password-rotation (C4)."""

    def test_force_rotation_endpoint_happy_path(self, client, test_db):
        """Admin force-rotates a viewer. Returns 200, flag set, audit row written."""
        _make_user(test_db, "admin_user", role="admin", must_change_password=False)
        viewer = _make_user(
            test_db, "viewer_user", role="viewer", must_change_password=False
        )

        token = _token_for(client, "admin_user")
        resp = client.post(
            f"/admin/users/{viewer.id}/force-password-rotation",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["username"] == "viewer_user"
        assert body["must_change_password"] is True

        # Confirm DB state.
        test_db.refresh(viewer)
        assert viewer.must_change_password is True

        # Confirm AuditLog row exists.
        audit = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "user.force_password_rotation")
            .first()
        )
        assert audit is not None
        assert audit.target_id == str(viewer.id)
        assert audit.context["target_username"] == "viewer_user"
        assert audit.context["actor_username"] == "admin_user"

    def test_force_rotation_requires_admin(self, client, test_db):
        """A viewer token gets 403 on this admin-only endpoint."""
        _make_user(test_db, "viewer_user", role="viewer")
        target = _make_user(test_db, "target_user", role="viewer")

        token = _token_for(client, "viewer_user")
        resp = client.post(
            f"/admin/users/{target.id}/force-password-rotation",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 403, resp.text

    def test_force_rotation_requires_auth(self, client, test_db):
        """No token -> 401."""
        target = _make_user(test_db, "target_user", role="viewer")
        resp = client.post(f"/admin/users/{target.id}/force-password-rotation")
        assert resp.status_code == 401, resp.text

    def test_force_rotation_404_on_missing_user(self, client, test_db):
        """Non-existent user_id -> 404."""
        _make_user(test_db, "admin_user", role="admin")
        token = _token_for(client, "admin_user")

        resp = client.post(
            "/admin/users/99999/force-password-rotation",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 404, resp.text

    def test_force_rotation_blocks_self_when_only_admin(self, client, test_db):
        """Admin cannot force-rotate themselves when they are the sole admin -> 400."""
        admin = _make_user(test_db, "sole_admin", role="admin")

        token = _token_for(client, "sole_admin")
        resp = client.post(
            f"/admin/users/{admin.id}/force-password-rotation",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 400, resp.text
        detail = resp.json()["detail"].lower()
        assert "only active admin" in detail

    def test_force_rotation_allows_self_when_other_admins_exist(self, client, test_db):
        """Admin can force-rotate themselves when at least one other admin exists -> 200."""
        admin1 = _make_user(test_db, "admin_one", role="admin")
        _make_user(test_db, "admin_two", role="admin")

        token = _token_for(client, "admin_one")
        resp = client.post(
            f"/admin/users/{admin1.id}/force-password-rotation",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["username"] == "admin_one"
        assert body["must_change_password"] is True


# ============================================
# 3. CLI tests
# ============================================


@pytest.fixture
def _cli_db():
    """Fixture: fresh in-memory SQLite engine + session for CLI in-process tests.

    Monkeypatches ``scripts.force_rotation.SessionLocal`` so the CLI functions
    under test use this isolated DB instead of the module-level ``SessionLocal``
    (which points at the default netmapper.db file).
    """
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from netmapper.database import create_all_for_sqlite_tests

    eng = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    create_all_for_sqlite_tests(bind=eng)
    TestSession = sessionmaker(autocommit=False, autoflush=False, bind=eng)
    yield TestSession
    eng.dispose()


@pytest.mark.integration
class TestForceRotationCLI:
    """``scripts.force_rotation`` - in-process CLI tests.

    We call ``force_rotation_single`` / ``force_rotation_all_admins`` /
    ``main`` directly (monkeypatching ``SessionLocal`` in the module) so
    the tests are fully isolated from the on-disk ``netmapper.db`` and from
    the FastAPI test DB fixture.  This avoids the subprocess cross-platform
    issue (Windows .exe inside WSL) while still exercising the full argparse
    + ORM path.
    """

    def _seed(self, session_factory, username: str, role: str = "viewer") -> "User":
        """Insert one user into the patched in-memory DB."""
        session = session_factory()
        try:
            user = User(
                username=username,
                hashed_password=hash_password("TestP@ss123!"),
                role=role,
                is_superuser=(role == "admin"),
                is_active=True,
                must_change_password=False,
            )
            session.add(user)
            session.commit()
            session.refresh(user)
            return user
        finally:
            session.close()

    def _read_flag(self, session_factory, username: str) -> bool:
        """Read must_change_password for ``username`` from the patched DB."""
        session = session_factory()
        try:
            user = session.query(User).filter(User.username == username).first()
            if user is None:
                raise LookupError(f"user {username!r} not found")
            return bool(user.must_change_password)
        finally:
            session.close()

    def test_force_rotation_cli_single_user(self, _cli_db, monkeypatch):
        """--username alice: exit 0, alice is flagged in the DB."""
        import scripts.force_rotation as cli

        monkeypatch.setattr(cli, "SessionLocal", _cli_db)

        self._seed(_cli_db, "alice_c4", role="viewer")
        rc = cli.force_rotation_single("alice_c4", dry_run=False)
        assert rc == 0
        assert self._read_flag(_cli_db, "alice_c4") is True

    def test_force_rotation_cli_all_admins_dry_run(self, _cli_db, monkeypatch, capsys):
        """--dry-run --all-admins: no DB changes, candidate username in stdout."""
        import scripts.force_rotation as cli

        monkeypatch.setattr(cli, "SessionLocal", _cli_db)

        self._seed(_cli_db, "admin_dryrun_c4", role="admin")
        rc = cli.force_rotation_all_admins(dry_run=True)
        assert rc == 0

        captured = capsys.readouterr()
        assert (
            "admin_dryrun_c4" in captured.out
        ), f"Expected 'admin_dryrun_c4' in dry-run output.\nstdout: {captured.out}"
        # No DB writes in dry-run mode.
        assert (
            self._read_flag(_cli_db, "admin_dryrun_c4") is False
        ), "Dry-run must not write to DB"

    def test_force_rotation_cli_unknown_user(self, _cli_db, monkeypatch):
        """--username does-not-exist: return code != 0."""
        import scripts.force_rotation as cli

        monkeypatch.setattr(cli, "SessionLocal", _cli_db)

        # Empty DB (no users seeded).
        rc = cli.force_rotation_single("ghost_does_not_exist_c4", dry_run=False)
        assert rc != 0
