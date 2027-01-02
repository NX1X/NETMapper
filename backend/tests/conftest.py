"""
Pytest configuration and shared fixtures - dual-mode edition.

Mode selection
--------------
Read the ``NETMAPPER_TEST_DB`` environment variable (set it before invoking
pytest):

* ``NETMAPPER_TEST_DB=sqlite`` (or unset) -> SQLite in-memory fast path.
  Each test gets a fresh :memory: engine + ``Base.metadata.create_all`` +
  ``Base.metadata.drop_all`` on teardown.  No Docker required.  Typical
  runtime: ~3 minutes.

* ``NETMAPPER_TEST_DB=postgres`` -> PostgreSQL 18 testcontainer path.
  A single Docker container is started for the entire session; alembic
  upgrade head runs once; per-test isolation via TRUNCATE-on-teardown.
  Typical runtime: 25-40 minutes.  Requires Docker.

The default (unset) is **SQLite** so the inner dev loop is fast.  CI and
the pre-push gate use ``NETMAPPER_TEST_DB=postgres`` (see dev-verify.sh
``test-pg`` subcommand).

SQLite allow-flag
-----------------
When SQLite mode is active this module sets ``NETMAPPER_ALLOW_SQLITE=true``
in ``os.environ`` *before* importing ``database``.  That env var is checked
by the import-time guard in ``database.py`` which otherwise refuses in-memory
SQLite to prevent accidental mis-configuration of production environments.

Known dialect differences (SQLite vs Postgres)
-----------------------------------------------
* FK enforcement: SQLite does not enforce FKs by default; Postgres enforces
  all.
* Boolean strictness: Postgres rejects non-bool values in Boolean columns;
  SQLite coerces silently.
* TRUNCATE vs DROP/CREATE: Postgres uses TRUNCATE CASCADE; SQLite path uses
  drop_all + create_all per test.
* JSONB vs JSON: Postgres stores JSON as JSONB for indexing; SQLite uses
  plain TEXT - GIN-index-dependent queries do not run on SQLite.
* RANGE partitioning: device_observation monthly partitions exist only on
  Postgres (the Alembic Postgres branch); SQLite has a plain table.

Tests that exercise Postgres-only behaviour should be decorated with
``@pytest.mark.postgres_only`` so the SQLite run skips them automatically.

Architecture (Postgres path)
----------------------------
* A single PostgresContainer is started at session scope and torn down at
  the end.
* ``alembic upgrade head`` runs once against the container URL.
* Each test gets a fresh session; on teardown we TRUNCATE all tables
  (CASCADE) so the next test sees a clean schema.
* If Docker is not reachable, every fixture that needs the testcontainer is
  SKIPPED rather than failing.

Architecture (SQLite path)
---------------------------
* The conftest sets DATABASE_URL + NETMAPPER_ALLOW_SQLITE before database.py
  is imported so the module-level engine is in-memory SQLite.
* ``test_db`` creates a fresh :memory: engine per test (identical to the old
  ``conftest_old_sqlite.py`` pattern), calls ``create_all_for_sqlite_tests``,
  and drops all tables on teardown.
* Individual test files that declare their own ``test_db`` (e.g.
  ``test_two_factor.py``) continue to shadow this fixture - that is
  intentional.
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

import sqlite3

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool


# ---------------------------------------------------------------------------
# SQLite foreign-key enforcement for every test engine.
#
# Postgres always enforces foreign keys. SQLite ignores them unless
# ``PRAGMA foreign_keys=ON`` is set on each new connection. Without it the
# SQLite fast path cannot catch a missing ON DELETE cascade or an orphan row
# that Postgres would reject. The listener is attached to the Engine class,
# so it covers the ``test_db`` fixture, the module-level engine in
# database.py, and every test file that builds its own engine. Non-SQLite
# connections (the Postgres testcontainer) are left alone.
# ---------------------------------------------------------------------------
@event.listens_for(Engine, "connect")
def _sqlite_enforce_foreign_keys(dbapi_conn, connection_record):
    if isinstance(dbapi_conn, sqlite3.Connection):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


# ---------------------------------------------------------------------------
# Ensure backend/ is on sys.path for imports like ``from database import ...``
# ---------------------------------------------------------------------------
_BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

# ---------------------------------------------------------------------------
# Mode selection.
#
# IMPORTANT: env vars are set here, at module import time, BEFORE any
# backend module (database.py etc.) is imported.  The module-level engine
# created by database.py picks up DATABASE_URL at import time, so we must
# set these vars before conftest finishes being parsed.
# ---------------------------------------------------------------------------

_TEST_DB_MODE = os.environ.get("NETMAPPER_TEST_DB", "sqlite").lower()
_POSTGRES_MODE = _TEST_DB_MODE == "postgres"
_SQLITE_MODE = not _POSTGRES_MODE  # default when NETMAPPER_TEST_DB is unset

# The suite imports `main` and TestClient runs its startup event, which starts
# the APScheduler. This flag is what keeps a real background ticker out of the
# test run. It used to be a side effect of NETMAPPER_SCHEDULER_ENABLED being
# unset, but that flag now only governs scan schedules: maintenance jobs
# (telemetry, pruning, the vendor refresh) must run with scheduled scans off.
# See netmapper/scheduler.py. A test that wants the real start() path deletes
# this variable with monkeypatch.
os.environ["NETMAPPER_TESTING"] = "1"

# Scheduled scans are on by default in production. Keep them off for the
# whole run, so the startup event never registers persisted ScanSchedule rows
# as APScheduler jobs. A plain assignment, not setdefault: a developer shell
# that exports the variable as true must not leak into the suite. Tests that
# need the flag on or unset change it with monkeypatch.
os.environ["NETMAPPER_SCHEDULER_ENABLED"] = "false"

# No bundled IEEE vendor snapshot in the test run. With it, every test MAC
# would get a real vendor name, and tests written against an empty vendor
# table would change meaning. A directory without snapshot files turns the
# snapshot off; test_oui_tables.py points the module at its own small files.
os.environ["NETMAPPER_OUI_BUNDLED_DIR"] = str(
    Path(__file__).parent / "fixtures" / "oui" / "no-bundled-snapshot"
)

if _SQLITE_MODE:
    # Set the bypass flag and the in-memory URL BEFORE database.py is
    # imported anywhere (either by this module or by test files).
    os.environ["NETMAPPER_ALLOW_SQLITE"] = "true"
    # Override any non-sqlite DATABASE_URL that a leftover CI environment
    # might have set.
    if not os.environ.get("DATABASE_URL", "").startswith("sqlite"):
        os.environ["DATABASE_URL"] = "sqlite:///:memory:"

# Scan-governance defaults are production-shaped (30 s cooldown,
# 30 scans/hour). Most integration tests fire two or more `POST /scan`
# calls in rapid succession to exercise device-observation / history /
# per-switch failure paths - those aren't testing governance and should
# never see a 429. Set permissive defaults here so the test suite gets
# governance out of the way by default. Tests that DO exercise governance
# still monkeypatch these vars per-test (see test_scan_governance.py),
# and monkeypatch cleanly restores this permissive default post-test.
# ``setdefault`` respects any explicit CI override.
os.environ.setdefault("NETMAPPER_SCAN_COOLDOWN_SECONDS", "0")
os.environ.setdefault("NETMAPPER_SCAN_USER_HOURLY_LIMIT", "999999")

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Docker availability guard (used only in Postgres mode)
# ---------------------------------------------------------------------------

# NETMAPPER_TEST_DATABASE_URL points Postgres mode at a database that is
# already running (CI uses a service container) instead of a testcontainer.
# DATABASE_URL is set here, before database.py is imported, so the
# module-level engine and SessionLocal use the test database too. The
# database should be empty: migrations run on it and every test truncates
# the application tables.
_EXTERNAL_PG_URL = (
    os.environ.get("NETMAPPER_TEST_DATABASE_URL", "").strip() if _POSTGRES_MODE else ""
)
if _EXTERNAL_PG_URL:
    os.environ["DATABASE_URL"] = _EXTERNAL_PG_URL
    # alembic env.py prefers DATABASE_MIGRATION_URL; drop a leftover one so
    # the migrations run on the test database.
    os.environ.pop("DATABASE_MIGRATION_URL", None)

_DOCKER_AVAILABLE = False
if _POSTGRES_MODE and not _EXTERNAL_PG_URL:
    try:
        import docker as _docker_sdk

        _DOCKER_AVAILABLE = bool(_docker_sdk.from_env().ping())
    except Exception:
        pass

    if not _DOCKER_AVAILABLE:
        # Set a placeholder so database.py can import without raising on the
        # in-memory SQLite guard.  Tests that need the container will skip.
        os.environ.setdefault(
            "DATABASE_URL",
            "postgresql+psycopg://test:test@localhost:5999/test_netmapper_placeholder",
        )

# ---------------------------------------------------------------------------
# postgres_only marker: auto-skip in SQLite mode
# ---------------------------------------------------------------------------


def pytest_collection_modifyitems(config, items):
    """Auto-skip tests marked ``@pytest.mark.postgres_only`` in SQLite mode."""
    if _SQLITE_MODE:
        skip_marker = pytest.mark.skip(
            reason="postgres_only: skipped in SQLite fast-path "
            "(run with NETMAPPER_TEST_DB=postgres to include)"
        )
        for item in items:
            if item.get_closest_marker("postgres_only"):
                item.add_marker(skip_marker)


# ---------------------------------------------------------------------------
# No IEEE OUI download from the test run.
#
# App startup starts an "oui-refresh" thread that, 15 s later, downloads the
# 6 MB IEEE table into netmapper/data/oui.txt. TestClient runs that startup,
# so the suite used to reach the internet, write into the source tree, and
# change module state in netmapper.oui_lookup while other tests ran. It also
# made test_property_oui_lookup.py depend on the run before it: its tests
# skip when oui.txt is missing at collection time, so they ran or skipped
# depending on whether an earlier run had finished the download.
#
# The thread looks up the name ``ensure_oui_database`` in netmapper.main when
# it wakes, so replacing that name stops the download and leaves
# netmapper.oui_lookup untouched for the tests that cover it
# (test_oui_refresh.py). The name is set before and after every test, because
# a test may import main for the first time, or reload it.
# ---------------------------------------------------------------------------
def _no_oui_download() -> bool:
    return False


def _patch_main_oui() -> None:
    main_mod = sys.modules.get("netmapper.main")
    if main_mod is not None:
        setattr(main_mod, "ensure_oui_database", _no_oui_download)


@pytest.fixture(autouse=True)
def _block_oui_startup_download():
    _patch_main_oui()
    yield
    _patch_main_oui()


# ---------------------------------------------------------------------------
# Restore the root logger level after every test.
#
# PATCH /admin/log-settings (and app startup, when a LogSetting row exists)
# calls logging.getLogger().setLevel(...) on the process-wide root logger.
# A test that set the level to ERROR left it there, and later tests that
# assert on WARNING records saw nothing. Seen in shuffled order:
# test_log_settings_endpoint.py::test_patch_writes_audit_log before
# test_security_rereview.py::test_announcement_on_stderr_keeps_the_code_but_
# logs_mask_it.
# ---------------------------------------------------------------------------
@pytest.fixture(autouse=True)
def _restore_root_log_level():
    root = logging.getLogger()
    level = root.level
    yield
    root.setLevel(level)


# ---------------------------------------------------------------------------
# Drop scheduler jobs that app startup queued during a test.
#
# Every TestClient(app) runs the startup event, which adds about 7
# maintenance jobs to the module-level APScheduler. Under pytest the
# scheduler is never started (NETMAPPER_TESTING), and a scheduler that is
# not running appends each add_job call to a pending list without applying
# replace_existing. The list grew by about 7 jobs for every test that used
# a client, for the whole session. A test that starts the real scheduler
# cleans up after itself, so a running scheduler is left alone.
# ---------------------------------------------------------------------------
def _clear_pending_scheduler_jobs() -> None:
    sched_mod = sys.modules.get("netmapper.scheduler")
    scheduler = getattr(sched_mod, "_scheduler", None)
    if scheduler is not None and not scheduler.running:
        scheduler.remove_all_jobs()


@pytest.fixture(autouse=True)
def _drop_pending_scheduler_jobs():
    yield
    _clear_pending_scheduler_jobs()


# ===========================================================================
# SESSION-SCOPED Postgres testcontainer fixtures (Postgres mode only)
# ===========================================================================

_pg_container = None


@pytest.fixture(scope="session")
def postgres_url():
    """Start a Postgres 18 testcontainer for the entire test session.

    Yields the SQLAlchemy connection URL (psycopg driver) and tears down
    the container when the session ends.

    Skips the test if Docker is not available on the current host.
    """
    global _pg_container

    if _EXTERNAL_PG_URL:
        yield _EXTERNAL_PG_URL
        return

    if not _DOCKER_AVAILABLE:
        pytest.skip(
            "Docker is not available on this host - skipping Postgres "
            "testcontainer tests.  Run with Docker to use the full suite."
        )

    try:
        from testcontainers.postgres import PostgresContainer
    except ImportError:
        pytest.skip(
            "testcontainers[postgres] is not installed.  Install with: "
            "pip install --require-hashes -r requirements-test.txt"
        )

    _pg_container = PostgresContainer(
        image="postgres:18.7@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579",
        username="test",
        password="testpass",
        dbname="test_netmapper",
        driver="psycopg",  # psycopg3 - matches requirements.in
    )
    _pg_container.start()

    url = _pg_container.get_connection_url()
    logger.info("testcontainer Postgres started: %s", url.split("@")[-1])

    # Set DATABASE_URL globally so all imports of database.py use this URL.
    os.environ["DATABASE_URL"] = url

    yield url

    _pg_container.stop()
    _pg_container = None


@pytest.fixture(scope="session")
def pg_engine(postgres_url):
    """SQLAlchemy engine bound to the testcontainer.

    Session-scoped: created once, disposed at the end of the session.
    """
    engine = create_engine(postgres_url, pool_pre_ping=True)
    yield engine
    engine.dispose()


@pytest.fixture(scope="session", autouse=False)
def run_alembic_migrations(postgres_url, pg_engine):
    """Run ``alembic upgrade heads`` against the testcontainer once per session.

    ``heads``, as in the image entrypoint: an installed plugin may add its own
    migration branch (see ``netmapper.plugin_migrations``).

    This is NOT auto-used: fixtures that need a migrated schema (i.e. ``test_db``
    and ``client`` in Postgres mode) depend on it explicitly, which ensures the
    migrations run before any test that uses the DB.
    """
    import subprocess as _sp

    alembic_ini = str(_BACKEND_DIR / "alembic.ini")
    env = {**os.environ, "DATABASE_URL": postgres_url}
    result = _sp.run(
        [sys.executable, "-m", "alembic", "-c", alembic_ini, "upgrade", "heads"],
        cwd=str(_BACKEND_DIR),
        capture_output=True,
        text=True,
        env=env,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"alembic upgrade heads failed:\n"
            f"STDOUT: {result.stdout}\n"
            f"STDERR: {result.stderr}"
        )
    logger.info("alembic upgrade heads: OK")


# ---------------------------------------------------------------------------
# Per-test isolation via TRUNCATE-on-teardown (Postgres path)
# ---------------------------------------------------------------------------

# All tables in the schema in an order safe for TRUNCATE CASCADE.
_ALL_TABLES = (
    "alert_deliveries",
    "alerts",
    "ai_messages",
    "device_observation",
    "tool_runs",
    "user_totp_attempts",
    "user_dashboard_layouts",
    "user_ai_configs",
    "scan_schedules",
    "neighbors",
    "log_settings",
    "devices",
    "audit_log",
    "api_tokens",
    "ai_conversations",
    "revoked_tokens",
    "scan_history",
    "dhcp_leases",
    "dhcp_sources",
    "alert_rules",
    "notification_channels",
    "system_settings",
    "switches",
    "users",
    # Licensing + legal
    "license_check_attempts",
    "license_records",
    "legal_acceptances",
    "legal_documents",
    # Statistical anomaly results
    "anomaly_results",
    # Advanced RBAC - role_permissions before roles (FK order)
    "role_permissions",
    "roles",
    # User view preferences
    "user_view_preferences",
    # VLAN ARP source priority
    "vlan_arp_source_priority",
    # Organization profile
    "organization_settings",
    # Maintenance windows
    "organization_maintenance_window",
    # SNMP per-port scan cache
    "switch_ports",
    # Self-service password recovery
    "password_recovery_tokens",
    # AI prompt templates
    "ai_prompt_templates",
)


_truncate_tables: list[str] = []


def _tables_to_truncate(conn) -> list[str]:
    """Return every table in the public schema except ``alembic_version`` and
    the extension version tables (``alembic_version_ext_*``).

    Read from the database once per session, after the migrations, so a new
    table (or one an installed plugin adds) is truncated without editing
    ``_ALL_TABLES``. Partitions are left out: truncating the parent
    truncates them. ``_ALL_TABLES`` is the fallback if the query finds none.
    """
    if not _truncate_tables:
        rows = conn.execute(
            text(
                "SELECT c.relname FROM pg_class c "
                "JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') "
                "AND NOT c.relispartition AND c.relname NOT LIKE 'alembic_version%' "
                "ORDER BY c.relname"
            )
        ).scalars()
        _truncate_tables.extend(rows)
    return _truncate_tables or list(_ALL_TABLES)


def _truncate_all(engine) -> None:
    """TRUNCATE every application table so the next test starts clean."""
    with engine.connect() as conn:
        tables = _tables_to_truncate(conn)
        table_list = ", ".join(f'"{name}"' for name in tables)
        conn.execute(text(f"TRUNCATE TABLE {table_list} RESTART IDENTITY CASCADE"))
        conn.commit()


# ===========================================================================
# Unified test_db fixture - branches on _SQLITE_MODE at call time
# ===========================================================================


@pytest.fixture(scope="function")
def test_db(request):
    """
    Yield a SQLAlchemy session for one test.

    Branches on NETMAPPER_TEST_DB:

    * sqlite (default/unset) -> fresh :memory: engine + create_all on setup,
      drop_all on teardown.  No external dependencies.
    * postgres -> session against the testcontainer; TRUNCATE-on-teardown.
      Skips if Docker unavailable.

    Individual test files that declare their own ``test_db`` fixture (e.g.
    test_two_factor.py) will shadow this one - that is intentional.
    """
    if _SQLITE_MODE:
        # --- SQLite fast path ---
        from netmapper import extensions
        from netmapper.database import Base, create_all_for_sqlite_tests

        # Edition plugins attach their ORM models to Base when they load; do it
        # before create_all so their tables exist (no-op for NETMapper Core).
        extensions.load_plugins()

        eng = create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        create_all_for_sqlite_tests(bind=eng)
        Session = sessionmaker(autocommit=False, autoflush=False, bind=eng)
        db = Session()
        try:
            yield db
        finally:
            db.close()
            Base.metadata.drop_all(bind=eng)
            # Close the StaticPool connection, which holds the whole
            # in-memory database. Without this, anything that still points
            # at the engine (see the ``client`` fixture) keeps a full test
            # database in memory.
            eng.dispose()

    else:
        # --- Postgres testcontainer path ---
        # Pull the session-scoped fixtures via request.getfixturevalue so
        # this function-scoped fixture can depend on them without triggering
        # them in SQLite mode.
        pg_eng = request.getfixturevalue("pg_engine")
        request.getfixturevalue("run_alembic_migrations")

        Session = sessionmaker(autocommit=False, autoflush=False, bind=pg_eng)
        db = Session()
        try:
            yield db
        finally:
            db.close()
            _truncate_all(pg_eng)


@pytest.fixture(scope="function")
def client(test_db):
    """
    Create a test client for FastAPI with the active test database.

    Overrides the ``get_db`` dependency to use the per-test session.
    Also resets the slowapi login rate-limiter before and after each test
    so budget from one test doesn't bleed into the next.
    """
    from fastapi.testclient import TestClient

    from netmapper.database import get_db
    from netmapper.main import app

    # Reset slowapi state up-front. The API-token limiter too: token ids
    # restart in every test database, so token:<id> buckets would carry over.
    try:
        from netmapper.auth import reset_api_rate_limiter, reset_login_rate_limiter

        reset_login_rate_limiter()
        reset_api_rate_limiter()
    except Exception:  # noqa: BLE001
        pass

    # FastAPI keeps every dependency callable it has seen in module-level
    # lru_caches (fastapi.dependencies.models, maxsize 4096), so it keeps
    # each test's override_get_db alive after the test. If the closure
    # pointed at test_db directly, it would keep that session, its engine
    # and the whole test database alive too: about 1 to 3 MB per test, and
    # the full suite grew past 3 GB. The closure reads the session from a
    # holder that teardown empties, so only the small function stays cached.
    session_holder = [test_db]

    def override_get_db():
        yield session_holder[0]

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()
    session_holder.clear()
    try:
        from netmapper.auth import reset_api_rate_limiter, reset_login_rate_limiter

        reset_login_rate_limiter()
        reset_api_rate_limiter()
    except Exception:  # noqa: BLE001
        pass


# ============================================
# Auth / RBAC Fixtures (T4)
# ============================================
#
# The mutating endpoints are protected after T4 (RBAC rollout). These
# fixtures mint a user directly in the test DB and hand back a ready-to-use
# Authorization header so existing tests can authenticate with one extra
# kwarg. GET/read tests stay unauthenticated and unchanged.


def _create_user(db, username, password, role):
    """Insert a User with a bcrypt-hashed password into the test DB."""
    from netmapper.database import User
    from netmapper.security import hash_password

    user = User(
        username=username,
        hashed_password=hash_password(password),
        role=role,
        is_superuser=(role == "admin"),
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@pytest.fixture
def admin_user(test_db):
    """A persisted admin user (role='admin', is_superuser=True)."""
    return _create_user(test_db, "test-admin", "admin-pw", "admin")


@pytest.fixture
def viewer_user(test_db):
    """A persisted non-admin user (role='viewer') for 403 negative tests."""
    return _create_user(test_db, "test-viewer", "viewer-pw", "viewer")


def _token_for(client, username, password):
    resp = client.post("/auth/login", data={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


@pytest.fixture
def admin_token(client, admin_user):
    """A valid bearer token string for the admin user."""
    return _token_for(client, "test-admin", "admin-pw")


@pytest.fixture
def auth_headers(admin_token):
    """Authorization header dict for an admin user.

    Pass to any protected request, e.g.
    ``client.post("/switches", json=..., headers=auth_headers)``.
    """
    return {"Authorization": f"Bearer {admin_token}"}


@pytest.fixture
def admin_session_headers(client, admin_user, monkeypatch):
    """A cookie session for the admin user: CSRF header dict to send.

    Turns off the Secure cookie flag so the TestClient keeps and sends the
    session cookies over http://testserver. Use it for routes that need a
    cookie session, such as ``/admin/api-tokens``; the cookies live in the
    client's cookie jar, so do not clear it.
    """
    monkeypatch.setenv("NETMAPPER_COOKIE_SECURE", "false")
    resp = client.post(
        "/auth/login", data={"username": "test-admin", "password": "admin-pw"}
    )
    assert resp.status_code == 200, resp.text
    return {"X-CSRF-Token": client.cookies.get("csrf_token", "")}


@pytest.fixture
def viewer_headers(client, viewer_user):
    """Authorization header dict for a NON-admin user (403 on admin routes)."""
    token = _token_for(client, "test-viewer", "viewer-pw")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def operator_user(test_db):
    """A persisted operator user (role='operator') for permission gate tests.

    The operator role relies on the legacy OPERATOR_PERMISSIONS static fallback in
    ``auth.user_has_permission`` when no DB-backed role record exists.  That fallback
    grants: devices:read/write, switches:read/write, scan:trigger, alerts:read,
    alerts:acknowledge, alert_rules:read, notifications:read, schedules:read, ai:query.
    It does NOT include: notifications:manage, schedules:manage, alert_rules:write.
    """
    return _create_user(test_db, "test-operator", "operator-pw", "operator")


@pytest.fixture
def operator_headers(client, operator_user):
    """Authorization header dict for an operator user (permission gate tests)."""
    token = _token_for(client, "test-operator", "operator-pw")
    return {"Authorization": f"Bearer {token}"}


# ============================================
# Mock Data Fixtures
# ============================================


@pytest.fixture
def sample_mac_table_output():
    """
    Sample MAC address table output from HPE Comware
    """
    return """
MAC Address      VLAN ID   State          Port/Nickname        Aging
0011-2233-4455   1         Learned        GE1/0/1              Y
0011-2233-4466   1         Learned        GE1/0/2              Y
aabb-ccdd-eeff   10        Learned        GE1/0/3              Y
1122-3344-5566   1         Learned        GE1/0/1              Y
"""


@pytest.fixture
def sample_arp_table_output():
    """
    Sample ARP table output from HPE Comware
    """
    return """
IP Address      MAC Address     VLAN ID  Interface          Aging
192.168.1.10    0011-2233-4455  1        Vlan-interface1    20
192.168.1.20    0011-2233-4466  1        Vlan-interface1    15
192.168.1.30    aabb-ccdd-eeff  10       Vlan-interface10   10
"""


@pytest.fixture
def sample_switch_data():
    """
    Sample switch configuration for testing.

    ``device_type`` is included so POST /switches does not attempt SSH
    auto-detection (B3) during API tests that use this fixture.
    """
    return {
        "name": "Test Switch",
        "ip_address": "192.168.1.1",
        "username": "admin",
        "password": "testpass",
        "device_type": "hp_comware",
        "port": 22,
    }


@pytest.fixture
def sample_device_data():
    """
    Sample device data for testing
    """
    return {
        "mac_address": "00:11:22:33:44:55",
        "ip_address": "192.168.1.100",
        "vendor": "Cisco Systems",
        "port": "GE1/0/1",
        "vlan": "1",
    }


# ============================================
# Mock Network Device Fixtures
# ============================================


@pytest.fixture
def mock_ssh_connection(mocker):
    """
    Mock SSH connection to prevent actual network calls

    Returns a mock ConnectHandler that can be configured for different scenarios.
    """
    mock_conn = mocker.MagicMock()
    mock_conn.send_command_timing = mocker.MagicMock()
    mock_conn.disconnect = mocker.MagicMock()

    return mock_conn


@pytest.fixture
def mock_successful_scanner(mocker, sample_mac_table_output, sample_arp_table_output):
    """
    Mock a successful scanner that returns sample data
    """

    def create_mock_scanner(host, username, password, port=22):
        scanner = mocker.MagicMock()
        scanner.connect = mocker.MagicMock(return_value=True)
        scanner.disconnect = mocker.MagicMock()
        scanner.get_mac_address_table = mocker.MagicMock(
            return_value=[
                {
                    "mac_address": "00:11:22:33:44:55",
                    "vlan": "1",
                    "port": "GE1/0/1",
                    "ip_address": None,
                },
                {
                    "mac_address": "00:11:22:33:44:66",
                    "vlan": "1",
                    "port": "GE1/0/2",
                    "ip_address": None,
                },
            ]
        )
        scanner.get_arp_table = mocker.MagicMock(
            return_value=[
                {"ip_address": "192.168.1.10", "mac_address": "00:11:22:33:44:55"}
            ]
        )
        scanner.scan = mocker.MagicMock(
            return_value=[
                {
                    "mac_address": "00:11:22:33:44:55",
                    "vlan": "1",
                    "port": "GE1/0/1",
                    "ip_address": "192.168.1.10",
                },
                {
                    "mac_address": "00:11:22:33:44:66",
                    "vlan": "1",
                    "port": "GE1/0/2",
                    "ip_address": None,
                },
            ]
        )
        return scanner

    return create_mock_scanner


# ============================================
# Alerting Fixtures
# ============================================


@pytest.fixture
def sample_device(test_db):
    """A persisted Device row for alert-linking tests"""
    from netmapper.database import Device

    device = Device(
        mac_address="00:11:22:33:44:55",
        ip_address="192.168.1.100",
        vendor="HP",
        port="GE1/0/1",
        vlan="1",
    )
    test_db.add(device)
    test_db.commit()
    test_db.refresh(device)
    return device


@pytest.fixture
def sample_notification_channel(test_db):
    """A persisted email NotificationChannel named 'Email Admin'"""
    from netmapper.database import NotificationChannel

    channel = NotificationChannel(
        name="Email Admin",
        type="email",
        is_active=True,
        config={
            "to": "admin@example.com",
            "from": "netmapper@example.com",
            "smtp_host": "smtp.example.com",
            "smtp_port": 587,
        },
    )
    test_db.add(channel)
    test_db.commit()
    test_db.refresh(channel)
    return channel


@pytest.fixture
def sample_alert_rule(test_db, sample_notification_channel):
    """A persisted AlertRule named 'New Device Alert'"""
    from netmapper.database import AlertRule

    rule = AlertRule(
        name="New Device Alert",
        description="Alert when new device detected",
        alert_type="new_device",
        severity="info",
        is_active=True,
        notification_channel_ids=[sample_notification_channel.id],
    )
    test_db.add(rule)
    test_db.commit()
    test_db.refresh(rule)
    return rule


@pytest.fixture
def sample_alert(test_db, sample_alert_rule):
    """A persisted unacknowledged Alert titled 'New Device Detected'"""
    from netmapper.database import Alert

    alert = Alert(
        alert_rule_id=sample_alert_rule.id,
        alert_type="new_device",
        severity="info",
        title="New Device Detected",
        message="A new device was found on the network",
        is_acknowledged=False,
    )
    test_db.add(alert)
    test_db.commit()
    test_db.refresh(alert)
    return alert


@pytest.fixture
def email_config():
    """Email channel config for NotificationService tests"""
    return {
        "to": "admin@example.com",
        "from": "netmapper@example.com",
        "smtp_host": "smtp.example.com",
        "smtp_port": 587,
        "username": "netmapper",
        "password": "secret",
        "use_tls": True,
    }


@pytest.fixture
def webhook_config():
    """Generic webhook channel config"""
    return {"url": "https://example.com/webhook", "method": "POST"}


@pytest.fixture
def slack_config():
    """Slack incoming-webhook channel config"""
    return {"webhook_url": "https://hooks.slack.com/services/T00/B00/XXX"}


@pytest.fixture
def teams_config():
    """Microsoft Teams incoming-webhook channel config"""
    return {"webhook_url": "https://outlook.office.com/webhook/test-channel"}
