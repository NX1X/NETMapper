"""
Database setup and models for NETMapper.

Engine selection is driven by the ``DATABASE_URL`` env var (so prod can point
at Postgres while the pytest suite and the documented single-container
evaluation mode keep using SQLite). Dialect is detected from the URL: SQLite
gets ``check_same_thread=False`` plus WAL pragmas; Postgres (and any other
non-SQLite engine) gets a plain QueuePool with no SQLite-only ``connect_args``
mangling.

Schema authority:

* Production / Postgres: **Alembic** (see ``backend/alembic/``). Application
  code MUST NOT call ``Base.metadata.create_all`` on a production engine -
  the Compose entrypoint runs ``alembic upgrade head`` instead.
* SQLite test suite: ``conftest.py`` builds its own in-memory engine and
  calls ``Base.metadata.create_all`` on it. The
  ``create_all_for_sqlite_tests()`` helper below is the one supported way for
  test/dev SQLite code to recreate the schema without Alembic; it refuses to
  run against a non-SQLite engine to keep prod safe.
"""

import os
import logging
from datetime import datetime, timezone
from contextlib import contextmanager
from typing import Any, Optional
from fastapi import HTTPException
from fastapi.exceptions import RequestValidationError
from sqlalchemy import (
    create_engine,
    Float,
    Integer,
    BigInteger,
    LargeBinary,
    String,
    DateTime,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Text,
    JSON,
    UniqueConstraint,
    event,
    text,
    TypeDecorator,
)
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    mapped_column,
    relationship,
    sessionmaker,
)
from sqlalchemy.exc import OperationalError, IntegrityError
from sqlalchemy.pool import QueuePool, StaticPool

from netmapper.exceptions import (
    DatabaseConnectionError,
    DatabaseOperationError,
    DuplicateEntryError,
)
from netmapper.retry_utils import retry_database_operation
from netmapper.crypto import encrypt as _encrypt, decrypt as _decrypt, EncryptedJSON

logger = logging.getLogger(__name__)

# Database URL. Defaults to the legacy SQLite file so the existing dev /
# single-container evaluation path is unchanged when DATABASE_URL is unset.
# Production Compose (T9/T12) sets this to a postgresql+psycopg://... URL.
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./netmapper.db")

# ---------------------------------------------------------------------------
# SQLite in-memory guard (test-only bypass)
#
# In-memory SQLite (":memory:") is supported ONLY in the pytest fast-path.
# Production and the single-container evaluation mode use either Postgres or
# an on-disk SQLite file - never ":memory:".
#
# To activate the SQLite fast-path in tests, conftest.py sets:
#   os.environ["NETMAPPER_ALLOW_SQLITE"] = "true"   <- BEFORE importing database
#   os.environ["DATABASE_URL"] = "sqlite:///:memory:"
#
# Without NETMAPPER_ALLOW_SQLITE=true, using ":memory:" raises here so a
# misconfigured CI environment fails loudly rather than silently skipping rows.
#
# The on-disk sqlite:///./netmapper.db default (eval mode) is NOT gated because
# it is a documented deployment path, not an accidental test leak.
# ---------------------------------------------------------------------------
if ":memory:" in DATABASE_URL and os.getenv("NETMAPPER_ALLOW_SQLITE") != "true":
    raise RuntimeError(
        "Refusing to start with an in-memory SQLite database unless "
        "NETMAPPER_ALLOW_SQLITE=true is set.  This guard prevents accidental "
        "use of `:memory:` outside the test suite.  "
        "Set NETMAPPER_ALLOW_SQLITE=true (conftest.py does this automatically "
        "when NETMAPPER_TEST_DB=sqlite) or use a file-based sqlite:// URL "
        "for the single-container eval mode."
    )

# Database configuration
DB_POOL_SIZE = int(os.getenv("DB_POOL_SIZE", "5"))
DB_MAX_OVERFLOW = int(os.getenv("DB_MAX_OVERFLOW", "10"))
DB_POOL_TIMEOUT = int(os.getenv("DB_POOL_TIMEOUT", "30"))
DB_POOL_RECYCLE = int(os.getenv("DB_POOL_RECYCLE", "3600"))  # 1 hour


def _is_sqlite_url(url: str) -> bool:
    """Dialect detection from the URL prefix.

    SQLAlchemy URLs are ``<dialect>[+driver]://...`` so a startswith("sqlite")
    check is enough and avoids importing the URL parser at module import time.
    """
    return url.startswith("sqlite:") or url.startswith("sqlite+")


# Create engine with connection pooling, branched on dialect.
if _is_sqlite_url(DATABASE_URL):
    # SQLite-specific configuration.
    # Use StaticPool for in-memory databases (a single shared connection so
    # the schema persists across sessions), QueuePool for file-based.
    #
    # NOTE: StaticPool does NOT accept pool_size / max_overflow / pool_timeout /
    # pool_recycle (those are QueuePool-only).  Pass them only for file-based
    # SQLite where QueuePool is used.
    if ":memory:" in DATABASE_URL:
        engine = create_engine(
            DATABASE_URL,
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
            echo=False,
        )
    else:
        engine = create_engine(
            DATABASE_URL,
            connect_args={
                "check_same_thread": False,
                "timeout": 30,  # SQLite busy timeout
            },
            poolclass=QueuePool,
            pool_size=DB_POOL_SIZE,
            max_overflow=DB_MAX_OVERFLOW,
            pool_timeout=DB_POOL_TIMEOUT,
            pool_recycle=DB_POOL_RECYCLE,
            pool_pre_ping=True,
            echo=False,
        )

    # Enable WAL mode for better concurrency with SQLite, and enforce
    # foreign keys so SQLite evaluation mode matches Postgres: SQLite
    # ignores FOREIGN KEY constraints and ON DELETE actions unless
    # PRAGMA foreign_keys=ON is set on each connection.
    @event.listens_for(engine, "connect")
    def set_sqlite_pragma(dbapi_conn, connection_record):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=30000")  # 30 seconds
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

else:
    # PostgreSQL (or any other non-SQLite engine).
    # No connect_args here: ``check_same_thread`` is a SQLite-only DBAPI flag
    # and passing it to psycopg/asyncpg/etc. raises TypeError. Pool tuning
    # still applies. Schema is managed by Alembic - we deliberately do NOT
    # run ``Base.metadata.create_all`` on this engine at import or startup.
    #
    # For PostgreSQL the session time zone is pinned to UTC through the libpq
    # ``options`` startup parameter: the code writes aware UTC datetimes into
    # zoneless columns, and the server would otherwise convert them to its
    # own local zone before storing.
    #
    # The same startup parameter sets three server-side timeouts for the
    # runtime connections, so a runaway query, a lock pile-up or a leaked
    # transaction cannot hold the database forever. Values are milliseconds;
    # 0 turns one off. The migrations do not use this engine (alembic builds
    # its own), so a long migration is not cut off.
    #   statement_timeout                    DB_STATEMENT_TIMEOUT_MS, 60 s
    #   lock_timeout                         DB_LOCK_TIMEOUT_MS, 30 s
    #   idle_in_transaction_session_timeout  DB_IDLE_IN_TX_TIMEOUT_MS, 10 min.
    #     Generous on purpose: a scan keeps a transaction open while it talks
    #     to one switch over SSH, between its per-switch commits.
    def _pg_timeout_ms(name: str, default: int) -> int:
        # Unset or empty (Compose passes "" for an unset .env key): default.
        value = int(os.getenv(name) or default)
        if value < 0:
            raise ValueError(f"{name} must be 0 or more (milliseconds)")
        return value

    _pg_options = " ".join(
        [
            "-c timezone=UTC",
            f"-c statement_timeout={_pg_timeout_ms('DB_STATEMENT_TIMEOUT_MS', 60_000)}",
            f"-c lock_timeout={_pg_timeout_ms('DB_LOCK_TIMEOUT_MS', 30_000)}",
            "-c idle_in_transaction_session_timeout="
            f"{_pg_timeout_ms('DB_IDLE_IN_TX_TIMEOUT_MS', 600_000)}",
        ]
    )
    _pg_connect_args = (
        {"options": _pg_options} if DATABASE_URL.startswith("postgresql") else {}
    )
    engine = create_engine(
        DATABASE_URL,
        connect_args=_pg_connect_args,
        poolclass=QueuePool,
        pool_size=DB_POOL_SIZE,
        max_overflow=DB_MAX_OVERFLOW,
        pool_timeout=DB_POOL_TIMEOUT,
        pool_recycle=DB_POOL_RECYCLE,
        pool_pre_ping=True,
        echo=False,
    )

# Session factory
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


# Base class for models
class Base(DeclarativeBase):
    pass


# ============================================
# Custom Column Types
# ============================================


class EncryptedString(TypeDecorator):
    """Transparently Fernet-encrypts a string column at rest.

    Stored as ciphertext (Text); the Python value is always plaintext, so
    application code and queries-by-other-columns are unchanged. Legacy
    plaintext rows are read back unchanged (see crypto.decrypt) and become
    encrypted on their next write.
    """

    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        return _encrypt(value)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        return _decrypt(value)


# ============================================
# Database Models
# ============================================


# ============================================
# Advanced RBAC: Role + RolePermission
# ============================================


class Role(Base):
    """Custom role definition for the Advanced RBAC system.

    ``is_system`` is True for the three built-in roles (admin / operator /
    viewer) seeded by migration 0031. System roles cannot be deleted and their
    permission sets cannot be modified; description/name are still editable for
    localisation.

    ``permissions`` is populated via the ``RolePermission`` association table.
    Application code reads ``role.permission_keys`` (a list[str]) to check
    membership without extra queries when the role is loaded with joined load.
    """

    __tablename__ = "roles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(
        String(64), nullable=False, unique=True, index=True
    )
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_system: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    permission_rows: Mapped[list["RolePermission"]] = relationship(
        "RolePermission",
        back_populates="role",
        cascade="all, delete-orphan",
        lazy="joined",
    )

    @property
    def permission_keys(self) -> list[str]:
        return [rp.permission_key for rp in self.permission_rows]

    def __repr__(self) -> str:
        return f"<Role {self.name!r} system={self.is_system}>"


class RolePermission(Base):
    """Join table: which permission keys are granted to a role.

    ``permission_key`` is a plain string matching one of the keys defined in
    ``permissions.PERMISSIONS``. Not a FK - the catalog is code, not a DB
    table, so keeping it as a string avoids an unnecessary catalog table and
    the migration complexity of maintaining it.
    """

    __tablename__ = "role_permissions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    role_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("roles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    permission_key: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    role: Mapped["Role"] = relationship("Role", back_populates="permission_rows")

    __table_args__ = (
        # One permission key per role.
        Index(
            "ix_role_permissions_role_perm", "role_id", "permission_key", unique=True
        ),
    )

    def __repr__(self) -> str:
        return f"<RolePermission role_id={self.role_id} key={self.permission_key!r}>"


class User(Base):
    """Application user for authentication / RBAC.

    `hashed_password` stores a bcrypt hash produced by ``security.hash_password``
    (never plaintext). ``role`` is the legacy coarse role string ("admin",
    "viewer", ...) kept for backwards compatibility - the JWT issuer and most
    of the codebase reads it as a plain string.

    ``role_id`` (FK -> roles.id) and the ``role_obj`` relationship serve
    the Advanced RBAC permission checks. ``role`` stays as the string
    column; new code uses ``user.role_obj.permission_keys`` for fine-grained
    checks. ``role_id`` is nullable initially so the migration can backfill
    it before flipping NOT NULL.

    ``is_superuser`` mirrors role == "admin" for boolean checks.
    """

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(
        String, nullable=False, unique=True, index=True
    )
    # Optional email address for display in the admin console.
    email: Mapped[Optional[str]] = mapped_column(String, nullable=True, default=None)
    # Profile fields (migration 0044). All nullable strings,
    # editable by the user (self-service) or by an admin via the admin
    # console. `avatar_url` is a URL to an image the user picked, not
    # a stored blob; NETMapper does not host avatars.
    first_name: Mapped[Optional[str]] = mapped_column(
        String(64), nullable=True, default=None
    )
    last_name: Mapped[Optional[str]] = mapped_column(
        String(64), nullable=True, default=None
    )
    avatar_url: Mapped[Optional[str]] = mapped_column(
        String(1024), nullable=True, default=None
    )
    job_title: Mapped[Optional[str]] = mapped_column(
        String(128), nullable=True, default=None
    )
    phone: Mapped[Optional[str]] = mapped_column(
        String(32), nullable=True, default=None
    )
    # Extended profile columns (migration 0046). All nullable except
    # failed_login_count (default 0). Timezone is an IANA name (e.g.
    # "Europe/London"), locale is BCP-47 (e.g. "en-US", "en-GB"), theme
    # is one of "light" / "dark" / "system".
    department: Mapped[Optional[str]] = mapped_column(
        String(128), nullable=True, default=None
    )
    team: Mapped[Optional[str]] = mapped_column(
        String(128), nullable=True, default=None
    )
    location: Mapped[Optional[str]] = mapped_column(
        String(128), nullable=True, default=None
    )
    employee_id: Mapped[Optional[str]] = mapped_column(
        String(64), nullable=True, default=None
    )
    timezone: Mapped[Optional[str]] = mapped_column(
        String(64), nullable=True, default=None
    )
    locale: Mapped[Optional[str]] = mapped_column(
        String(16), nullable=True, default=None
    )
    theme: Mapped[Optional[str]] = mapped_column(
        String(16), nullable=True, default=None
    )
    # Security metadata - columns only; the login handler does not
    # enforce a lockout from them yet.
    failed_login_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    locked_until: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True, default=None
    )
    hashed_password: Mapped[str] = mapped_column(String, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    role: Mapped[str] = mapped_column(String, nullable=False, default="admin")
    # FK to the roles table. Nullable to allow the migration
    # backfill step; application code should always set this on new users.
    role_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("roles.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    role_obj: Mapped[Optional["Role"]] = relationship(
        "Role", foreign_keys=[role_id], lazy="joined"
    )
    is_superuser: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )
    # Stamped on every successful login by the auth router.
    last_login_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True, default=None
    )
    # When True, the user MUST POST /auth/change-password before any
    # non-/auth/* endpoint will work. Set to True by create_admin.py for
    # newly-bootstrapped admins (unless --no-must-change is passed). Server
    # default is False so existing rows from before this column keep working.
    must_change_password: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"), nullable=False
    )

    # Service user (migration 0058). A service user cannot sign in to the
    # web app by any path (password, TOTP, password reset); it exists only
    # to own API tokens, so a token gets this user's role instead of an
    # admin's. Its ``hashed_password`` is a hash of a random value that is
    # never shown, so no password is known. Created by
    # POST /admin/service-users; never an admin.
    is_service_account: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"), nullable=False
    )

    # 2FA TOTP (migration 0024) ---------------------------------------------
    # ``totp_secret_encrypted`` stores the base32 TOTP secret encrypted at
    # rest via Fernet (same EncryptedString TypeDecorator as switch passwords).
    # It is written by POST /me/2fa/setup and consumed by POST /me/2fa/verify
    # + the login challenge. NULL when 2FA has not been set up.
    totp_secret_encrypted: Mapped[Optional[str]] = mapped_column(
        EncryptedString, nullable=True, default=None
    )

    # ``totp_enabled`` is False until POST /me/2fa/verify succeeds (the user
    # proves they can produce a correct code). The setup step writes the
    # secret but does NOT flip this flag - two-step to avoid lockout.
    totp_enabled: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"), nullable=False
    )

    # ``totp_verified_at`` is stamped when the user successfully completes
    # their first TOTP challenge after setup. NULL until that moment.
    totp_verified_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True, default=None
    )

    # ``backup_codes_json`` holds a JSON-encoded list of bcrypt-hashed
    # one-time backup codes. One entry is removed each time a code is
    # consumed. NULL when no backup codes exist (2FA not set up, or
    # regenerated + used up).
    backup_codes_json: Mapped[Optional[str]] = mapped_column(
        Text, nullable=True, default=None
    )

    # Pending 2FA enrolment (migration 0051). POST /me/2fa/setup writes the
    # new secret and backup-code hashes here; POST /me/2fa/verify moves them
    # to the active columns above only when the code is correct. Until then
    # the active 2FA state stays unchanged.
    totp_pending_secret_encrypted: Mapped[Optional[str]] = mapped_column(
        EncryptedString, nullable=True, default=None
    )
    totp_pending_backup_codes_json: Mapped[Optional[str]] = mapped_column(
        Text, nullable=True, default=None
    )

    # Session cut-off (migration 0051). A JWT whose ``iat`` is before this
    # instant is rejected by ``auth.get_current_user``. Set on password
    # change, password reset, role change, deactivation and 2FA changes.
    # NULL means no cut-off (rows from before this default).
    #
    # Every new row gets the insert time (naive UTC), on every create path
    # (bootstrap, admin create, the create_admin CLI). So a token minted for
    # a deleted user does not work for a new user with the same name.
    # ``created_at`` is not used for this: it is written tz-aware into a
    # naive column, so on Postgres its value depends on the session time
    # zone.
    tokens_valid_after: Mapped[Optional[datetime]] = mapped_column(
        DateTime,
        nullable=True,
        default=lambda: datetime.now(timezone.utc).replace(tzinfo=None),
    )

    # Welcome-seen flag. Flipped to True the first time the
    # user dismisses the onboarding / welcome modal in the frontend.
    # The backend exposes GET /me/welcome-status (read) and POST
    # /me/welcome-seen (write). Server default is False so pre-existing
    # users in pre-0025 deployments keep the expected "unseen" state on
    # upgrade.
    welcome_seen: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"), nullable=False
    )

    # Per-user opt-in telemetry flags (migration 0028).
    # telemetry_anon_stats_enabled - user consents to anonymous aggregate stats.
    # telemetry_crash_reporting_enabled - user consents to Sentry crash reports.
    # Both default False so existing users keep the "opted out" state on upgrade.
    telemetry_anon_stats_enabled: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"), nullable=False
    )
    telemetry_crash_reporting_enabled: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"), nullable=False
    )

    def __repr__(self):
        return f"<User {self.username} ({self.role})>"


class UserTotpAttempt(Base):
    """Per-user TOTP verification attempt log.

    Written by the TOTP login challenge endpoint for every failed attempt.
    The rate-limiter queries this table to refuse more than 5 failed attempts
    inside a 5-minute window per user (brute-force protection for 6-digit codes,
    which have only 10^6 possible values).

    Successful logins also write a row (success=True) so the timeline is
    complete for forensic / anomaly detection purposes.

    FK uses ON DELETE CASCADE so the attempt history is reaped automatically
    when the user account is deleted - it has no standalone meaning.

    Engine portability: plain table, plain indexes on both SQLite and Postgres.
    The two-column composite index serves the "count failures for user X in the
    last 5 minutes" query efficiently.
    """

    __tablename__ = "user_totp_attempts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    success: Mapped[bool] = mapped_column(Boolean, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True
    )

    __table_args__ = (
        # "count recent failures for user X" - serves the 5-per-5min gate.
        Index(
            "ix_user_totp_attempts_user_created",
            "user_id",
            "created_at",
        ),
    )

    def __repr__(self) -> str:
        return (
            f"<UserTotpAttempt user_id={self.user_id} "
            f"success={self.success} at={self.created_at}>"
        )


class RevokedToken(Base):
    """Server-side JWT revocation list.

    One row per token whose ``jti`` claim is no longer trusted. The check
    in ``auth.get_current_user`` looks up the incoming token's ``jti``
    against this table and returns 401 on a hit. Rows whose ``expires_at``
    has passed can be reaped opportunistically - they are functionally
    inert (the token would fail PyJWT's exp check before reaching the
    revocation lookup) and only cost storage.

    Columns:
      * ``jti`` - opaque ID minted by ``security.create_access_token`` per
        token. Unique + indexed for O(log n) lookup.
      * ``expires_at`` - copied from the token's ``exp`` claim at
        revocation time so a sweeper can prune entries that can no
        longer be presented.
      * ``revoked_at`` - server clock at the moment ``/auth/logout`` ran.
        Forensic; not used by the revocation check.
      * ``actor_username`` - whose token was revoked, for the audit
        trail. NULLable because an admin endpoint that revokes another
        user's token may pass the target user's username, while a
        self-logout passes the caller's.
      * ``reason`` - free-form short string (``logout``, ``compromise``,
        ``rotation``). Helps reading the audit_log.
    """

    __tablename__ = "revoked_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    jti: Mapped[str] = mapped_column(String, nullable=False, unique=True, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    revoked_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True
    )
    actor_username: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    reason: Mapped[Optional[str]] = mapped_column(String, nullable=True)

    def __repr__(self):
        return f"<RevokedToken jti={self.jti[:8]}... actor={self.actor_username!r}>"


class Switch(Base):
    """Network switch to scan"""

    __tablename__ = "switches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String, nullable=False)
    ip_address: Mapped[str] = mapped_column(String, nullable=False, unique=True)
    username: Mapped[str] = mapped_column(String, nullable=False)
    password: Mapped[str] = mapped_column(
        EncryptedString, nullable=False
    )  # Fernet-encrypted at rest; see crypto.py and EncryptedString
    port: Mapped[Optional[int]] = mapped_column(Integer, default=22)
    device_type: Mapped[Optional[str]] = mapped_column(
        String, default="hp_comware"
    )  # Netmiko device type
    is_active: Mapped[Optional[bool]] = mapped_column(Boolean, default=True)
    last_scan: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc)
    )

    # Status columns (migration 0047). Derived state
    # visible in the SPA as a coloured chip. See scanner integration
    # in main.py::_run_scan_inner for the write path.
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="unknown",
        server_default="unknown",
    )
    last_scan_status: Mapped[Optional[str]] = mapped_column(
        String(16), nullable=True, default=None
    )
    last_scan_error: Mapped[Optional[str]] = mapped_column(
        Text, nullable=True, default=None
    )
    # Machine-readable reason for the last failure (migration 0059), for
    # example ``ssh_host_key_changed``. NULL when the last scan succeeded or
    # the failure has no code. See ssh_host_keys.py for the codes.
    last_scan_error_code: Mapped[Optional[str]] = mapped_column(
        String(64), nullable=True, default=None
    )

    # Device information
    hostname: Mapped[Optional[str]] = mapped_column(
        String, nullable=True
    )  # Discovered hostname
    model: Mapped[Optional[str]] = mapped_column(String, nullable=True)  # Device model
    version: Mapped[Optional[str]] = mapped_column(
        String, nullable=True
    )  # Software/firmware version
    # Raw SNMP sysDescr (migration 0063), kept next to the model / version
    # parsed from it. NULL for SSH-scanned switches.
    sys_descr: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Retirement flag. When set, the switch is excluded from active
    # counts on /stats/summary but remains visible at /admin/retired-assets.
    # Managed by POST /switches/{id}/retire and POST /switches/{id}/unretire.
    retired_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True, default=None
    )

    # Credential rotation tracking (migration 0041).
    # Set to UTC now by POST /switches/{id}/mark-rotated (or the bulk variant).
    # NULL means the operator has never confirmed a rotation. Surfaced in
    # SwitchResponse so the frontend can display a "> 90 days ago" warning chip.
    credentials_rotated_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True, default=None
    )

    # SSH key auth (experimental).
    # "password" = use Switch.password (default); "ssh_key" = use ssh_key_private.
    # Validation: auth_method='ssh_key' requires ssh_key_private; 'password' requires password.
    # Neither ssh_key_private nor ssh_key_passphrase is returned in GET responses;
    # SwitchResponse exposes has_ssh_key: bool instead.
    auth_method: Mapped[str] = mapped_column(
        String,
        nullable=False,
        default="password",
        server_default="password",
    )
    ssh_key_private: Mapped[Optional[str]] = mapped_column(
        EncryptedString, nullable=True
    )  # PEM-formatted private key, Fernet-encrypted at rest
    ssh_key_passphrase: Mapped[Optional[str]] = mapped_column(
        EncryptedString, nullable=True
    )  # Optional key passphrase, Fernet-encrypted at rest

    # SSH profile (migrations 0062 and 0064): "default" (follow the global
    # setting ssh_profile_default), "strict", "compat", "legacy" or
    # "telnet". See netmapper/ssh_profiles.py for what each one allows.
    ssh_profile: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="default",
        server_default="default",
    )

    # Relationships
    devices: Mapped[list["Device"]] = relationship("Device", back_populates="switch")
    # delete-orphan, matching ports and probe_history above. Without it the
    # ORM tried to orphan the children first with
    # `UPDATE neighbors SET switch_id = NULL`, and switch_id is NOT NULL, so
    # deleting a switch that had ever reported an LLDP neighbour failed with
    # a 500.
    #
    # Deliberately NOT passive_deletes=True even though the FK carries
    # ON DELETE CASCADE (migration 0011): SQLite does not enforce foreign keys
    # unless PRAGMA foreign_keys=ON is set per connection, so leaving the
    # cascade to the database orphans rows on SQLite while working on
    # Postgres. Letting the ORM delete them behaves the same on both.
    neighbors: Mapped[list["Neighbor"]] = relationship(
        "Neighbor",
        back_populates="switch",
        cascade="all, delete-orphan",
    )
    ports: Mapped[list["SwitchPort"]] = relationship(
        "SwitchPort", back_populates="switch", cascade="all, delete-orphan"
    )
    probe_history: Mapped[list["ProbeHistory"]] = relationship(
        "ProbeHistory",
        back_populates="switch",
        cascade="all, delete-orphan",
    )

    def __repr__(self):
        return f"<Switch {self.name} ({self.ip_address})>"


class ProbeHistory(Base):
    """One row per reachability-probe attempt.

    Populated by ``reachability_probe.run_probe_cycle`` on the
    APScheduler tick. Rows older than
    ``NETMAPPER_PROBE_RETENTION_HOURS`` (default 24) are pruned by the
    same cycle so the table is bounded.
    """

    __tablename__ = "probe_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    switch_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("switches.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    probed_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    method: Mapped[str] = mapped_column(String(16), nullable=False)  # "tcp" | "icmp"
    ok: Mapped[bool] = mapped_column(Boolean, nullable=False)
    latency_ms: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    error: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    switch: Mapped["Switch"] = relationship("Switch", back_populates="probe_history")

    def __repr__(self) -> str:
        return (
            f"<ProbeHistory switch_id={self.switch_id} "
            f"ok={self.ok} latency_ms={self.latency_ms}>"
        )


class Device(Base):
    """Network device discovered from switches"""

    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    mac_address: Mapped[str] = mapped_column(
        String, nullable=False, unique=True, index=True
    )
    ip_address: Mapped[Optional[str]] = mapped_column(String, nullable=True, index=True)

    # Enhanced device identification
    vendor: Mapped[Optional[str]] = mapped_column(
        String, nullable=True, index=True
    )  # Derived from MAC OUI (e.g., "Dell Inc.")
    hostname: Mapped[Optional[str]] = mapped_column(
        String, nullable=True, index=True
    )  # Reverse DNS lookup (e.g., "JOHN-PC")

    # Fields for advanced detection
    device_type: Mapped[Optional[str]] = mapped_column(
        String, nullable=True
    )  # "Desktop", "Printer", "Phone", "Server", etc.
    os_type: Mapped[Optional[str]] = mapped_column(
        String, nullable=True
    )  # "Windows", "Linux", "macOS", "iOS", etc.
    os_version: Mapped[Optional[str]] = mapped_column(
        String, nullable=True
    )  # "Windows 10 22H2", "Ubuntu 22.04", etc.
    model: Mapped[Optional[str]] = mapped_column(
        String, nullable=True
    )  # "Dell Optiplex 7080", "HP LaserJet Pro 400", etc.

    # Network information
    port: Mapped[Optional[str]] = mapped_column(String, nullable=True)  # Switch port
    vlan: Mapped[Optional[str]] = mapped_column(String, nullable=True)

    # OS / device-vendor classification (added by migration 0015).
    # os_family is one of: windows, linux, macos, ios, android, embedded, unknown (nullable).
    os_family: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    # os_label is a human-readable type string e.g. "Dell workstation", "Xerox printer".
    os_label: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    # vendor_label is the OUI-derived manufacturer string.
    vendor_label: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    # classified_at is the UTC timestamp of the last classification run.
    classified_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    # Retirement flag. When set, the device is excluded from active
    # counts on /stats/summary but remains visible at /admin/retired-assets.
    # Managed by POST /devices/{id}/retire and POST /devices/{id}/unretire.
    retired_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True, default=None
    )

    # Timestamps
    first_seen: Mapped[Optional[datetime]] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc)
    )
    last_seen: Mapped[Optional[datetime]] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc)
    )
    is_active: Mapped[Optional[bool]] = mapped_column(Boolean, default=True)

    # Switch port details
    # NOTE: hostname is defined once above (indexed); the former
    # duplicate column definition here caused Base.metadata.create_all() to fail.
    #
    # FK uses ON DELETE SET NULL (migration 0011) so removing a switch from
    # NETMapper management doesn't delete the devices it learned about - the
    # devices still exist in the world; we just lose the "which switch saw it
    # last" pointer. Without this, DELETE /switches/{id} failed with a
    # ForeignKeyViolation whenever the switch had ever scanned anything.
    switch_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("switches.id", ondelete="SET NULL"), nullable=True
    )  # Which switch discovered this
    port_status: Mapped[Optional[str]] = mapped_column(
        String, nullable=True
    )  # Port status: up, down, admin-down
    port_speed: Mapped[Optional[str]] = mapped_column(
        String, nullable=True
    )  # Port speed: 10, 100, 1000, 10000 (Mbps)
    port_duplex: Mapped[Optional[str]] = mapped_column(
        String, nullable=True
    )  # Duplex: full, half, auto
    interface_description: Mapped[Optional[str]] = mapped_column(
        String, nullable=True
    )  # Interface description/alias

    # Org-assigned tags (JSON array of strings, e.g. ["bootstrap", "dhcp"]).
    # Populated on first observation from organization_settings.default_device_tags.
    # Subsequent scans do not remove or overwrite existing tags.
    tags_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Smart device categorisation (migration 0040).
    # device_kind is one of: workstation, server, printer, mobile, iot,
    # network-equipment, or NULL when the classifier returned None (unsure)
    # or the device has never been classified.
    # device_kind_classified_at is the UTC timestamp of the last classification
    # run (automatic via classify-all or manual via classify / kind-override).
    device_kind: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    device_kind_classified_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True
    )

    # Relationships
    switch: Mapped[Optional["Switch"]] = relationship(
        "Switch", back_populates="devices"
    )

    def __repr__(self):
        return f"<Device {self.hostname or self.mac_address} ({self.ip_address})>"


class Neighbor(Base):
    """LLDP/CDP neighbor information"""

    __tablename__ = "neighbors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    # FK uses ON DELETE CASCADE (migration 0011) - neighbor rows describe
    # "what this switch saw on the wire via LLDP/CDP". If the parent switch
    # is removed from NETMapper management, the neighbor rows pointing AT
    # that switch carry no useful meaning and should go too. (Compare to
    # Device rows which represent real-world endpoints and survive a switch
    # delete with switch_id=NULL.)
    switch_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("switches.id", ondelete="CASCADE"), nullable=False
    )  # The switch where we discovered this
    local_port: Mapped[str] = mapped_column(
        String, nullable=False
    )  # Local interface/port
    neighbor_device: Mapped[Optional[str]] = mapped_column(
        String, nullable=True
    )  # Neighbor device ID/hostname
    neighbor_port: Mapped[Optional[str]] = mapped_column(
        String, nullable=True
    )  # Neighbor port ID
    neighbor_platform: Mapped[Optional[str]] = mapped_column(
        String, nullable=True
    )  # Neighbor platform/model
    # Software version the neighbour advertises (migration 0063): LLDP-MED
    # inventory software revision, else parsed from the LLDP system
    # description. NULL when the scanner does not see it.
    neighbor_software_version: Mapped[Optional[str]] = mapped_column(
        String, nullable=True
    )
    neighbor_ip: Mapped[Optional[str]] = mapped_column(
        String, nullable=True
    )  # Neighbor IP address
    neighbor_capabilities: Mapped[Optional[str]] = mapped_column(
        String, nullable=True
    )  # Capabilities (Router, Switch, etc.)
    discovered_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc)
    )
    last_seen: Mapped[Optional[datetime]] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc)
    )

    # Relationships
    switch: Mapped["Switch"] = relationship("Switch", back_populates="neighbors")

    def __repr__(self):
        return f"<Neighbor {self.neighbor_device} on {self.local_port}>"


class SwitchPort(Base):
    """Per-interface SNMP poll result cached for GET /switches/{id}/ports.

    Populated by the SNMP scanner after each scan. One row per
    ifIndex per switch; existing rows are upserted (delete-all + insert) so
    the table always reflects the most recent scan snapshot. The table is
    switch-scoped only (no FK to devices) because IF-MIB interfaces are a
    property of the switch, not of any discovered endpoint.

    Engine portability: plain columns; no Postgres-only features. Upsert is
    implemented as DELETE WHERE switch_id=X followed by bulk-insert of fresh
    rows, which is safe on both SQLite and Postgres without needing ON CONFLICT.
    """

    __tablename__ = "switch_ports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    switch_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("switches.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    if_index: Mapped[int] = mapped_column(Integer, nullable=False)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    admin_status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="unknown"
    )
    oper_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unknown"
    )
    speed_mbps: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    duplex: Mapped[Optional[str]] = mapped_column(String(8), nullable=True)
    mac: Mapped[Optional[str]] = mapped_column(String(17), nullable=True)
    alias: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    in_octets: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    out_octets: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    in_errors: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    out_errors: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    scanned_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )

    switch: Mapped["Switch"] = relationship("Switch", back_populates="ports")

    __table_args__ = (
        # One row per (switch, ifIndex). Composite unique ensures a fresh
        # scan can upsert without leaving duplicate index rows.
        Index("ix_switch_ports_switch_ifindex", "switch_id", "if_index", unique=True),
    )

    def __repr__(self) -> str:
        return f"<SwitchPort switch_id={self.switch_id} if={self.if_index} name={self.name!r}>"


class NotificationChannel(Base):
    """A destination that alerts can be delivered to (email, webhook, Slack, Teams)"""

    __tablename__ = "notification_channels"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String, nullable=False)
    type: Mapped[str] = mapped_column(
        String, nullable=False, index=True
    )  # email, webhook, slack, teams
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    # Type-specific settings (SMTP password, webhook URL, ...). Stored
    # via EncryptedJSON (Fernet-encrypted Text containing JSON) so secrets
    # never sit in cleartext on disk; legacy plaintext rows are read back
    # transparently (see crypto.EncryptedJSON.process_result_value).
    config: Mapped[Any] = mapped_column(EncryptedJSON, nullable=False, default=dict)

    # Quiet-hours window stored as "HH:MM" 24-hour strings.
    # Null on either end means no quiet hours configured. Delivery is SKIPPED
    # (not queued) when the server-wall clock is inside the window.
    # Per-user TZ is not supported; the server-wall timezone is used.
    quiet_hours_start: Mapped[Optional[str]] = mapped_column(
        String, nullable=True, default=None
    )
    quiet_hours_end: Mapped[Optional[str]] = mapped_column(
        String, nullable=True, default=None
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def __repr__(self):
        return f"<NotificationChannel {self.name} ({self.type})>"


class AlertRule(Base):
    """A rule that decides when an alert fires and which channels are notified"""

    __tablename__ = "alert_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    alert_type: Mapped[str] = mapped_column(
        String, nullable=False, index=True
    )  # new_device, device_offline, ...
    severity: Mapped[str] = mapped_column(
        String,
        nullable=False,
        default="info",
        server_default="info",
    )  # info, warning, critical
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # IDs of NotificationChannel rows this rule delivers to
    notification_channel_ids: Mapped[Any] = mapped_column(
        JSON, nullable=False, default=list
    )
    # Optional rule-specific conditions, e.g. {"minutes_offline": 30}
    conditions: Mapped[Optional[Any]] = mapped_column(JSON, nullable=True)

    # throttle_per_minute - when set, at most this many
    # outbound deliveries per minute per rule. Null = no throttle.
    # Dedupe is tracked in an in-memory dict in notifications.py (caveat:
    # per-process; multi-worker deployments will not share the throttle window).
    throttle_per_minute: Mapped[Optional[int]] = mapped_column(
        Integer, nullable=True, default=None
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def __repr__(self):
        return f"<AlertRule {self.name} ({self.alert_type})>"


class Alert(Base):
    """An alert instance generated by an AlertRule"""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    # FK uses ON DELETE SET NULL (migration 0056). Without it the database
    # refused to delete a rule that had fired, and DELETE /alert-rules/{id}
    # returned 500. The alert outlives its rule, like it outlives a device.
    alert_rule_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("alert_rules.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    # FK uses ON DELETE SET NULL (migration 0011) - an alert was raised
    # about a specific device at a point in time; deleting the device
    # later shouldn't lose the alert record. The denormalised columns
    # below (title, message, context) carry the forensic story.
    device_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("devices.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    alert_type: Mapped[str] = mapped_column(String, nullable=False, index=True)
    severity: Mapped[str] = mapped_column(
        String, nullable=False, default="info", index=True
    )
    title: Mapped[str] = mapped_column(String, nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    context: Mapped[Optional[Any]] = mapped_column(
        JSON, nullable=True
    )  # arbitrary context (mac, ip, vendor, ...)

    is_acknowledged: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False, index=True
    )
    acknowledged_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    acknowledged_by: Mapped[Optional[str]] = mapped_column(String, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True
    )

    def __repr__(self):
        return f"<Alert {self.title} ({self.severity})>"


class AlertDelivery(Base):
    """Per-attempt audit of notification delivery.

    One row per channel delivery attempt, regardless of outcome. Written
    by ``notifications.py`` so every delivery path (success, failure, skip)
    is recorded and queryable via ``GET /alerts/{alert_id}/deliveries``.

    ``alert_id`` FK uses ON DELETE CASCADE so delivery rows are reaped
    automatically when an alert is deleted - they have no standalone
    forensic meaning without the parent alert.

    ``channel_id`` FK uses ON DELETE SET NULL (same rationale as alert.device_id)
    - a channel may be deleted but the historical delivery record for that
    channel should survive with channel_id=NULL.
    """

    __tablename__ = "alert_deliveries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    alert_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("alerts.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    channel_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("notification_channels.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    attempted_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True
    )
    # One of: "delivered", "failed", "skipped"
    status: Mapped[str] = mapped_column(String, nullable=False, index=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    latency_ms: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    def __repr__(self):
        return (
            f"<AlertDelivery alert_id={self.alert_id} channel_id={self.channel_id} "
            f"status={self.status}>"
        )


class ScanSchedule(Base):
    """Recurring scan schedule.

    Originally 1:1 with a switch (``switch_id`` NOT NULL, UNIQUE).
    ``target_all_switches`` lets so a single schedule can scan every active
    switch on each fire without naming each one individually.

    XOR constraint (application-enforced; mirrored by CheckConstraint for
    databases that support it at DDL time):
      target_all_switches=False -> switch_id MUST NOT be NULL
      target_all_switches=True  -> switch_id MUST be NULL

    ``interval_seconds`` is the scan cadence; the in-process scheduler
    (``backend/scheduler.py``) reads this table on startup and on every CRUD
    mutation to (re)register the jobs.

    Engine portability: ``CheckConstraint`` renders identically on SQLite and
    Postgres; ``batch_alter_table`` in migration 0025 handles the DDL changes
    (alter column nullability, add column) for both dialects.
    """

    __tablename__ = "scan_schedules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    # FK uses ON DELETE CASCADE (migration 0011). When target_all_switches=True
    # this column is NULL (the schedule doesn't reference a single switch).
    # When target_all_switches=False this is NOT NULL and references the
    # specific switch to scan.
    # UNIQUE index retained: one schedule per named switch. NULL switch_ids
    # (target_all=True rows) fall outside the uniqueness check on most
    # dialects, which is correct - there can be multiple "all-switches"
    # schedules with different intervals.
    switch_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("switches.id", ondelete="CASCADE"),
        nullable=True,
        unique=True,
        index=True,
    )
    # When True, fire against ALL non-deleted switches instead of
    # the single switch named in switch_id. The XOR is enforced by the Pydantic
    # model_validator on the API layer (returns 422 on violation) and is
    # documented on the CheckConstraint below.
    target_all_switches: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"), nullable=False
    )
    # Cadence in seconds. The scheduler refuses < 60s to stop accidental
    # ``interval_seconds=1`` from DoSing the switch fleet; that floor lives
    # in the API validator and the scheduler, not in the DB.
    interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    switch: Mapped[Optional["Switch"]] = relationship("Switch")

    __table_args__ = (
        # XOR: target_all_switches and switch_id are mutually exclusive.
        # A per-switch schedule has target_all=False and a non-NULL switch_id.
        # An all-switches schedule has target_all=True and a NULL switch_id.
        # ANSI NOT / AND / OR on a boolean column is portable across SQLite
        # (0/1 integers) and Postgres (native bool).
        CheckConstraint(
            "(target_all_switches AND switch_id IS NULL)"
            " OR (NOT target_all_switches AND switch_id IS NOT NULL)",
            name="ck_scan_schedules_target_xor",
        ),
    )

    def __repr__(self):
        if self.target_all_switches:
            return (
                f"<ScanSchedule target=ALL every={self.interval_seconds}s "
                f"enabled={self.enabled}>"
            )
        return (
            f"<ScanSchedule switch_id={self.switch_id} "
            f"every={self.interval_seconds}s enabled={self.enabled}>"
        )


class ScanHistory(Base):
    """One row per scan invocation (manual or scheduled) (T5).

    ``scan_id`` is the same per-scan grouping key minted by ``POST /scan``
    (``int(time.time() * 1000)``); it is indexed but NOT unique because a
    fast double-trigger could theoretically collide in the same millisecond.
    The PK is the regular auto-increment ``id``.

    ``trigger`` is the string discriminator ``"manual"`` or ``"scheduled"``.
    ``status`` walks ``pending`` -> ``running`` -> (``success`` | ``failure``).
    ``failure`` means the scan crashed or every switch failed.
    ``error_message`` is set on failure, and on a ``success`` where some
    switches failed (it names them); NULL otherwise. The internal scan worker
    writes the row at start and updates it at end - all in the same
    SQLAlchemy session as the scan side-effects so a session rollback
    rolls the history row back with it.

    Engine portability: plain table, plain indexes. The Postgres-only
    history-as-partitioned-table treatment is reserved for
    ``device_observation`` (T10) which has 3 orders of magnitude more rows.
    """

    __tablename__ = "scan_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    # BigInteger because main.py mints scan_id as int(time.time() * 1000) -
    # a 13-digit ms-precision epoch that overflows Postgres INT4 (max 2^31-1
    # = ~2.1e9). SQLite's dynamic-width INTEGER accepted the value silently
    # in tests; Postgres rejected the very first scan with NumericValueOutOfRange.
    scan_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # One of "pending" / "running" / "success" / "failure". Plain String for
    # the same engine-portability reason as everywhere else in this module.
    status: Mapped[str] = mapped_column(String, nullable=False, index=True)
    # One of "manual" / "scheduled".
    trigger: Mapped[str] = mapped_column(String, nullable=False, index=True)
    switch_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    # Incremented after each switch completes so pollers can compute
    # progress without waiting for the full scan to finish.
    switches_done: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    device_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # The switches in scope, as a sorted JSON list of switch ids. NULL means
    # "all active switches" (a plain POST /scan or a whole-network schedule).
    switch_ids: Mapped[Optional[Any]] = mapped_column(JSON, nullable=True)
    # ARP entries the switches returned in this scan, summed over the
    # switches in scope. NULL when not known: a switch failed, a scanner
    # did not report a count, or the row predates migration 0061. Read by
    # the ``arp.growth`` alert rule.
    arp_entry_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    def __repr__(self):
        return (
            f"<ScanHistory scan_id={self.scan_id} trigger={self.trigger} "
            f"status={self.status}>"
        )


class AuditLog(Base):
    """Persistent audit trail of privileged / state-changing actions (T19).

    Replaces the in-process ``logger.info("user X did Y")`` audit trail (which
    dies on container restart and is not queryable) with a DB-backed log that
    survives restarts and can be filtered by actor / action / target / time.

    The row is written by ``audit.write_audit`` using the **caller's** session,
    so the audit row participates in the same transaction as the action it
    records - if the wrapping endpoint rolls back, the audit row goes with
    it (and vice versa). Per the project's credential rules: **never store secret
    values** (passwords, tokens, ciphertexts) in ``context``;
    ``audit.write_audit`` redacts the well-known secret-key list before writing.

    Engine portability: this is a plain table on every dialect we target. The
    indexes - including the two composite indexes - render identically on
    SQLite and Postgres; no Postgres-only DDL is required here.
    """

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)

    # Actor identity. ``actor_username`` is denormalised so a row stays
    # forensically useful even if the User row is later renamed/deleted.
    # ``actor_id`` is nullable because the system / scheduler (T5) has no
    # user; ``actor_username`` is also nullable for system events (kept as a
    # symmetric pair so "system" rows are unambiguously NULL/NULL).
    actor_username: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    # FK uses ON DELETE SET NULL (migration 0011) - audit log is the
    # forensic record of "who did what when". Deleting a user later
    # shouldn't lose those records; actor_username above carries the
    # human-readable identity for the action even after actor_id is null.
    actor_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )

    # What happened. Free-form string of the form "<entity>.<verb>", e.g.
    # ``switch.create``, ``scan.trigger``, ``auth.login.failure``,
    # ``scheduled_scan.run``. Kept as a plain String (not an enum) for
    # engine portability and to keep adding new actions cheap.
    action: Mapped[str] = mapped_column(String, nullable=False, index=True)

    # What it was done to. ``target_type`` is "switch" / "device" / "alert" /
    # "user" / "notification_channel" / "alert_rule" / "scan_schedule" / None
    # (None for global actions like ``scan.trigger`` or ``auth.login.*``).
    # ``target_id`` is intentionally a String so e.g. switch CRUD-by-IP can
    # use the IP and not be forced into Int parsing.
    target_type: Mapped[Optional[str]] = mapped_column(
        String, nullable=True, index=True
    )
    target_id: Mapped[Optional[str]] = mapped_column(String, nullable=True, index=True)

    # Small structured payload. SECRETS MUST NOT LIVE HERE. The
    # ``audit.write_audit`` redactor strips a fixed key list (mirrors
    # ``_NC_CONFIG_SECRET_KEY_SUBSTRINGS`` in main.py).
    context: Mapped[Optional[Any]] = mapped_column(JSON, nullable=True)

    occurred_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True
    )

    # Source IP, when the caller can supply it (HTTP endpoints can; the
    # scheduler cannot). Nullable.
    request_ip: Mapped[Optional[str]] = mapped_column(String, nullable=True)

    # The API token that authenticated the request (migration 0058). NULL
    # for a web session, a system job or a row written before 0058. No
    # foreign key: token rows go when their user is deleted, and the audit
    # row must keep the id (audit_log is append-only for the runtime role,
    # so an ON DELETE SET NULL could not run anyway).
    api_token_id: Mapped[Optional[int]] = mapped_column(
        Integer, nullable=True, index=True
    )

    __table_args__ = (
        # "everything user X did, newest first" - the common admin-forensics
        # query.
        Index(
            "ix_audit_log_actor_occurred",
            "actor_id",
            "occurred_at",
        ),
        # "everything done to entity Y, newest first".
        Index(
            "ix_audit_log_target_occurred",
            "target_type",
            "target_id",
            "occurred_at",
        ),
    )

    def __repr__(self):
        return (
            f"<AuditLog {self.action} actor={self.actor_username!r} "
            f"target={self.target_type}:{self.target_id} at={self.occurred_at}>"
        )


class DeviceObservation(Base):
    """Append-only change-event timeline for devices (T10).

    PLAN.md decision #3: ``Device`` remains the "online now" current-state
    projection (one row per MAC, ~40K). This table is the immutable history
    (~70K+ lifetime), written by ``POST /scan`` ONLY when a device's state
    actually changes (event_type one of ``new`` / ``moved`` / ``ip_changed``
    / ``offline`` / ``online``) - never one row per device per scan.

    Denormalised snapshots (``mac_address``, ``switch_id``, ``port``,
    ``vlan``, ``ip_address``) let history queries answer "where was this
    device on 2026-03-01?" without joining a mutating Device row, and
    survive even if the referenced Device is later deleted.

    Engine portability: this model deliberately stays plain-table on every
    dialect. The Postgres ``RANGE (observed_at)`` monthly partitioning lives
    ONLY in the Alembic Postgres branch of the 0003 migration; SQLAlchemy
    Core does not render PARTITION BY, and forcing it here would break the
    SQLite test path. Retention (drop old monthly partitions) is an
    separate operational task, NOT part of this migration.
    """

    __tablename__ = "device_observation"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    # FK with ON DELETE SET NULL so the snapshot columns below outlive a
    # deleted Device row. Nullable for the same reason: once the parent
    # Device is gone, device_id becomes NULL and the observation survives
    # on its own forensic data (mac_address, switch_id, port, vlan,
    # ip_address, observed_at). Before migration 0010 the FK had no
    # ondelete rule and the column was NOT NULL, which made bulk-delete
    # of devices fail at the Postgres layer with a ForeignKeyViolation.
    device_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("devices.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    # Denormalised snapshots - copied at write time. ``mac_address`` is the
    # forensic key when ``device_id`` no longer resolves (device row deleted).
    mac_address: Mapped[str] = mapped_column(String, nullable=False, index=True)
    # ``switch_id`` is nullable so an ``offline`` event (device is no longer
    # seen on any switch) can be recorded without inventing a fake FK.
    # FK uses ON DELETE SET NULL (migration 0011) - same rationale as
    # device_id: observation rows are forensic history that must outlive
    # a deleted Switch row. The denormalised port + vlan + ip_address
    # below carry the snapshot data.
    switch_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("switches.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    port: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    vlan: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String, nullable=True)

    # Enum-like string; the application emits one of: new, moved, ip_changed,
    # offline, online. Kept as a plain String for engine portability and to
    # keep adding event types cheap.
    event_type: Mapped[str] = mapped_column(String, nullable=False, index=True)

    # Timezone-aware UTC. ``utcnow`` matches the rest of this module's
    # naive-UTC convention so existing tests / mixed-timezone queries don't
    # have to special-case observations. The Postgres partition key
    # (``RANGE (observed_at)``) lives in the Alembic branch.
    observed_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True
    )

    # Optional per-scan grouping key. The scan endpoint generates one
    # ``scan_id`` per ``POST /scan`` invocation and stamps every observation
    # it emits with it, so "show all events from scan N" is a single filter.
    # No FK to a scans table; see main.py for the value
    # generator and the documented uniqueness model. BigInteger because the
    # generator is ``int(time.time() * 1000)`` - 13 digits, overflows PG INT4.
    scan_id: Mapped[Optional[int]] = mapped_column(
        BigInteger, nullable=True, index=True
    )

    __table_args__ = (
        # Per-device history endpoint reads "all events for device X newest
        # first" - this composite index serves that query without scanning.
        Index(
            "ix_device_observation_device_observed",
            "device_id",
            "observed_at",
        ),
    )

    def __repr__(self):
        return (
            f"<DeviceObservation {self.event_type} mac={self.mac_address} "
            f"at={self.observed_at}>"
        )


class LogSetting(Base):
    """Singleton row (id=1) that holds the live logging level and retention policy.

    Admin-configurable logging level and log retention.

    On startup, ``main.py`` reads this row and sets the Python root logger's
    level. A restart is required for the change to take effect in a
    multi-worker deployment; that limitation is documented in code.

    Retention: ``retention_days`` is the audit-log retention window used by
    the daily prune job in ``audit_retention``. A value an admin saved wins
    over the ``NETMAPPER_AUDIT_RETENTION_DAYS`` env var; a seeded value comes
    after it. See ``audit_retention`` for the order and the lock.
    The column default is 90 so that creating the row (migration seed or
    the first ``GET /admin/log-settings``) does not shorten retention.
    Migration 0049 moved the old untouched 30-day seed to 90.

    ``updated_by`` is a nullable FK so the row survives after the admin user
    is deleted (same rationale as AuditLog.actor_id).
    """

    __tablename__ = "log_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    # One of: DEBUG, INFO, WARNING, ERROR
    level: Mapped[str] = mapped_column(
        String, nullable=False, default="INFO", server_default="INFO"
    )
    retention_days: Mapped[int] = mapped_column(
        Integer, nullable=False, default=90, server_default="90"
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_by: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    def __repr__(self) -> str:
        return f"<LogSetting level={self.level!r} retention_days={self.retention_days}>"


class DhcpLease(Base):
    """Point-in-time DHCP lease snapshot fetched from Kea Control Agent.

    This table holds the most-recently-fetched snapshot of DHCPv4 leases.
    The refresh job clears all 'kea' source rows and re-inserts the fresh
    batch on each poll (see dhcp_kea.persist_leases).

    ``source`` is stored so a future passive-snoop path can coexist
    with the Kea pull path without schema changes.

    Engine portability: plain table, plain indexes.
    """

    __tablename__ = "dhcp_leases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    ip_address: Mapped[str] = mapped_column(String, nullable=False, index=True)
    mac_address: Mapped[str] = mapped_column(String, nullable=False, index=True)
    hostname: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    subnet_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    client_id: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    valid_lifetime: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # One of: "active", "declined", "expired", "reserved"
    state: Mapped[str] = mapped_column(String, nullable=False, default="active")
    # Data source tag - "kea" for this implementation; future: "snoop"
    source: Mapped[str] = mapped_column(String, nullable=False, default="kea")
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=lambda: datetime.now(timezone.utc)
    )

    __table_args__ = (
        Index("ix_dhcp_leases_ip_source", "ip_address", "source"),
        Index("ix_dhcp_leases_mac_source", "mac_address", "source"),
    )

    def __repr__(self) -> str:
        return (
            f"<DhcpLease {self.ip_address} mac={self.mac_address} "
            f"state={self.state} source={self.source}>"
        )


class UserAIConfig(Base):
    """Per-user AI provider credential store.

    Holds the encrypted-at-rest credentials that the AI query features use
    for each user and provider.

    The user-supplied web-account login (vs API key) path is deferred pending
    a design decision on OAuth scope and refresh-token storage.

    ``api_key`` is encrypted at rest via EncryptedString (Fernet). It is NEVER
    returned in API responses; the ``has_key`` boolean is exposed instead.

    ``scope`` names the intent tier: read-only, suggest-action or
    auto-remediate.

    Unique constraint on (user_id, provider): each user has at most one config
    per AI provider.
    """

    __tablename__ = "user_ai_configs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    # FK uses ON DELETE CASCADE - a user's AI configs are personal settings
    # and should be removed with the user.
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # One of: "openai", "anthropic", "openrouter", "local"
    provider: Mapped[str] = mapped_column(String, nullable=False)
    # Fernet-encrypted API key - never returned in responses.
    api_key: Mapped[str] = mapped_column(EncryptedString, nullable=False)
    # Optional model override (e.g. "gpt-4o", "claude-opus-4-5").
    model: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    # For OpenRouter or self-hosted endpoints.
    base_url: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    # Intent scope. One of: "read-only", "suggest-action", "auto-remediate"
    scope: Mapped[str] = mapped_column(String, nullable=False, default="read-only")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    # Usage tracking for the AI
    # credentials management view. last_used_at stamps on every successful
    # /ai/query that uses this config; total_queries increments on the same
    # event. Token counts are best-effort and may be zero for providers
    # whose API responses don't include usage stats (e.g. local Ollama
    # without server-side accounting).
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    total_queries: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    total_tokens_in: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    total_tokens_out: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    last_status: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    last_error: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)

    # Relationship back to User (not strictly needed but useful for admin queries).
    user: Mapped["User"] = relationship("User", foreign_keys=[user_id])

    __table_args__ = (
        # Each user has at most one config per provider.
        Index("uq_user_ai_config_user_provider", "user_id", "provider", unique=True),
    )

    def __repr__(self) -> str:
        return (
            f"<UserAIConfig user_id={self.user_id} provider={self.provider!r} "
            f"scope={self.scope!r} active={self.is_active}>"
        )


class DhcpSource(Base):
    """One DHCP server NETMapper should poll for leases.

    Mirrors the per-vendor scanner pattern: many rows, one provider plugin
    per `kind`. The plugin layer lives at `backend/dhcp_providers/`.

    `password_enc` uses the same Fernet-backed EncryptedString TypeDecorator
    as switch credentials. The plaintext only exists in memory while the
    provider is fetching; the row never returns it through the API.

    `extra_json` is a free-form JSON blob for provider-specific config that
    doesn't fit the structured columns (e.g. Windows scope filter,
    isc-dhcpd lease file path). Provider code is responsible for parsing
    and validating it.

    `transport` is provider-specific. For the Windows provider it picks
    between 'winrm' and 'ssh'.
    """

    __tablename__ = "dhcp_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String, nullable=False)
    # One of: "kea" | "windows" | "dhcpd" | "mikrotik" | "unifi" | "pfsense"
    kind: Mapped[str] = mapped_column(String, nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String, nullable=False)
    port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    username: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    password_enc: Mapped[Optional[str]] = mapped_column(EncryptedString, nullable=True)
    extra_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, index=True
    )
    transport: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # Machine-readable reason for ``last_error`` (migration 0059), for
    # example ``ssh_host_key_changed``. NULL when there is no error or the
    # error has no code.
    last_error_code: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    def __repr__(self) -> str:
        return f"<DhcpSource id={self.id} kind={self.kind!r} name={self.name!r} active={self.is_active}>"


class SshHostKey(Base):
    """Trusted and pending SSH host key of one endpoint (migration 0059).

    One row per ``(host, port)``, like a line in an OpenSSH known_hosts
    file. The row is keyed by the endpoint and not by a switch, because
    auto-detect and the batch import connect before a switch row exists,
    DHCP sources share the store, and a switch that is deleted and added
    again keeps its trust.

    ``host`` is normalized by ``ssh_host_keys.normalize_host`` (lower case,
    no brackets, canonical IP form). Key blobs are the base64 of the
    public key in SSH wire format; fingerprints are OpenSSH ``SHA256:``.

    The trusted key is what a connection must present. The pending key is
    the last key that was refused: ``pending_reason`` is ``changed`` (a
    trusted key exists and differs) or ``unknown`` (policy ``strict`` and no
    trusted key yet).

    Public keys are not secrets, so nothing here is encrypted.
    """

    __tablename__ = "ssh_host_keys"
    __table_args__ = (
        UniqueConstraint("host", "port", name="uq_ssh_host_keys_host_port"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)

    trusted_key_type: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    trusted_key_blob: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    trusted_fingerprint: Mapped[Optional[str]] = mapped_column(
        String(64), nullable=True
    )
    # first_use | admin | import
    trust_source: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    trusted_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    trusted_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=lambda: datetime.now(timezone.utc)
    )

    pending_key_type: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    pending_key_blob: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    pending_fingerprint: Mapped[Optional[str]] = mapped_column(
        String(64), nullable=True
    )
    # changed | unknown
    pending_reason: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    pending_first_seen_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True
    )
    pending_last_seen_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True
    )
    pending_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )

    def __repr__(self) -> str:
        return (
            f"<SshHostKey {self.host}:{self.port} "
            f"trusted={self.trusted_fingerprint!r} "
            f"pending={self.pending_fingerprint!r}>"
        )


class UserDashboardLayout(Base):
    """Per-user Dashboard widget layout.

    Stores a JSON blob describing which widgets are visible on the
    Dashboard for one user. Absent row = user has not customised; the
    frontend renders the default layout. UNIQUE(user_id) - at most one
    row per user. ON DELETE CASCADE because the layout is personal
    settings and goes with the user.

    `layout_json` shape (v1):
        {"version": 1, "visible_widgets": ["stat-cards", "top-vendors",
                                            "os-families", "devices-per-vlan",
                                            ...]}

    The frontend owns the widget id vocabulary so this layer doesn't
    have to migrate when a new widget ships. Unknown widget ids are
    silently ignored on read.
    """

    __tablename__ = "user_dashboard_layouts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    layout_json: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    user: Mapped["User"] = relationship("User", foreign_keys=[user_id])

    __table_args__ = (
        Index(
            "uq_user_dashboard_layouts_user_id",
            "user_id",
            unique=True,
        ),
    )

    def __repr__(self) -> str:
        return (
            f"<UserDashboardLayout user_id={self.user_id} updated_at={self.updated_at}>"
        )


class AIConversation(Base):
    """Per-user AI chat conversation (conversation persistence).

    One row per conversation thread. Messages are stored in ``AIMessage``.
    ``title`` is auto-derived from the first user message (first 80 chars) when
    the conversation is created via POST /me/ai-conversations/{id}/messages; it
    is nullable so an empty conversation (created before the first message) has
    a NULL title until the first message arrives.

    ``provider`` + ``model`` record which AI backend was used for this thread;
    they are set at creation time and are informational (the user can always
    re-query a different provider via the prompt endpoint).

    ON DELETE CASCADE from users so a user wipe removes all conversation history.
    """

    __tablename__ = "ai_conversations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # Auto-derived from first user message; NULL until first message arrives.
    title: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    # Which AI provider was selected at creation time.
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    # Optional model override (mirrors UserAIConfig.model).
    model: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    # Relationships
    user: Mapped["User"] = relationship("User", foreign_keys=[user_id])
    messages: Mapped[list["AIMessage"]] = relationship(
        "AIMessage",
        back_populates="conversation",
        order_by="AIMessage.created_at",
        cascade="all, delete-orphan",
    )

    # Pinned conversations surface at the top of the list.
    # NULL = not pinned. Set to utcnow() on pin; cleared to NULL on unpin.
    pinned_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    __table_args__ = (
        # Conversations for a user, newest first - the common list-conversations query.
        Index("ix_ai_conversations_user_updated", "user_id", "updated_at"),
    )

    def __repr__(self) -> str:
        return (
            f"<AIConversation id={self.id} user_id={self.user_id} "
            f"provider={self.provider!r} title={self.title!r}>"
        )


class AIMessage(Base):
    """One message in an AIConversation.

    ``role`` is one of "user" | "assistant" | "tool".

    ``tool_calls_json`` is a JSON-encoded list of
    ``[{name, args, result_summary}, ...]`` for assistant turns that invoked
    tools. NULL for user and tool messages; populated for assistant turns that
    asked for tool results even if the final content field was empty.

    ON DELETE CASCADE from ai_conversations so deleting a conversation
    removes all its messages.
    """

    __tablename__ = "ai_messages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    conversation_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("ai_conversations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # "user" | "assistant" | "tool"
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    # JSON-encoded [{name, args, result_summary}] for assistant turns;
    # NULL for user / tool messages.
    tool_calls_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=lambda: datetime.now(timezone.utc)
    )

    # Relationship back to conversation.
    conversation: Mapped["AIConversation"] = relationship(
        "AIConversation", back_populates="messages"
    )

    __table_args__ = (
        # Per-conversation message list, oldest first - the standard read path.
        Index("ix_ai_messages_conversation_created", "conversation_id", "created_at"),
    )

    def __repr__(self) -> str:
        return (
            f"<AIMessage id={self.id} conv={self.conversation_id} "
            f"role={self.role!r} len={len(self.content)}>"
        )


class AiPromptTemplate(Base):
    """Saved prompt template for the AI chat UI.

    Operators create templates for common prompts so they don't retype them.
    ``user_id = NULL`` means the template is org-wide (visible to everyone but
    only admins can create or modify these). User-owned templates (user_id IS
    NOT NULL) are private to that user.

    Unique constraint: (name, user_id) allows the same name in different users'
    libraries while preventing duplicates within one user's set. Org-wide
    templates (user_id IS NULL) are uniqueness-checked at the application layer
    because SQL NULLs are never equal in standard UNIQUE constraints.
    """

    __tablename__ = "ai_prompt_templates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    # NULL = org-wide (admin-owned). Non-NULL = owned by that user.
    user_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    # Relationship (optional; useful for admin queries).
    user: Mapped[Optional["User"]] = relationship("User", foreign_keys=[user_id])

    __table_args__ = (
        # Per-user uniqueness on name (NULLs never collide in SQL UNIQUE,
        # so org-wide duplicates are caught by the application layer).
        Index(
            "uq_ai_prompt_template_name_user",
            "name",
            "user_id",
            unique=True,
        ),
    )

    def __repr__(self) -> str:
        return (
            f"<AiPromptTemplate id={self.id} name={self.name!r} "
            f"user_id={self.user_id}>"
        )


class ApiToken(Base):
    """Service-account API token.

    One row per issued token. The plaintext token is NEVER stored - only a
    bcrypt hash is persisted (``token_hash``). The UI displays ``token_prefix``
    (``nmt_`` + 8 chars for new tokens, the first 8 chars for legacy tokens)
    as a recognisable short identifier.

    Lifecycle:
      * Created by POST /admin/api-tokens. The plaintext is returned in that
        response only and never again.
      * Revoked by DELETE /admin/api-tokens/{id} which stamps ``revoked_at``
        (the row is NOT deleted, for audit history).
      * Rotated by POST /admin/api-tokens/{id}/rotate which replaces
        token_hash + token_prefix (invalidating the old token immediately).
      * ``last_used_at`` is updated on a successful authentication, at most
        once a minute per token. The auth flow writes it on its own
        connection and commits only that UPDATE (see
        ``auth._stamp_api_token_last_used``), so it never commits other work
        of the request.

    Scope is a space-separated list of permission strings; see
    api_tokens.VALID_SCOPES for the allowed values. The scope is enforced by
    the require_scope() dependency factory in api_tokens.py.

    FK uses ON DELETE CASCADE so revoked / expired tokens are automatically
    reaped when the owning user is deleted (consistent with the audit-trail
    pattern: the token records are less forensically valuable than AuditLog
    rows, which use SET NULL so they survive user deletion).

    Engine portability: plain table, plain index on token_prefix.
    SQLite and Postgres both handle the nullable DateTime columns identically.
    """

    __tablename__ = "api_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    # bcrypt hash of the plaintext token. Never returned in any API response.
    token_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    # Start of the plaintext token, for display and the auth lookup: 12
    # chars (``nmt_`` + 8) for new tokens, 8 chars for legacy tokens
    # (widened from 8 by migration 0057).
    token_prefix: Mapped[str] = mapped_column(String(12), nullable=False, index=True)
    # Space-separated permission strings; see api_tokens.VALID_SCOPES.
    scope: Mapped[str] = mapped_column(String(500), nullable=False)
    # Optional expiry. NULL = token never expires.
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # Stamped on every successful token-auth request.
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )
    # Stamped by DELETE /admin/api-tokens/{id}. NULL = token still active.
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    # Relationship back to the owning User (read-only; tokens are not a
    # collection exposed on User to avoid accidentally leaking hashes).
    user: Mapped["User"] = relationship("User", foreign_keys=[user_id])

    def __repr__(self) -> str:
        return (
            f"<ApiToken id={self.id} user_id={self.user_id} "
            f"prefix={self.token_prefix!r} revoked={self.revoked_at is not None}>"
        )


class ToolRun(Base):
    """Persistent record of an async network-tool invocation.

    The /tools/* endpoints used to be synchronous: the request hung the
    browser tab until the result came back, and navigating away cancelled it.
    A traceroute or large port-scan could easily take a minute, so users
    couldn't multi-task while a tool ran.

    This table backs the 202-async pattern (mirrors `ScanHistory` for scans):
    POST a tool kick-off, get a `task_id` immediately, the work happens in
    a BackgroundTask, the result is written here when done. Users come back
    later and see their recent runs with timestamps.

    Per-user RBAC: `user_id` is set to the caller's id. Non-admin users only
    see their own runs; admins see everything. ON DELETE CASCADE so removing
    a user wipes their run history (PII / activity log retention).

    Retention is enforced by a daily prune job (NOT this model): 50 most
    recent per user, 14-day TTL on terminal rows. The cap stops one user
    from filling the table; the TTL caps storage growth.
    """

    __tablename__ = "tool_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # One of: "dns", "ping", "traceroute", "port_scan", "mtu". Kept as a
    # free-form String (not an enum) so adding a new tool kind is a
    # zero-migration change.
    tool_kind: Mapped[str] = mapped_column(String, nullable=False)
    # Request parameters as a JSON string (the value users see in "Recent
    # runs" so they can spot which params they used). Plain Text (not JSON
    # column) so SQLite and Postgres render identically.
    params_json: Mapped[str] = mapped_column(Text, nullable=False)
    started_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, index=True, default=lambda: datetime.now(timezone.utc)
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # One of: "running", "done", "error".
    status: Mapped[str] = mapped_column(
        String, nullable=False, index=True, default="running"
    )
    # Success payload, JSON-serialised. NULL while running or on error.
    result_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # Failure detail. NULL on success.
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    user: Mapped["User"] = relationship("User", foreign_keys=[user_id])

    def __repr__(self) -> str:
        return (
            f"<ToolRun id={self.id} user_id={self.user_id} kind={self.tool_kind!r} "
            f"status={self.status!r} started_at={self.started_at}>"
        )


class SystemSettings(Base):
    """Key-value store for global singleton settings (migration 0028).

    Current keys:
      ``telemetry_install_id`` - UUID string generated once on first call to
          telemetry.collect_anonymous_payload; used as the anonymous install
          identifier for the opt-in telemetry payload.  Never contains PII.

    Engine portability: plain table (VARCHAR PK + VARCHAR value + DateTime).
    Identical DDL on SQLite and Postgres.
    """

    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(255), primary_key=True)
    value: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def __repr__(self) -> str:
        return f"<SystemSettings key={self.key!r} value={self.value!r}>"


class ExtensionModule(Base):
    """On/off state of one extension (migration 0066).

    Rows are written by ``netmapper.extension_state``. A row stays after its
    extension is removed, so the state survives a later reinstall.
    """

    __tablename__ = "extension_modules"

    #: The manifest id.
    id: Mapped[str] = mapped_column(String(39), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False)
    #: The admin who last turned it on or off. NULL: never changed by one.
    enabled_by: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    changed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_version: Mapped[str] = mapped_column(String(255), nullable=False)
    interface: Mapped[str] = mapped_column(String(16), nullable=False)
    manifest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)


# ============================================
# Legal document models
# ============================================


class LegalDocument(Base):
    """Operator-managed legal document.

    ``slug`` is the URL-safe identifier ("terms-of-service", "privacy-policy",
    "license-agreement").  ``version`` is a string like "1.0", "1.1" - bumping
    the version invalidates prior acceptances so users must re-accept on next
    login.

    ``body_md`` is the full document in Markdown.  Stored as Text so there is
    no length cap.

    Engine portability: plain table, unique index on slug.
    """

    __tablename__ = "legal_documents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    slug: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    body_md: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default=text("true"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def __repr__(self) -> str:
        return (
            f"<LegalDocument slug={self.slug!r} v={self.version!r} "
            f"active={self.is_active}>"
        )


class LegalAcceptance(Base):
    """Per-user legal document acceptance record.

    One row per (user, document, acceptance event) - not unique per
    (user, document) because a user may accept a document more than once
    if versions change.  ``pending_for_user`` in ``legal.py`` compares
    the latest acceptance's ``document_version`` against the current
    ``LegalDocument.version``.

    FK user_id uses ON DELETE CASCADE so acceptances are removed when a
    user account is deleted (personal data retention).
    FK document_id uses ON DELETE CASCADE so acceptances are removed when a
    document is deleted (referential integrity).

    ``accepted_ip`` stores the client IP address at acceptance time (45 chars
    covers IPv6).  ``email_sent_at`` is stamped when the operator email was
    successfully delivered.
    """

    __tablename__ = "legal_acceptances"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    document_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("legal_documents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # Snapshot of the version at acceptance time.
    document_version: Mapped[str] = mapped_column(String(32), nullable=False)
    accepted_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=True
    )
    accepted_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    email_sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    user: Mapped["User"] = relationship("User", foreign_keys=[user_id])
    document: Mapped["LegalDocument"] = relationship(
        "LegalDocument", foreign_keys=[document_id]
    )

    def __repr__(self) -> str:
        return (
            f"<LegalAcceptance user_id={self.user_id} doc_id={self.document_id} "
            f"v={self.document_version!r} at={self.accepted_at}>"
        )


# ============================================
# Statistical anomaly results
# ============================================


class AnomalyResult(Base):
    """One statistical-scoring result row per device per kind.

    Written by ``anomaly.run_anomaly_scoring``; read by
    ``GET /admin/anomalies`` (used by the AnomalyResults frontend page).

    Design choices:
    - ``kind`` is one of: ``churn``, ``ip_churn``, ``vlan``, ``unknown``.
      The runner deletes all rows for a given kind before re-inserting so
      the table reflects the current scoring snapshot, not a cumulative
      history.  Different kinds never clobber each other.
    - ``score`` is a float. For z-score algorithms the value is the raw
      z-score. For categorical algorithms (unknown) it is always 1.0.
    - ``details`` is a JSON dict with per-algorithm context that is safe to
      surface in the UI (no secrets, no passwords).
    - ``device_id`` uses ON DELETE CASCADE so rows are cleaned up
      automatically when a device is deleted.
    - ``created_at`` is the UTC timestamp of the scoring run that produced
      this row.

    Engine portability: plain table + plain indexes - no Postgres-only DDL.
    """

    __tablename__ = "anomaly_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    device_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("devices.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    kind: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    score: Mapped[float] = mapped_column(Float, nullable=False)
    details: Mapped[Optional[Any]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=lambda: datetime.now(timezone.utc), index=True
    )

    device: Mapped["Device"] = relationship("Device")

    __table_args__ = (
        # "all anomalies of kind X, newest first" - the common query from
        # the frontend page.
        Index(
            "ix_anomaly_results_kind_created",
            "kind",
            "created_at",
        ),
    )

    def __repr__(self) -> str:
        return (
            f"<AnomalyResult device_id={self.device_id} kind={self.kind!r} "
            f"score={self.score:.3f} at={self.created_at}>"
        )


# ============================================
# User view preferences (bookmarks, tags, dashboard layout)
# ============================================


class UserViewPreference(Base):
    """Per-user opaque preference blob (server-side bookmarks + tags).

    One row per (user, kind). ``kind`` is a URL-safe free-form key such as
    ``topology_bookmarks``, ``device_tags``, or ``dashboard_layout``.
    ``value_json`` is a JSON blob whose shape is owned entirely by the frontend;
    the backend stores and returns it verbatim.

    Unique constraint on (user_id, kind) - upsert semantics: one row per user
    per kind, never duplicated.

    FK uses ON DELETE CASCADE so preference rows are reaped automatically when
    the owning user account is deleted (personal data retention).

    Engine portability: plain table + plain indexes. JSON column type renders as
    JSONB on Postgres and TEXT on SQLite; the backend does no server-side JSON
    querying so both work identically from the application layer.
    """

    __tablename__ = "user_view_preferences"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # URL-safe key, validated by the endpoint to ^[a-z0-9_-]{1,64}$.
    kind: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    # Opaque JSON blob owned by the frontend. Stored as JSON (JSONB on Postgres).
    value_json: Mapped[Any] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    user: Mapped["User"] = relationship("User", foreign_keys=[user_id])

    __table_args__ = (
        Index(
            "uq_user_view_preferences_user_kind",
            "user_id",
            "kind",
            unique=True,
        ),
    )

    def __repr__(self) -> str:
        return (
            f"<UserViewPreference user_id={self.user_id} kind={self.kind!r} "
            f"updated_at={self.updated_at}>"
        )


# ============================================
# VLAN ARP source priority
# ============================================


class VlanArpSourcePriority(Base):
    """Per-VLAN declaration of which ARP source is authoritative.

    When two devices (e.g. a core switch and a perimeter firewall) report
    different MAC-IP bindings for the same VLAN, the scan persistence path
    uses this table to decide which source wins.

    ``source_kind`` is a free-form string identifying a device in the
    NETMapper inventory, e.g. ``'switch:core01'`` or
    ``'firewall:fw01'``.  The convention is ``<role>:<device-name>``
    but the application does not validate the format - operators pick names
    that match the ``Switch.name`` values they scan.

    ``priority`` is an integer where LOWER wins (1 beats 2 beats 3).  When no
    row exists for a given VLAN, the resolver falls back to most-recent
    observation (last-write-wins, the legacy behavior).

    Unique constraint on (vlan_id, source_kind): one priority row per source
    per VLAN; trying to register the same source twice on the same VLAN is a
    409.

    Engine portability: plain table with plain indexes; works on both SQLite
    and Postgres.
    """

    __tablename__ = "vlan_arp_source_priority"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    vlan_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    source_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    priority: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    __table_args__ = (
        Index(
            "uq_vlan_arp_source_priority_vlan_source",
            "vlan_id",
            "source_kind",
            unique=True,
        ),
    )

    def __repr__(self) -> str:
        return (
            f"<VlanArpSourcePriority vlan_id={self.vlan_id} "
            f"source={self.source_kind!r} priority={self.priority}>"
        )


# ============================================
# Organization settings (white-label profile)
# ============================================


class OrganizationSettings(Base):
    """Single-row table for operator white-label org profile.

    The table is enforced to hold exactly one row (id=1) via a CHECK
    constraint. The migration seeds the row so subsequent UPDATEs always
    have a target; INSERT is only valid in the migration itself.

    ``logo_data`` stores the raw image bytes (PNG or SVG). The API layer
    enforces a 200 KB size cap and validates magic bytes before writing.
    ``logo_mime`` carries the corresponding MIME type so the serving
    endpoint can set the correct Content-Type without re-sniffing.

    ``accent_color`` is an optional hex string: ``#RRGGBB`` or ``#RRGGBBAA``.

    ``timezone`` is an IANA timezone name (e.g. "America/New_York").
    ``locale`` is a BCP-47 tag (e.g. "en-US").

    ``updated_by_user_id`` is nullable via ON DELETE SET NULL so the row
    survives when the referencing admin user is deleted.

    Policy columns (migration 0036):
    - Password policy columns (min_length, require_*, max_age_days, history_count).
    - Session timeout columns (idle + absolute).
    - Admin IP allowlist (JSON array of CIDR strings as Text).
    - Device and discovery subnet allow/block lists (JSON arrays as Text).
    - Notification rate cap (per-hour; 0 = unlimited).
    - Compliance mode (none / hipaa / sox / pci).
    - Outbound email signature markdown.
    - Org webhook secret (Fernet-encrypted, with dual-validation rotation).

    Engine portability: LargeBinary renders as BYTEA on Postgres and
    BLOB on SQLite - both supported transparently by SQLAlchemy.
    All new columns are nullable / have server defaults so existing rows
    survive the migration without a data backfill.
    """

    __tablename__ = "organization_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # Branding fields
    name: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    support_email: Mapped[Optional[str]] = mapped_column(String(254), nullable=True)
    support_url: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    address: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    timezone: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    locale: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    accent_color: Mapped[Optional[str]] = mapped_column(String(9), nullable=True)
    logo_mime: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    logo_data: Mapped[Optional[bytes]] = mapped_column(LargeBinary, nullable=True)
    updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    updated_by_user_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    # Password policy
    password_min_length: Mapped[Optional[int]] = mapped_column(
        Integer, nullable=True, default=12
    )
    password_require_uppercase: Mapped[Optional[bool]] = mapped_column(
        Boolean, nullable=True, default=True
    )
    password_require_lowercase: Mapped[Optional[bool]] = mapped_column(
        Boolean, nullable=True, default=True
    )
    password_require_digit: Mapped[Optional[bool]] = mapped_column(
        Boolean, nullable=True, default=True
    )
    password_require_symbol: Mapped[Optional[bool]] = mapped_column(
        Boolean, nullable=True, default=False
    )
    # 0 = no rotation enforced
    password_max_age_days: Mapped[Optional[int]] = mapped_column(
        Integer, nullable=True, default=0
    )
    # 0 = no history check
    password_history_count: Mapped[Optional[int]] = mapped_column(
        Integer, nullable=True, default=0
    )

    # Session timeouts (minutes)
    session_idle_timeout_minutes: Mapped[Optional[int]] = mapped_column(
        Integer, nullable=True, default=60
    )
    session_absolute_timeout_minutes: Mapped[Optional[int]] = mapped_column(
        Integer, nullable=True, default=480
    )

    # Admin IP allowlist (JSON array of CIDR strings; null = no restriction)
    admin_ip_allowlist: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Device and discovery subnet lists (JSON arrays of CIDR strings; null = unrestricted)
    default_device_tags: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    discovery_subnet_allowlist: Mapped[Optional[str]] = mapped_column(
        Text, nullable=True
    )
    discovery_subnet_blocklist: Mapped[Optional[str]] = mapped_column(
        Text, nullable=True
    )

    # Notification rate cap (dispatches per hour; 0 = unlimited)
    notifications_per_hour_cap: Mapped[Optional[int]] = mapped_column(
        Integer, nullable=True, default=0
    )

    # Compliance mode - one of: none / hipaa / sox / pci
    compliance_mode: Mapped[Optional[str]] = mapped_column(
        String(16), nullable=True, default="none"
    )

    # Outbound email footer (Markdown)
    outbound_email_signature_md: Mapped[Optional[str]] = mapped_column(
        Text, nullable=True
    )

    # Org webhook secret for HMAC signing (Fernet-encrypted at rest)
    org_webhook_secret: Mapped[Optional[str]] = mapped_column(
        EncryptedString, nullable=True
    )
    # Previous secret retained for 24h dual-validation rotation window
    org_webhook_secret_prev: Mapped[Optional[str]] = mapped_column(
        EncryptedString, nullable=True
    )
    # UTC timestamp when rotation occurred; old secret is valid until rotated_at + 24h
    org_webhook_secret_rotated_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True
    )

    # Compliance fields (migration 0037)
    # URL of external archive endpoint for audit log shipping (s3://, sftp://, https://).
    # Stored only; NETMapper does not push to it yet.
    audit_log_external_archive_url: Mapped[Optional[str]] = mapped_column(
        String(500), nullable=True
    )
    # IANA-style region tag, e.g. "us", "eu", "us-east".
    # Stored only; used by the frontend "Data stays in {region}" display.
    data_residency_region: Mapped[Optional[str]] = mapped_column(
        String(32), nullable=True
    )
    # When True, the daily prune job and prune-now endpoint both no-op.
    legal_hold_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # Preferred export format for bulk data downloads: json | csv | parquet.
    data_export_format: Mapped[str] = mapped_column(
        String(16), nullable=False, default="json", server_default="json"
    )

    # Org-level gate for the "suggest-action" AI scope tier.
    # Default False so existing deployments do not suddenly see AI write suggestions.
    # When True, UserAIConfig rows with scope="suggest-action" are honoured and
    # the system prompt includes the recommendation-block instructions.
    ai_suggest_action_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )

    __table_args__ = (
        CheckConstraint("id = 1", name="organization_settings_single_row"),
    )

    def __repr__(self) -> str:
        return (
            f"<OrganizationSettings name={self.name!r} "
            f"updated_at={self.updated_at}>"
        )


# ============================================
# Organization maintenance windows
# ============================================


class OrganizationMaintenanceWindow(Base):
    """Time-boxed maintenance window that can suppress alerts and scoring.

    Recurrence values: none | daily | weekly | monthly.
    All time values are naive UTC (matching the module-wide naive-UTC convention).

    ``created_by_user_id`` uses ON DELETE SET NULL so the window record survives
    when the creating user is deleted - the window itself still has operational
    meaning independent of its creator.

    Engine portability: plain table + plain indexes; works on SQLite and Postgres.
    """

    __tablename__ = "organization_maintenance_window"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    starts_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    ends_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    # One of: none | daily | weekly | monthly
    recurrence: Mapped[str] = mapped_column(String(32), nullable=False, default="none")
    suppress_alerts: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    suppress_anomaly_scoring: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    suppress_telemetry_ping: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    created_by_user_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    def __repr__(self) -> str:
        return (
            f"<OrganizationMaintenanceWindow name={self.name!r} "
            f"starts_at={self.starts_at} ends_at={self.ends_at} "
            f"recurrence={self.recurrence!r}>"
        )


# ============================================
# Self-service password recovery tokens
# ============================================


class PasswordRecoveryToken(Base):
    """One-time password-reset token for self-service recovery.

    The raw token is generated with ``secrets.token_urlsafe(32)`` and NEVER
    stored. Only the SHA-256 hex digest is persisted in ``token_hash`` so a
    DB leak cannot be used to reset arbitrary accounts.

    Lifecycle:
      1. POST /auth/forgot-password: create row, email raw token to user.
      2. GET /auth/reset-password/{token}: validate (not expired, not used),
         return 200 + username for the form.
      3. POST /auth/reset-password: validate token, hash new password, mark
         ``used_at``.  Token is single-use; a new forgot-password request
         creates a fresh row.

    ``expires_at`` is set to 30 minutes after creation.
    ``requested_from_ip`` is stored for audit purposes only - it is NEVER
    used for access control (IP can be spoofed / NAT'd).

    FK uses ON DELETE CASCADE: if the user account is deleted, all their
    pending recovery tokens are cleaned up automatically.

    Engine portability: plain table + plain indexes; works on SQLite + Postgres.
    """

    __tablename__ = "password_recovery_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # SHA-256 hex of the raw urlsafe token; never the raw value itself.
    token_hash: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    # Stamped when the token is consumed; NULL = still valid (if not expired).
    used_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True, default=None
    )
    # Audit-only; not used for access control.
    requested_from_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)

    user: Mapped["User"] = relationship("User", foreign_keys=[user_id])

    def __repr__(self) -> str:
        return (
            f"<PasswordRecoveryToken user_id={self.user_id} "
            f"expires_at={self.expires_at} used_at={self.used_at}>"
        )


class SetupCode(Base):
    """One-time code that authorises ``POST /auth/bootstrap`` (migration 0051).

    A single row (``id=1``) exists only while the deployment has no users.
    The backend writes a fresh code at every startup in that state, prints
    the raw code once to its log, and stores only the SHA-256 hex digest
    here. A successful bootstrap deletes the row, so the code works once.

    The bootstrap handler locks this row (``SELECT ... FOR UPDATE`` on
    Postgres) so two concurrent bootstrap calls cannot both create an admin.
    """

    __tablename__ = "setup_codes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=lambda: datetime.now(timezone.utc)
    )

    def __repr__(self) -> str:
        return f"<SetupCode id={self.id} created_at={self.created_at}>"


# ============================================
# Database Initialization
# ============================================


def create_all_for_sqlite_tests(bind=None):
    """Create the full schema on a SQLite engine, for tests/dev only.

    This is the one supported entry point for ``Base.metadata.create_all`` in
    application code. It refuses to run against a non-SQLite engine so a
    production Postgres deploy cannot accidentally bypass Alembic.

    Args:
        bind: A SQLAlchemy ``Engine`` (or anything ``create_all`` accepts).
            Defaults to the module-level ``engine``.

    Raises:
        RuntimeError: If the bound engine is not SQLite. Production must run
            ``alembic upgrade head`` instead (see the Compose entrypoint).
    """
    target = bind if bind is not None else engine
    dialect_name = getattr(getattr(target, "dialect", None), "name", "")
    if dialect_name != "sqlite":
        raise RuntimeError(
            "create_all_for_sqlite_tests() refused: bound engine dialect is "
            f"{dialect_name!r}, not 'sqlite'. Production/Postgres schema is "
            "managed by Alembic - run `alembic upgrade head` instead."
        )
    Base.metadata.create_all(bind=target)


@retry_database_operation
def init_db():
    """Create all tables in the database (SQLite-only path).

    Kept for backward compatibility with the legacy SQLite startup flow and
    ``python database.py``. On a SQLite engine this calls
    ``Base.metadata.create_all``; on Postgres (or anything non-SQLite) it
    logs and returns without touching the schema, because Alembic owns the
    schema there (T9). The Compose entrypoint runs ``alembic upgrade head``
    before uvicorn starts.

    Raises:
        DatabaseConnectionError: If unable to connect to a SQLite database.
        DatabaseOperationError: If SQLite table creation fails.
    """
    if engine.dialect.name != "sqlite":
        logger.info(
            "init_db: dialect=%s, skipping create_all - Alembic owns the "
            "schema on this engine (run `alembic upgrade head`).",
            engine.dialect.name,
        )
        return

    try:
        logger.info("Initializing database (SQLite create_all)...")
        create_all_for_sqlite_tests(bind=engine)
        logger.info("Database initialized successfully")

        # Log connection pool status
        pool_status = engine.pool.status()
        logger.debug(f"Connection pool status: {pool_status}")

    except OperationalError as e:
        logger.error(f"Failed to initialize database: {str(e)}")
        raise DatabaseConnectionError(
            reason=str(e), details={"database_url": DATABASE_URL}
        )
    except Exception as e:
        logger.error(f"Unexpected error during database initialization: {str(e)}")
        raise DatabaseOperationError(operation="init_db", reason=str(e))


def get_db():
    """
    Get database session (for FastAPI dependency injection)

    Yields:
        Session: Database session

    Usage:
        @app.get("/items")
        def get_items(db: Session = Depends(get_db)):
            return db.query(Item).all()
    """
    db = SessionLocal()
    try:
        yield db
    except OperationalError as e:
        logger.error(f"Database operation error: {str(e)}")
        raise DatabaseConnectionError(reason=str(e))
    except (HTTPException, RequestValidationError):
        # FastAPI uses HTTPException + RequestValidationError as routine
        # control flow for 4xx responses (401 auth failures, 503 "DHCP
        # disabled", 422 body validation, etc). Re-raise without logging - it
        # is not a database error and it floods the log at ERROR level
        # otherwise (a bodyless POST /auth/login would log as an
        # "Unexpected database error").
        raise
    except Exception as e:
        logger.error(f"Unexpected database error: {str(e)}")
        raise
    finally:
        db.close()


@contextmanager
def get_db_session():
    """
    Context manager for database sessions

    Usage:
        with get_db_session() as db:
            user = db.query(User).first()
    """
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except IntegrityError as e:
        db.rollback()
        logger.error(f"Database integrity error: {str(e)}")
        raise DuplicateEntryError(
            entity="Record", identifier="unknown", details={"error": str(e)}
        )
    except OperationalError as e:
        db.rollback()
        logger.error(f"Database operational error: {str(e)}")
        raise DatabaseConnectionError(reason=str(e))
    except Exception as e:
        db.rollback()
        logger.error(f"Unexpected database error: {str(e)}")
        raise DatabaseOperationError(operation="session", reason=str(e))
    finally:
        db.close()


def get_pool_status():
    """
    Get current connection pool status

    Returns:
        dict: Pool statistics including size, checked out connections, etc.
    """
    pool = engine.pool
    return {
        "pool_size": pool.size(),
        "checked_out": pool.checkedout(),
        "overflow": pool.overflow(),
        "status": pool.status(),
    }


def health_check():
    """
    Check database connectivity and health

    Returns:
        dict: Health check results

    Raises:
        DatabaseConnectionError: If database is unreachable
    """
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))

        pool_status = get_pool_status()

        return {"status": "healthy", "database": "connected", "pool": pool_status}
    except OperationalError as e:
        logger.error(f"Database health check failed: {str(e)}")
        raise DatabaseConnectionError(
            reason="Database health check failed", details={"error": str(e)}
        )


if __name__ == "__main__":
    # Run this file directly to create tables
    print("Creating database tables...")
    try:
        init_db()
        print("Done!")

        # Display pool status
        status = get_pool_status()
        print("\nConnection Pool Status:")
        print(f"  Pool Size: {status['pool_size']}")
        print(f"  Checked Out: {status['checked_out']}")
        print(f"  Overflow: {status['overflow']}")
    except Exception as e:
        print(f"❌ Error: {str(e)}")
        raise SystemExit(1)
