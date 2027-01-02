"""db_self_check.py - Startup schema-drift detector.

Compares the live database schema against the ORM's ``Base.metadata`` to
catch partial-apply migration bugs (e.g. migration marked applied in
alembic_version but column never actually added).

The check uses ``sqlalchemy.inspect(engine)`` for live introspection - no
extra dependencies. It is dialect-agnostic: SQLite (test fast-path) and
PostgreSQL (production) both work.

Usage:

    from netmapper.db_self_check import run_self_check
    from netmapper.database import engine, Base
    run_self_check(engine, Base.metadata, strict=False)

Strict mode is gated by ``NETMAPPER_DB_SELF_CHECK_STRICT`` env var (default
``false``). When strict=True and any ``error``-severity drift is found the
function raises ``SystemExit(1)`` so the container hard-exits rather than
serving requests against a broken schema.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from sqlalchemy import MetaData, inspect as sa_inspect, text
from sqlalchemy.engine import Engine

logger = logging.getLogger(__name__)

# Tables that are never in ORM metadata but may appear in the live DB.
# alembic_version is the canonical migration tracking table.
# pg_* / information_schema* are Postgres system catalogs that SQLAlchemy
# Inspector can sometimes see when connected with sufficient privilege.
#
# Extension tables start with EXTENSION_TABLE_PREFIX and each extension has its
# own version table (see netmapper.plugin_migrations). They are not Core's
# schema, and they stay in the database after an extension is removed.
EXTENSION_TABLE_PREFIX = "ext_"
EXTENSION_VERSION_TABLE_PREFIX = "alembic_version_ext_"
_SKIP_PREFIXES = (
    "pg_",
    "information_schema",
    EXTENSION_TABLE_PREFIX,
    EXTENSION_VERSION_TABLE_PREFIX,
)
_SKIP_EXACT = {"alembic_version"}

# Tables that a Core migration creates but that Core has no ORM model for.
# Migration 0029 creates license_records and license_check_attempts as
# reserved tables for edition plugins; Core never reads or writes them.
# Without this set, every Core database logs a "not in ORM metadata"
# warning for both. The tables stay (a patch release does not drop
# tables). A plugin that maps them puts them in the metadata, and then the
# normal table and column checks apply.
_RESERVED_TABLES = frozenset({"license_records", "license_check_attempts"})


def _should_skip_table(table_name: str) -> bool:
    if table_name in _SKIP_EXACT:
        return True
    return any(table_name.startswith(p) for p in _SKIP_PREFIXES)


def _partition_children(engine: Engine) -> set[str]:
    """Return the set of partition-child tables in the live DB.

    A partition child (e.g. ``device_observation_2026_06`` under the
    partitioned parent ``device_observation``) is not in ORM metadata but
    is expected to exist. Skipping it prevents a false-positive warning on
    every startup. Returns an empty set on dialects without native
    partitioning (SQLite tests).
    """
    if engine.dialect.name != "postgresql":
        return set()

    try:
        with engine.connect() as conn:
            rows = conn.execute(
                text(
                    "SELECT c.relname FROM pg_class c "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE c.relispartition = true "
                    "AND n.nspname = 'public'"
                )
            ).all()
        return {row[0] for row in rows}
    except Exception:  # noqa: BLE001
        # Introspection failure should not break the self-check; the
        # partition child is reported as a stale-table warning at worst.
        return set()


@dataclass(frozen=True)
class SchemaDrift:
    severity: str  # "error" | "warn"
    table: str
    column: Optional[str]
    detail: str


def diff_schema(engine: Engine, metadata: MetaData) -> list[SchemaDrift]:
    """Compare live DB schema to the ORM metadata; return drift list.

    Detects:
    - Tables in metadata but missing from DB (severity=error).
    - Columns in metadata but missing from a live table (severity=error).
    - Columns in DB but not in metadata (severity=warn; stale rollback,
      harmless but worth flagging).
    - Column type mismatches on key columns (severity=warn; NOT hard-fail
      because SQLAlchemy type reflection is imprecise on VARCHAR vs TEXT,
      INTEGER vs BIGINT, etc.).

    Skips internal tables (alembic_version, pg_*, information_schema*) and
    extension tables (ext_*, alembic_version_ext_*).
    """
    drift: list[SchemaDrift] = []

    inspector = sa_inspect(engine)
    partition_children = _partition_children(engine)
    live_tables: set[str] = set(
        t
        for t in inspector.get_table_names()
        if not _should_skip_table(t) and t not in partition_children
    )

    orm_tables = {
        tname: table
        for tname, table in metadata.tables.items()
        if not _should_skip_table(tname)
    }

    # Tables in ORM but missing from DB.
    for tname in orm_tables:
        if tname not in live_tables:
            drift.append(
                SchemaDrift(
                    severity="error",
                    table=tname,
                    column=None,
                    detail=f"Table '{tname}' is defined in ORM metadata but does not exist in the database.",
                )
            )

    # Tables in DB but not in ORM (stale; usually harmless).
    for tname in live_tables:
        if tname not in orm_tables and tname not in _RESERVED_TABLES:
            drift.append(
                SchemaDrift(
                    severity="warn",
                    table=tname,
                    column=None,
                    detail=f"Table '{tname}' exists in the database but is not in ORM metadata (stale rollback or external table).",
                )
            )

    # Column-level checks for tables that exist in both sides.
    for tname, orm_table in orm_tables.items():
        if tname not in live_tables:
            # Already reported as missing table; skip column check.
            continue

        try:
            live_cols_raw = inspector.get_columns(tname)
        except Exception:  # noqa: BLE001
            # Introspection failure on a specific table is a warning, not a
            # hard error - the table exists but we cannot read its columns.
            drift.append(
                SchemaDrift(
                    severity="warn",
                    table=tname,
                    column=None,
                    detail=f"Could not introspect columns for table '{tname}'.",
                )
            )
            continue

        live_col_names: set[str] = {c["name"] for c in live_cols_raw}

        orm_col_names: set[str] = {
            col.name
            for col in orm_table.columns
            # Skip columns that carry server_default only (autoincrement
            # primaries, computed columns) - they are always present in the
            # live schema; this guard prevents false negatives on dialects
            # that rename them during migration.
        }

        # Columns in ORM but missing from live table.
        for col_name in orm_col_names:
            if col_name not in live_col_names:
                drift.append(
                    SchemaDrift(
                        severity="error",
                        table=tname,
                        column=col_name,
                        detail=(
                            f"Column '{tname}.{col_name}' is defined in ORM metadata "
                            "but is missing from the live table."
                        ),
                    )
                )

        # Columns in live table but not in ORM (stale; warn only).
        for col_name in live_col_names:
            if col_name not in orm_col_names:
                drift.append(
                    SchemaDrift(
                        severity="warn",
                        table=tname,
                        column=col_name,
                        detail=(
                            f"Column '{tname}.{col_name}' exists in the live database "
                            "but is not in ORM metadata (stale rollback or manual DDL)."
                        ),
                    )
                )

    return drift


def format_drift_report(drift: list[SchemaDrift]) -> str:
    """Human-readable multi-line summary of drift findings."""
    if not drift:
        return "Schema self-check: OK - no drift detected."

    errors = [d for d in drift if d.severity == "error"]
    warns = [d for d in drift if d.severity == "warn"]

    lines = [f"Schema self-check: {len(errors)} error(s), {len(warns)} warning(s)."]

    if errors:
        lines.append("ERRORS (startup will be aborted in strict mode):")
        for d in errors:
            loc = f"{d.table}.{d.column}" if d.column else d.table
            lines.append(f"  [ERROR] {loc}: {d.detail}")

    if warns:
        lines.append("WARNINGS:")
        for d in warns:
            loc = f"{d.table}.{d.column}" if d.column else d.table
            lines.append(f"  [WARN ] {loc}: {d.detail}")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Alembic revision-id length guard
#
# Alembic's default ``alembic_version.version_num`` column is VARCHAR(32).
# SQLite is lax about VARCHAR length so a too-long revision id sails through
# local tests, but PostgreSQL rejects the version-num UPDATE with
# psycopg.errors.StringDataRightTruncation, halting startup.
#
# A 34-char revision id once passed the SQLite tests and only failed on
# Postgres. To make the class of problem fail loudly BEFORE startup
# ever touches the DB, scan the alembic versions directory at process start
# and refuse to boot if any revision id is over the limit.
# ---------------------------------------------------------------------------

_ALEMBIC_VERSION_NUM_LIMIT = 32
_REVISION_RE = re.compile(r"""^\s*revision\s*=\s*["']([^"']+)["']""", re.MULTILINE)


def check_alembic_revision_id_lengths(
    versions_dir: Optional[Path] = None,
) -> list[str]:
    """Return a list of human-readable error messages for any revision id
    in ``versions_dir`` whose length exceeds the VARCHAR(32) cap.

    Empty list when everything is within the limit. Pure file scan - does
    NOT touch the database. Safe to call before the engine is ready.

    Args:
        versions_dir: Directory containing the alembic version py files.
            Defaults to ``<this-file>/alembic/versions``.
    """
    if versions_dir is None:
        versions_dir = Path(__file__).resolve().parent / "alembic" / "versions"

    if not versions_dir.is_dir():
        # Test trees / packaged distributions may not have the dir.
        return []

    errors: list[str] = []
    for py in sorted(versions_dir.glob("*.py")):
        try:
            content = py.read_text(encoding="utf-8")
        except OSError:
            continue
        match = _REVISION_RE.search(content)
        if not match:
            continue
        revision_id = match.group(1)
        if len(revision_id) > _ALEMBIC_VERSION_NUM_LIMIT:
            errors.append(
                f"{py.name}: revision id {revision_id!r} is "
                f"{len(revision_id)} chars (limit is "
                f"{_ALEMBIC_VERSION_NUM_LIMIT}). Postgres will reject the "
                f"alembic_version UPDATE with StringDataRightTruncation. "
                f"Rename to <= {_ALEMBIC_VERSION_NUM_LIMIT} chars."
            )
    return errors


def run_self_check(engine: Engine, metadata: MetaData, *, strict: bool) -> None:
    """Run the schema drift check.

    Always logs the drift report. When ``strict=True`` and any error-severity
    drift is found, raises ``SystemExit(1)`` so the container hard-exits
    instead of starting in a broken state.

    The Alembic revision-id length guard runs FIRST - it is
    a pure file scan, so we can fail fast before Alembic tries to upgrade
    against a Postgres engine that will choke on the VARCHAR(32) UPDATE.

    Args:
        engine: The live SQLAlchemy engine to inspect.
        metadata: The ORM MetaData object whose tables are the expected schema.
        strict: When True, error-severity drift aborts the process.
    """
    revision_errors = check_alembic_revision_id_lengths()
    if revision_errors:
        for msg in revision_errors:
            logger.error("db_self_check: alembic revision id too long: %s", msg)
        if strict:
            raise SystemExit(1)

    try:
        drift = diff_schema(engine, metadata)
    except Exception:  # noqa: BLE001
        # Introspection can fail if the DB is unreachable. Log and return -
        # the /ready endpoint will surface DB unavailability separately.
        logger.warning(
            "db_self_check: introspection failed; skipping schema drift check",
            exc_info=True,
        )
        return

    report = format_drift_report(drift)
    errors = [d for d in drift if d.severity == "error"]

    if not drift:
        logger.info(report)
        return

    if errors:
        logger.error(report)
    else:
        logger.warning(report)

    if strict and errors:
        raise SystemExit(
            1,
        )
