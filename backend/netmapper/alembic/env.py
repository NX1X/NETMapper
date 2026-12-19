"""Alembic environment for NETMapper.

Reads ``DATABASE_MIGRATION_URL`` (the owner role), else ``DATABASE_URL``,
from the environment and binds Alembic to the SAME
``Base.metadata`` the application uses (``database.Base``) so autogenerate
sees every model. This intentionally ignores ``[alembic] sqlalchemy.url`` in
``alembic.ini`` (it is left blank) - URL provenance is env-only so prod
secrets never sit in a checked-in file.
"""

from __future__ import annotations

import os
import sys
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from sqlalchemy import engine_from_config, pool

# Make ``backend/`` importable so ``import database`` works whether alembic
# is invoked from the repo root, from ``backend/``, or from inside Docker.
_HERE = Path(__file__).resolve().parent
_BACKEND = _HERE.parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

# Importing ``netmapper.database`` also registers every model on
# Base.metadata (that module defines them all today), so the metadata is
# fully populated before autogenerate runs.
from netmapper.database import Base  # noqa: E402  (sys.path set above)

config = context.config

# Apply alembic.ini logging config when present.
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# Resolve the DB URL from the environment. We override whatever (blank)
# value alembic.ini had so prod secrets never live in a checked-in file.
#
# DATABASE_MIGRATION_URL wins: it is the owner role, which owns the schema
# and may run DDL. DATABASE_URL is the runtime role (SELECT, INSERT, UPDATE,
# DELETE only); it is the fallback for bare metal and single-role setups.
_DATABASE_URL = os.getenv("DATABASE_MIGRATION_URL") or os.getenv("DATABASE_URL")
if not _DATABASE_URL:
    raise RuntimeError(
        "Neither DATABASE_MIGRATION_URL nor DATABASE_URL is set. Alembic "
        "needs one to know which database to migrate (e.g. "
        "postgresql+psycopg://owner:pw@db/netmapper for Compose, or "
        "sqlite:///./netmapper.db for local dev)."
    )
# The config is a ConfigParser with % interpolation: a URL-encoded password
# (``%40`` for ``@``) would raise "invalid interpolation syntax". Doubling
# every % stores the URL unchanged.
config.set_main_option("sqlalchemy.url", _DATABASE_URL.replace("%", "%%"))

# Plugin migrations: add the versions directory of each installed plugin
# (``extensions.migration_paths()``). Each one is its own branch, so
# ``alembic upgrade heads`` applies Core's head and every plugin head. With no
# plugin installed nothing changes. A plugin that fails to load stops the
# migration (fail closed, as at app startup).
from netmapper.plugin_migrations import (  # noqa: E402
    apply_plugin_version_locations,
)

apply_plugin_version_locations(context.script)

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode (emit SQL, no live connection)."""
    url = config.get_main_option("sqlalchemy.url") or ""
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        # Detect column type changes during autogenerate.
        compare_type=True,
        # SQLite needs batch mode for ALTER TABLE; harmless on Postgres.
        render_as_batch=url.startswith("sqlite"),
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode against a live engine."""
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        is_sqlite = connection.dialect.name == "sqlite"
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            render_as_batch=is_sqlite,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
