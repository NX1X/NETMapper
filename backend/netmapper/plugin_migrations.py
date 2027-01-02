"""Run each extension's Alembic history next to Core's.

An extension is a plugin that ships its own Alembic ``versions`` directory and
names it in :meth:`netmapper.extensions.Plugin.migration_paths`. Its history
has its own base (``down_revision = None``) and its own version table,
``alembic_version_ext_<id>`` (hyphens in the id become underscores). Core's
``alembic_version`` table never holds an extension revision, so Core still
migrates and starts after an extension is removed from an installation.

``alembic/env.py`` upgrades Core first. When the command is an upgrade to
``head`` or ``heads``, it then calls :func:`upgrade_extensions`. Other
commands (``downgrade``, ``stamp``, ``current``, ``revision``) see Core only.

Rules for an extension:

* The extension id is its ``id`` attribute, or else its ``name``: lowercase
  letters, digits and single hyphens, starting with a letter.
* Its tables start with :func:`table_prefix`. A migration that creates or
  drops another table is refused.
* It may set ``min_core_revision``: the oldest Core revision it works with.
* Its migrations run in one transaction, so ``autocommit_block()`` is not
  available to them.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any, List, Optional, Set, Tuple

from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.engine import Connection, Engine

from netmapper import extensions
from netmapper.db_self_check import (
    EXTENSION_TABLE_PREFIX,
    EXTENSION_VERSION_TABLE_PREFIX,
    _partition_children,
)

logger = logging.getLogger(__name__)

#: Core's own revisions.
CORE_VERSIONS_DIR = Path(__file__).resolve().parent / "alembic" / "versions"

_EXTENSION_ID_RE = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
# PostgreSQL cuts identifiers at 63 bytes. The longest name made from an id is
# the version table's primary key: "alembic_version_ext_" + id + "_pkc".
_EXTENSION_ID_MAX = 63 - len(EXTENSION_VERSION_TABLE_PREFIX) - len("_pkc")


def validate_extension_id(extension_id: Any) -> str:
    """Return ``extension_id`` if it is safe to build table names from, else
    raise ``RuntimeError``."""
    if (
        not isinstance(extension_id, str)
        or len(extension_id) > _EXTENSION_ID_MAX
        or not _EXTENSION_ID_RE.fullmatch(extension_id)
    ):
        raise RuntimeError(
            f"Invalid extension id {extension_id!r}. Use lowercase letters, "
            "digits and single hyphens, start with a letter, and use at most "
            f"{_EXTENSION_ID_MAX} characters. Refusing to migrate."
        )
    return extension_id


def version_table(extension_id: str) -> str:
    """The Alembic version table of one extension."""
    safe = validate_extension_id(extension_id).replace("-", "_")
    return EXTENSION_VERSION_TABLE_PREFIX + safe


def table_prefix(extension_id: str) -> str:
    """The prefix every table of one extension starts with."""
    safe = validate_extension_id(extension_id).replace("-", "_")
    return f"{EXTENSION_TABLE_PREFIX}{safe}_"


def _with_migrations() -> List[Tuple[str, extensions.Plugin, List[Path]]]:
    """``(id, plugin, folders)`` for each plugin that ships migrations.

    Raises :class:`netmapper.extensions.PluginLoadError` if an installed
    plugin cannot be loaded, and ``RuntimeError`` for a bad or repeated id or
    a directory that does not exist: a migration run must not silently skip
    an extension's schema."""
    out: List[Tuple[str, extensions.Plugin, List[Path]]] = []
    seen: Set[str] = set()
    for plugin in extensions.load_plugins():
        folders: List[Path] = []
        for raw in plugin.migration_paths():
            path = Path(raw).resolve()
            if not path.is_dir():
                raise RuntimeError(
                    f"A plugin names the migration directory {str(raw)!r}, which "
                    "does not exist. Refusing to migrate without it."
                )
            if path not in folders:
                folders.append(path)
        if not folders:
            continue
        extension_id = validate_extension_id(getattr(plugin, "id", None) or plugin.name)
        if extension_id in seen:
            raise RuntimeError(
                f"Two extensions use the id {extension_id!r}. Refusing to migrate."
            )
        seen.add(extension_id)
        out.append((extension_id, plugin, folders))
    return out


def extension_migrations() -> List[Tuple[str, Path]]:
    """``(extension_id, folder)`` for each migration folder of each installed
    extension. Empty for Core alone. See :func:`_with_migrations` for errors."""
    return [
        (extension_id, folder)
        for extension_id, _plugin, folders in _with_migrations()
        for folder in folders
    ]


def _core_revisions(engine: Engine, core_script: ScriptDirectory) -> Set[str]:
    """Every Core revision that is applied to the database."""
    with engine.connect() as connection:
        heads = MigrationContext.configure(connection).get_current_heads()
    if not heads:
        return set()
    return {r.revision for r in core_script.iterate_revisions(heads, "base")}


def _check_min_core_revision(
    extension_id: str, minimum: Optional[str], applied: Set[str]
) -> None:
    if minimum is None or minimum in applied:
        return
    raise RuntimeError(
        f"Extension {extension_id!r} needs Core database revision {minimum!r} "
        "or newer, and this database does not have it. Upgrade NETMapper Core, "
        "or install an extension version made for this Core release. The "
        "extension's migrations did not run."
    )


def _tables(connection: Connection, engine: Engine) -> Set[str]:
    return set(sa_inspect(connection).get_table_names()) - _partition_children(engine)


def _restrict_version_table(connection: Connection, table: str) -> None:
    """PostgreSQL: leave roles other than the owner only SELECT on ``table``,
    as for Core's ``alembic_version`` (migration 0053). ``table`` comes from
    :func:`version_table`, so it holds only ``[a-z0-9_]``."""
    if connection.dialect.name != "postgresql":
        return
    connection.exec_driver_sql(f"""
        DO $$
        DECLARE
            r record;
        BEGIN
            FOR r IN
                SELECT DISTINCT a.grantee
                  FROM pg_class c, aclexplode(c.relacl) a
                 WHERE c.oid = 'public.{table}'::regclass
                   AND a.grantee <> c.relowner
                   AND a.privilege_type IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE')
            LOOP
                EXECUTE 'REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.{table} FROM '
                    || CASE WHEN r.grantee = 0 THEN 'PUBLIC'
                            ELSE quote_ident(pg_get_userbyid(r.grantee)) END;
            END LOOP;
        END
        $$;
        """)  # nosec B608


def _upgrade_one(
    engine: Engine,
    core_script: ScriptDirectory,
    extension_id: str,
    folders: List[Path],
) -> None:
    script = ScriptDirectory(
        str(core_script.dir), version_locations=[str(f) for f in folders]
    )
    table = version_table(extension_id)
    prefix = table_prefix(extension_id)

    def upgrade(heads: Any, _context: MigrationContext) -> Any:
        return script._upgrade_revs("heads", heads)

    # One transaction per extension: on PostgreSQL a failure or a refused
    # table leaves this extension's schema as it was.
    with engine.begin() as connection:
        migration_context = MigrationContext.configure(
            connection,
            opts={
                "fn": upgrade,
                "script": script,
                "version_table": table,
                "render_as_batch": engine.dialect.name == "sqlite",
            },
        )
        before = _tables(connection, engine)
        with Operations.context(migration_context):
            migration_context.run_migrations()
        changed = before ^ _tables(connection, engine)
        foreign = sorted(t for t in changed - {table} if not t.startswith(prefix))
        if foreign:
            raise RuntimeError(
                f"Extension {extension_id!r} created or dropped tables outside "
                f"its prefix {prefix!r}: {', '.join(foreign)}. Refusing its "
                "migrations."
            )
        _restrict_version_table(connection, table)


def upgrade_extensions(engine: Engine, core_script: ScriptDirectory) -> None:
    """Upgrade every installed extension's history to its heads.

    Call it after Core's migrations. ``core_script`` is Core's
    ``ScriptDirectory``. Does nothing without extension migrations."""
    found = _with_migrations()
    if not found:
        return
    applied = _core_revisions(engine, core_script)
    for extension_id, plugin, folders in found:
        _check_min_core_revision(
            extension_id, getattr(plugin, "min_core_revision", None), applied
        )
        logger.info("Upgrading the database tables of extension %s", extension_id)
        _upgrade_one(engine, core_script, extension_id, folders)
