"""Add plugin migration directories to Alembic.

A plugin ships its own Alembic ``versions`` directory and names it in
:meth:`netmapper.extensions.Plugin.migration_paths`. Every revision in it
must sit on the plugin's own branch label, so Core's history keeps one head
and ``alembic upgrade heads`` applies both.

``alembic/env.py`` calls :func:`apply_plugin_version_locations` before it
runs any migration. Alembic builds its ``ScriptDirectory`` before env.py
runs, so the extra locations are set on that object and its revision map is
rebuilt. Commands that do not run env.py (``alembic heads``,
``alembic history``) see Core's revisions only.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, List

from alembic.script.revision import RevisionMap

from netmapper import extensions

#: Core's own revisions.
CORE_VERSIONS_DIR = Path(__file__).resolve().parent / "alembic" / "versions"


def version_locations() -> List[str]:
    """Core's versions directory first, then each plugin directory once.

    Raises :class:`netmapper.extensions.PluginLoadError` if an installed
    plugin cannot be loaded, and ``RuntimeError`` if a plugin names a
    directory that does not exist: a migration run must not silently skip
    a plugin's schema."""
    out = [str(CORE_VERSIONS_DIR)]
    for raw in extensions.migration_paths():
        path = Path(raw).resolve()
        if not path.is_dir():
            raise RuntimeError(
                f"A plugin names the migration directory {raw!r}, which does "
                "not exist. Refusing to migrate without it."
            )
        if str(path) not in out:
            out.append(str(path))
    return out


def apply_plugin_version_locations(script: Any) -> List[str]:
    """Point an Alembic ``ScriptDirectory`` at Core's and every plugin's
    versions directories. Returns the list. Without plugins it leaves the
    object as it is, so Core alone behaves exactly as before."""
    locations = version_locations()
    if len(locations) == 1:
        return locations
    script.version_locations = locations
    # ``_version_locations`` is a memoized property computed from the list
    # above; drop a cached value, then rebuild the revision map from scratch.
    script.__dict__.pop("_version_locations", None)
    script.revision_map = RevisionMap(script._load_revisions)
    return locations
