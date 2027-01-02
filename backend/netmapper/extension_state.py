"""The on/off state of extensions, in the ``extension_modules`` table.

The loader (``netmapper.extensions``) calls :func:`sync_installed` before it
imports anything. Readers of the state at run time use :func:`enabled_states`,
which is cached per process for :data:`CACHE_TTL_SECONDS`. A change through
:func:`set_enabled` clears the cache of the worker that made it; the other
workers see it when their cache expires.

The dependency checks are pure functions. They return the reason for a
refusal, or None. The caller writes the audit row.
"""

from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timezone
from typing import Dict, Mapping, Optional, Sequence

import sqlalchemy as sa
from sqlalchemy import event
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from netmapper import database
from netmapper.extension_manifest import ExtensionManifest

logger = logging.getLogger(__name__)

#: ``system_settings`` key that migration 0066 writes.
SEED_MODE_KEY = "extension_seed_mode"
SEED_FRESH = "fresh"
SEED_UPGRADE = "upgrade"

CACHE_TTL_SECONDS = 30.0


class StateUnavailable(RuntimeError):
    """The state cannot be read or written.

    ``unreachable`` is False if the table does not exist yet (the migrations
    have not run), and True for every other database error."""

    def __init__(self, message: str, *, unreachable: bool) -> None:
        super().__init__(message)
        self.unreachable = unreachable


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ---------------------------------------------------------------------------
# First sight and each start
# ---------------------------------------------------------------------------


def initial_state(seed_mode: str, default_enabled: bool, named_by_env: bool) -> bool:
    """The state of an extension that Core sees for the first time."""
    return named_by_env or default_enabled or seed_mode == SEED_UPGRADE


def _sync(
    db: Session,
    manifests: Sequence[ExtensionManifest],
    env_enabled: frozenset,
) -> Dict[str, bool]:
    from netmapper.audit import write_audit  # noqa: PLC0415

    seed = db.get(database.SystemSettings, SEED_MODE_KEY)
    # No row (a database made without the migration): the careful choice.
    seed_mode = seed.value if seed and seed.value else SEED_FRESH
    now = _now()
    # "upgrade" counts for one sync only, so that an extension which appears
    # later does not start on by itself. Same transaction as the rows.
    if seed_mode == SEED_UPGRADE:
        seed.value = SEED_FRESH
        logger.info(
            "Extension state: first sync after the upgrade. Extensions that "
            "appear later start off unless default_enabled or named."
        )
    states: Dict[str, bool] = {}
    for manifest in manifests:
        row = db.get(database.ExtensionModule, manifest.id)
        first_sight = row is None
        if first_sight:
            row = database.ExtensionModule(
                id=manifest.id,
                enabled=initial_state(
                    seed_mode, manifest.default_enabled, manifest.id in env_enabled
                ),
                first_seen_at=now,
            )
            db.add(row)
        row.last_seen_at = now
        row.last_version = manifest.version[:255]
        row.interface = manifest.interface
        row.manifest_sha256 = manifest.sha256
        # Flush before the audit row: write_audit would swallow the error.
        db.flush()
        if first_sight:
            write_audit(
                db,
                actor_username="system",
                action="extension.first_seen",
                target_type="extension",
                target_id=manifest.id,
                context={
                    "enabled": row.enabled,
                    "version": row.last_version,
                    "seed_mode": seed_mode,
                },
            )
        states[manifest.id] = row.enabled
    db.commit()
    return states


def sync_installed(
    manifests: Sequence[ExtensionManifest], env_enabled: frozenset
) -> Dict[str, bool]:
    """Record the installed extensions and return ``{id: enabled}``.

    An extension without a row gets one (see :func:`initial_state`) and an
    ``extension.first_seen`` audit row. ``env_enabled`` counts only then.
    Every call updates the last seen time, version, interface and manifest
    hash. The first call on an upgraded install changes the seed mode from
    ``upgrade`` to ``fresh``, also when ``manifests`` is empty. Raises
    :class:`StateUnavailable`."""
    try:
        with database.SessionLocal() as db:
            table = database.ExtensionModule.__tablename__
            if not sa.inspect(db.connection()).has_table(table):
                raise StateUnavailable(
                    f"the table {table} does not exist yet", unreachable=False
                )
            try:
                states = _sync(db, manifests, env_enabled)
            except IntegrityError:
                # Another worker added the same rows at the same time.
                db.rollback()
                states = _sync(db, manifests, env_enabled)
    except SQLAlchemyError as exc:
        # The type only: the message can hold the database URL.
        raise StateUnavailable(
            f"database error ({type(exc).__name__})", unreachable=True
        ) from exc
    # If the next refresh fails, the readers still have what this sync read.
    _cache.update(states)
    invalidate_cache()
    return states


# ---------------------------------------------------------------------------
# Cached reads
# ---------------------------------------------------------------------------

_cache: Dict[str, bool] = {}
_cache_loaded_at: float = 0.0


def invalidate_cache() -> None:
    """Force the next read to go back to the database."""
    global _cache_loaded_at
    _cache_loaded_at = 0.0


def _query(db: Session) -> Dict[str, bool]:
    model = database.ExtensionModule
    return {key: bool(value) for key, value in db.query(model.id, model.enabled)}


def enabled_states(db: Optional[Session] = None) -> Dict[str, bool]:
    """``{id: enabled}`` of every extension that Core has seen.

    With ``db``, read through that session without the cache. Without it, use
    the cache. If a refresh fails, the last values that were read stay."""
    global _cache, _cache_loaded_at
    if db is not None:
        return _query(db)
    now = time.monotonic()
    if _cache_loaded_at and (now - _cache_loaded_at) < CACHE_TTL_SECONDS:
        return dict(_cache)
    try:
        with database.SessionLocal() as session:
            _cache = _query(session)
    except SQLAlchemyError:
        logger.warning("Could not read the extension state", exc_info=True)
    _cache_loaded_at = now
    return dict(_cache)


# ---------------------------------------------------------------------------
# Changes
# ---------------------------------------------------------------------------


def _invalidate_after_commit(_session: Session) -> None:
    invalidate_cache()


def set_enabled(
    db: Session, extension_id: str, enabled: bool, user_id: Optional[int]
) -> "database.ExtensionModule":
    """Turn an extension on or off in the caller's transaction.

    The caller runs the dependency check first, writes the audit row and
    commits. The commit clears this worker's cache. Raises ``LookupError``
    for an extension that Core has never seen."""
    row = db.get(database.ExtensionModule, extension_id)
    if row is None:
        raise LookupError(f"unknown extension: {extension_id!r}")
    row.enabled = enabled
    row.enabled_by = user_id
    row.changed_at = _now()
    db.flush()
    event.listen(db, "after_commit", _invalidate_after_commit, once=True)
    return row


# ---------------------------------------------------------------------------
# Critical extensions
# ---------------------------------------------------------------------------


def critical_refusal(manifest: ExtensionManifest) -> Optional[str]:
    """Why a critical extension cannot be turned off now, or None.

    A secrets provider or a scheduler coordinator cannot change while the app
    runs, so "off" is refused while the configuration uses it."""
    from netmapper import scheduler, secrets_provider  # noqa: PLC0415

    variable = secrets_provider.ENV_PROVIDER
    provider = os.environ.get(variable, "").lower().strip()
    if provider in manifest.secrets_providers:
        return (
            f"{manifest.id} provides the secrets provider in use. Change "
            f"{variable} and restart first."
        )
    if manifest.scheduler_coordinator and scheduler.is_active_active_enabled():
        return (
            f"{manifest.id} coordinates the scheduler. Turn off "
            f"{scheduler.ENV_ACTIVE_ACTIVE} and restart first."
        )
    return None


# ---------------------------------------------------------------------------
# Dependency checks
# ---------------------------------------------------------------------------


def enable_refusal(
    extension_id: str,
    requires: Mapping[str, Sequence[str]],
    states: Mapping[str, bool],
) -> Optional[str]:
    """Why ``extension_id`` cannot be turned on, or None.

    ``requires`` is ``{id: required ids}`` of the installed extensions and
    ``states`` is ``{id: enabled}``."""
    off = sorted(
        needed
        for needed in requires.get(extension_id, ())
        if needed not in requires or not states.get(needed)
    )
    if not off:
        return None
    return f"{extension_id} requires {', '.join(off)}. Turn that on first."


def disable_refusal(
    extension_id: str,
    requires: Mapping[str, Sequence[str]],
    states: Mapping[str, bool],
) -> Optional[str]:
    """Why ``extension_id`` cannot be turned off, or None. The arguments are
    those of :func:`enable_refusal`."""
    users = sorted(
        other
        for other, needed in requires.items()
        if extension_id in needed and states.get(other)
    )
    if not users:
        return None
    return f"{extension_id} is required by {', '.join(users)}. Turn that off first."
