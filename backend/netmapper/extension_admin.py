"""The routes that list extensions and turn them on or off.

``GET /admin/extensions`` and ``GET /admin/extensions/{ext_id}`` show every
extension that Core knows: the installed, allowlisted ones (read from their
manifests, without an import) and the removed ones that still have a state row.
``POST .../enable`` and ``.../disable`` need an admin with a web session and a
CSRF token; API tokens are refused. Each call writes an audit row in the same
transaction, also when Core refuses it. ``GET /extensions`` tells the UI of
any signed-in user which extensions are on.

"On" acts at the next restart. The state is in ``netmapper.extension_state``.
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Dict, List, Mapping, Optional, Set, Tuple

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from netmapper import database, extension_state, extensions, secrets_provider
from netmapper import scheduler as scan_scheduler
from netmapper.api_datetime import ApiModel
from netmapper.audit import write_audit
from netmapper.auth import (
    get_current_user,
    require_admin,
    require_cookie_session,
    require_csrf,
)
from netmapper.database import User, get_db
from netmapper.exceptions import APIError
from netmapper.extension_manifest import ExtensionManifest
from netmapper.request_utils import _request_ip

router = APIRouter(tags=["extensions"])


class ExtensionData(ApiModel):
    """What the manifest says about data, in plain words."""

    reads: str
    sends: str


class ExtensionProvides(ApiModel):
    """What the manifest says the extension adds."""

    route_prefixes: List[str]
    permissions: List[str]
    token_scopes: List[str]
    channel_kinds: List[str]
    audit_formats: List[str]
    secrets_providers: List[str]
    scheduler_coordinator: bool
    jobs: List[str]
    ui: bool


class ExtensionInfo(ApiModel):
    """One extension. For one that is no longer installed, only the id, the
    last version and interface, the state and the times are known."""

    id: str
    name: str
    summary: str
    version: str
    interface: str
    installed: bool
    enabled: bool
    #: Named by ``NETMAPPER_EXTENSIONS_DISABLED``.
    killed: bool
    #: Imported by the worker that answered.
    loaded: bool
    requires: List[str]
    critical: bool
    data: Optional[ExtensionData] = None
    provides: Optional[ExtensionProvides] = None
    first_seen_at: Optional[datetime] = None
    last_seen_at: Optional[datetime] = None
    #: The last time an admin turned it on or off.
    changed_at: Optional[datetime] = None
    #: A restart would load, or stop loading, this extension.
    restart_needed: bool


class ExtensionList(ApiModel):
    extensions: List[ExtensionInfo]


class EnabledExtension(ApiModel):
    id: str
    version: str


class EnabledExtensionList(ApiModel):
    extensions: List[EnabledExtension]


def _installed() -> Dict[str, ExtensionManifest]:
    """The manifests of the installed, allowlisted extensions. Imports none."""
    return {e.id: e.manifest for e in extensions.migration_extensions()}


def _loaded_ids() -> Set[str]:
    return {e.id for e in extensions.get_plugins()}


def _would_load(
    extension_id: str,
    installed: Mapping[str, ExtensionManifest],
    states: Mapping[str, bool],
    killed: frozenset,
    seen: Tuple[str, ...] = (),
) -> bool:
    """True if a restart would import the extension."""
    manifest = installed.get(extension_id)
    if (
        manifest is None
        or extension_id in killed
        or extension_id in seen
        or not states.get(extension_id)
    ):
        return False
    return all(
        _would_load(needed, installed, states, killed, seen + (extension_id,))
        for needed in manifest.requires
    )


def _describe_all(db: Session) -> Dict[str, ExtensionInfo]:
    """Every installed or known extension, by id."""
    installed = _installed()
    rows = {row.id: row for row in db.query(database.ExtensionModule)}
    states = {key: row.enabled for key, row in rows.items()}
    loaded = _loaded_ids()
    killed = extensions.killed_extension_ids()
    out: Dict[str, ExtensionInfo] = {}
    for extension_id in sorted(set(installed) | set(rows)):
        manifest = installed.get(extension_id)
        row = rows.get(extension_id)
        info = ExtensionInfo(
            id=extension_id,
            name=extension_id,
            summary="",
            version=row.last_version if row else "",
            interface=row.interface if row else "",
            installed=manifest is not None,
            enabled=states.get(extension_id, False),
            killed=extension_id in killed,
            loaded=extension_id in loaded,
            requires=[],
            critical=False,
            first_seen_at=row.first_seen_at if row else None,
            last_seen_at=row.last_seen_at if row else None,
            changed_at=row.changed_at if row else None,
            restart_needed=_would_load(extension_id, installed, states, killed)
            != (extension_id in loaded),
        )
        if manifest is not None:
            info.name = manifest.name
            info.summary = manifest.summary
            info.version = manifest.version
            info.interface = manifest.interface
            info.requires = list(manifest.requires)
            info.critical = manifest.critical
            info.data = ExtensionData(
                reads=manifest.data_reads, sends=manifest.data_sends
            )
            info.provides = ExtensionProvides(
                route_prefixes=list(manifest.route_prefixes),
                permissions=[key for key, _ in manifest.permissions],
                token_scopes=list(manifest.token_scopes),
                channel_kinds=list(manifest.channel_kinds),
                audit_formats=list(manifest.audit_formats),
                secrets_providers=list(manifest.secrets_providers),
                scheduler_coordinator=manifest.scheduler_coordinator,
                jobs=list(manifest.jobs),
                ui=manifest.ui,
            )
        out[extension_id] = info
    return out


def _find(db: Session, extension_id: str) -> ExtensionInfo:
    info = _describe_all(db).get(extension_id)
    if info is None:
        raise APIError(404, "Extension not found", code="extension_not_found")
    return info


def _critical_in_use(manifest: ExtensionManifest) -> Optional[str]:
    """Why the configuration still needs this extension, or None."""
    provider = os.environ.get(secrets_provider.ENV_PROVIDER, "").lower().strip()
    if provider in manifest.secrets_providers:
        return (
            f"{secrets_provider.ENV_PROVIDER} names the secrets provider "
            f"{provider!r} of {manifest.id}. Change it and restart first."
        )
    if manifest.scheduler_coordinator and scan_scheduler.is_active_active_enabled():
        return (
            f"{scan_scheduler.ENV_ACTIVE_ACTIVE} is true and needs the scheduler "
            f"coordinator of {manifest.id}. Turn it off and restart first."
        )
    return None


def _refusal(db: Session, info: ExtensionInfo, enabled: bool) -> Optional[str]:
    """Why Core refuses to set the state of ``info`` to ``enabled``, or None."""
    if info.enabled == enabled:
        return None
    installed = _installed()
    requires = {key: m.requires for key, m in installed.items()}
    states = extension_state.enabled_states(db)
    if enabled:
        if not info.installed:
            return f"{info.id} is not installed."
        return extension_state.enable_refusal(info.id, requires, states)
    reason = extension_state.disable_refusal(info.id, requires, states)
    if reason is None and info.id in installed:
        reason = _critical_in_use(installed[info.id])
    return reason


def _change(
    db: Session, request: Request, user: User, extension_id: str, enabled: bool
) -> ExtensionInfo:
    info = _find(db, extension_id)
    reason = _refusal(db, info, enabled)
    verb = "enable" if enabled else "disable"
    context: Dict[str, object] = {"version": info.version}
    if reason is not None:
        action = f"extension.{verb}_refused"
        context["reason"] = reason
    else:
        action = f"extension.{verb}d"
        context["changed"] = info.enabled != enabled
        if context["changed"]:
            extension_state.set_enabled(db, info.id, enabled, user.id)
    write_audit(
        db,
        actor=user,
        action=action,
        target_type="extension",
        target_id=info.id,
        context=context,
        request_ip=_request_ip(request),
    )
    db.commit()
    if reason is not None:
        raise APIError(409, reason, code=f"extension_{verb}_refused")
    return _find(db, extension_id)


@router.get("/admin/extensions", response_model=ExtensionList)
def list_extensions(
    db: Session = Depends(get_db), _admin: User = Depends(require_admin)
) -> ExtensionList:
    """Every installed or known extension."""
    return ExtensionList(extensions=list(_describe_all(db).values()))


@router.get("/admin/extensions/{ext_id}", response_model=ExtensionInfo)
def get_extension(
    ext_id: str,
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> ExtensionInfo:
    """One extension."""
    return _find(db, ext_id)


@router.post(
    "/admin/extensions/{ext_id}/enable",
    response_model=ExtensionInfo,
    dependencies=[Depends(require_csrf), Depends(require_cookie_session)],
)
def enable_extension(
    ext_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> ExtensionInfo:
    """Turn an extension on. It is imported at the next restart."""
    return _change(db, request, admin, ext_id, True)


@router.post(
    "/admin/extensions/{ext_id}/disable",
    response_model=ExtensionInfo,
    dependencies=[Depends(require_csrf), Depends(require_cookie_session)],
)
def disable_extension(
    ext_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> ExtensionInfo:
    """Turn an extension off."""
    return _change(db, request, admin, ext_id, False)


@router.get("/extensions", response_model=EnabledExtensionList)
def list_enabled_extensions(
    _user: User = Depends(get_current_user),
) -> EnabledExtensionList:
    """The extensions that are on and loaded, for the UI."""
    states = extension_state.enabled_states()
    return EnabledExtensionList(
        extensions=[
            EnabledExtension(id=e.id, version=str(e.version))
            for e in sorted(extensions.get_plugins(), key=lambda e: e.id)
            if states.get(e.id)
        ]
    )
