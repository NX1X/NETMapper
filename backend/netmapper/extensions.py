"""The extension interface, version "2".

NETMapper Core runs with no extensions. An extension package installs next to
Core, ships a ``netmapper-extension.toml`` manifest and advertises one object in
the ``netmapper.extensions`` entry-point group::

    [project.entry-points."netmapper.extensions"]
    demo-export = "demo_export.extension:extension"

That object subclasses :class:`Extension`. Core calls its hooks with an
:class:`ExtensionContext` and consults the registries below wherever behavior is
extensible. Core never imports an extension package by name. The public
description is ``docs/extensions/interface.md``.

Only allowlisted distributions load: ``NETMAPPER_EXTENSION_ALLOWLIST`` and the
older ``NETMAPPER_PLUGIN_ALLOWLIST`` (comma-separated distribution names, both
count). The allowlist is empty by default: deny by default, Core loads nothing.
A distribution that is not on the list is never imported, so an installed
package (for example a compromised dependency) cannot run code in Core just by
advertising the entry point. ``NETMAPPER_EXTENSIONS_DISABLED`` (comma-separated
extension ids) is the kill switch: Core does not import the named extensions.
These are environment-only values (see ``settings_registry``): extensions load
before a database exists.

Core reads every manifest before it imports anything. The manifest limits what
the extension may register.

Core imports only the extensions that are on. The state is in the database
(see ``netmapper.extension_state``). If Core cannot read it, it imports none.
``NETMAPPER_EXTENSIONS_ENABLED`` (ids) turns extensions on when Core sees them
for the first time.

Extensions add, never replace. A registry refuses a name that Core already
provides, logs an error and raises ``ValueError``.

Fail closed: an extension that is allowlisted, installed, on and not killed
but cannot be loaded aborts startup. Silently starting without it would run the
deployment without features and checks the operator installed. For the same
reason ``NETMAPPER_DISABLE_PLUGINS`` is honoured only together with
``NETMAPPER_TESTING=1``.

The checks on registrations, routes and the app catch mistakes and keep the
contract. They are not a sandbox: an extension runs in Core's process.

The names of interface "1" (``Plugin``, ``PLUGIN_API_VERSION``, the
``netmapper.plugins`` group) stay as aliases in the 0.5.x releases.

This module imports nothing from the rest of ``netmapper`` at import time
(``extension_manifest`` is a leaf too), so any Core module can import it
without cycles.
"""

from __future__ import annotations

import functools
import inspect
import logging
import os
import re
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path
from typing import (
    Any,
    Awaitable,
    Callable,
    Dict,
    Iterator,
    List,
    Mapping,
    NoReturn,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from netmapper.extension_manifest import (
    INTERFACE_VERSION,
    ExtensionManifest,
    ManifestError,
    read_manifest,
)

logger = logging.getLogger(__name__)

ENTRY_POINT_GROUP = "netmapper.extensions"
#: The group of interface "1". Read in 0.5.x, with a deprecation warning.
LEGACY_ENTRY_POINT_GROUP = "netmapper.plugins"
ENV_DISABLE = "NETMAPPER_DISABLE_PLUGINS"
ENV_TESTING = "NETMAPPER_TESTING"
ENV_ALLOWLIST = "NETMAPPER_PLUGIN_ALLOWLIST"
ENV_EXTENSION_ALLOWLIST = "NETMAPPER_EXTENSION_ALLOWLIST"
ENV_KILL = "NETMAPPER_EXTENSIONS_DISABLED"
#: Extension ids that start on. Counts on first sight only.
ENV_ENABLE = "NETMAPPER_EXTENSIONS_ENABLED"

#: Distribution names Core loads when both allowlist variables are unset or
#: empty: none.
DEFAULT_PLUGIN_ALLOWLIST: tuple = ()

CORE_EDITION = "core"

#: Names that Core provides itself. An extension may add other names to these
#: registries, but never one of these. Keep them equal to
#: ``main._ALL_KNOWN_CHANNEL_KINDS``, ``main._AUDIT_EXPORT_FORMATS``,
#: ``api_tokens.VALID_SCOPES`` and the built-ins of
#: ``secrets_provider.get_active_provider``; a test checks.
CORE_NOTIFICATION_CHANNEL_KINDS = frozenset(
    {
        "email",
        "webhook",
        "slack",
        "teams",
        "telegram",
        "discord",
        "mattermost",
        "pagerduty",
        "opsgenie",
    }
)
CORE_AUDIT_EXPORT_FORMATS = frozenset({"csv"})
CORE_SECRETS_PROVIDERS = frozenset({"env", "file"})
CORE_TOKEN_SCOPES = frozenset({"read", "write"})

#: Version of the extension interface. Bump only when an existing extension
#: would break. The manifest must declare the same value.
EXTENSION_API_VERSION = INTERFACE_VERSION
PLUGIN_API_VERSION = EXTENSION_API_VERSION

_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class PluginLoadError(RuntimeError):
    """An installed extension could not be loaded. Startup must not continue."""


class Extension:
    """Base class for extensions. Every hook is optional.

    Core copies the manifest fields onto the object before ``register()``."""

    #: From the manifest. ``name`` is the display name.
    id: Optional[str] = None
    name: str = "extension"
    summary: str = ""
    #: Release version, reported by ``GET /capabilities``.
    version: Optional[str] = None
    requires: Sequence[str] = ()
    critical: bool = False
    default_enabled: bool = False
    min_core_revision: Optional[str] = None
    table_prefix: Optional[str] = None
    manifest: Optional[ExtensionManifest] = None

    #: Feature flags reported by ``GET /capabilities``.
    features: Sequence[str] = ()
    #: ``{"METHOD /path": requirement}`` for every route of the extension, with
    #: the shape of Core's ``ROUTE_PERMISSIONS``: a permission key, "admin" or
    #: "user".
    route_permissions: Mapping[str, str] = {}
    #: Leave unset. The manifest declares the interface version; a value here
    #: that differs from it refuses the extension.
    plugin_api: Optional[str] = None

    _migration_dir: Optional[str] = None

    def register(self, ctx: "ExtensionContext") -> None:
        """Fill the registries through ``ctx``. Runs once, at load time, before
        the FastAPI app exists. Import the extension's ORM models here so they
        attach to ``netmapper.database.Base``."""

    def setup_app(self, ctx: "ExtensionContext") -> None:
        """Add routers with ``ctx.include_router``."""

    def on_startup(self, ctx: "ExtensionContext") -> None:
        """Runs inside Core's startup event, after the database is ready. Add
        scheduled jobs with ``ctx.add_job``."""

    def on_shutdown(self, ctx: "ExtensionContext") -> None:
        """Runs inside Core's shutdown event."""

    def migration_paths(self) -> Sequence[str]:
        """The Alembic ``versions`` directory that the manifest names in
        ``migrations``. Do not override: Core reads the manifest when it does
        not import the extension, so the two must agree.

        The history has its own base and its own version table (see
        ``netmapper.plugin_migrations``)."""
        return (self._migration_dir,) if self._migration_dir else ()


Plugin = Extension


# ---------------------------------------------------------------------------
# Registries
# ---------------------------------------------------------------------------

#: ``async handler(config, subject, message, context, *, severity) -> bool``
ChannelHandler = Callable[..., Awaitable[bool]]
#: ``validate(config) -> None``; raise ``ValueError`` with a user-facing message.
ChannelValidator = Callable[[Dict[str, Any]], None]


@dataclass(frozen=True)
class ChannelKind:
    kind: str
    handler: ChannelHandler
    validate: Optional[ChannelValidator] = None


@dataclass(frozen=True)
class AuditExportFormat:
    name: str
    #: ``formatter(rows) -> str`` over a list of AuditLog rows.
    formatter: Callable[[Sequence[Any]], str]
    media_type: str
    filename: str


@dataclass(frozen=True)
class ExtensionPermission:
    key: str
    description: str
    extension_id: str


_channel_kinds: Dict[str, ChannelKind] = {}
_audit_export_formats: Dict[str, AuditExportFormat] = {}
_secrets_providers: Dict[str, Callable[[], Any]] = {}
_token_scopes: set = set()
_permissions: Dict[str, ExtensionPermission] = {}
_legal_acceptance_hooks: List[Callable[..., None]] = []
_scheduler_coordinator: Optional[Any] = None
_update_check_disabled_reason: Optional[str] = None

#: Who registered each item that an "off" extension takes away:
#: ``(registry, name) -> extension ids``. None stands for a call outside any
#: extension hook. Secrets providers and the scheduler coordinator are not
#: listed: they cannot change until a restart.
_owners: Dict[Tuple[str, Any], Set[Optional[str]]] = {}
#: Channel kinds in the manifests of all installed extensions, also of those
#: that are not imported: ``{kind: extension id}``.
_declared_kinds: Dict[str, str] = {}
#: The same for token scopes: ``{scope: extension id}``.
_declared_scopes: Dict[str, str] = {}
#: Ids whose scheduled jobs this process removed.
_jobs_removed: Set[str] = set()

#: The extension whose code is running, per thread.
_local = threading.local()


def _safe(value: Any) -> str:
    """``redaction.log_safe``, imported late so this module stays a leaf."""
    from netmapper.redaction import log_safe  # noqa: PLC0415

    return log_safe(value)


@contextmanager
def _acting(manifest: ExtensionManifest) -> Iterator[None]:
    """Run extension code under its manifest.

    A refused registration raises at once. It also raises again here, so an
    extension that swallows the error still does not load."""
    previous = getattr(_local, "frame", None)
    if previous is not None and previous[0] is manifest:
        yield
        return
    violations: List[str] = []
    _local.frame = (manifest, violations)
    try:
        yield
    finally:
        _local.frame = previous
    if violations:
        raise ValueError("; ".join(violations))


def _refuse_action(message: str) -> NoReturn:
    """Record and raise a refusal of something the running extension did."""
    logger.error("%s", _safe(message))
    frame = getattr(_local, "frame", None)
    if frame is not None:
        frame[1].append(message)
    raise ValueError(message)


def _require_declared(what: str, value: Any, declared: Callable) -> None:
    """Refuse a registration that the running extension's manifest does not
    list. ``declared(manifest)`` is true if it does. Core's own calls and
    direct calls outside an extension hook are not limited."""
    frame = getattr(_local, "frame", None)
    if frame is not None and not declared(frame[0]):
        _refuse_action(
            f"Extension {frame[0].id!r} may not register {what} {value!r}: "
            "netmapper-extension.toml does not declare it."
        )


def _is_on(extension_id: str) -> bool:
    """The cached on/off state. Unknown ids are off."""
    from netmapper import extension_state  # noqa: PLC0415

    return bool(extension_state.enabled_states().get(extension_id))


def _note_owner(registry: str, name: Any) -> None:
    frame = getattr(_local, "frame", None)
    owner = frame[0].id if frame is not None else None
    _owners.setdefault((registry, name), set()).add(owner)


def _is_hidden(registry: str, name: Any) -> bool:
    """True if only extensions that are off registered this item."""
    owners = _owners.get((registry, name))
    return bool(owners) and all(o is not None and not _is_on(o) for o in owners)


def refuse_override(registry: str, name: str, reason: str) -> None:
    """Log an ERROR and raise ``ValueError``: extensions add, never replace.

    Shared by every registry that refuses to let a registration replace a
    built-in or an earlier registration."""
    message = (
        f"Refusing to register {registry} {name!r}: {reason}. Extensions may "
        "add new names but never replace an existing one."
    )
    logger.error(
        "Refusing to register %s %s: %s. Extensions may add new names but never "
        "replace an existing one.",
        registry,
        _safe(repr(name)),
        reason,
    )
    raise ValueError(message)


def register_notification_channel(
    kind: str,
    handler: ChannelHandler,
    validate: Optional[ChannelValidator] = None,
) -> None:
    """Make ``kind`` a deliverable, API-creatable notification channel type."""
    _require_declared("channel kind", kind, lambda m: kind in m.channel_kinds)
    if kind in CORE_NOTIFICATION_CHANNEL_KINDS:
        refuse_override(
            "notification channel kind", kind, "it is built into NETMapper Core"
        )
    if kind in _channel_kinds:
        refuse_override("notification channel kind", kind, "it is already registered")
    _channel_kinds[kind] = ChannelKind(kind, handler, validate)
    _note_owner("channel kind", kind)


def notification_channel(kind: str) -> Optional[ChannelKind]:
    """The handler of ``kind``, or None if unknown or its extension is off."""
    load_plugins()
    if _is_hidden("channel kind", kind):
        return None
    return _channel_kinds.get(kind)


def notification_channel_kinds() -> List[str]:
    load_plugins()
    return sorted(k for k in _channel_kinds if not _is_hidden("channel kind", k))


def channel_kind_off_by(kind: str) -> Optional[str]:
    """The id of the extension whose "off" state takes ``kind`` away, or None.

    Covers a kind that was registered before the extension went off, and a
    kind that a manifest declares while Core did not import the extension."""
    load_plugins()
    if kind in CORE_NOTIFICATION_CHANNEL_KINDS:
        return None
    if kind in _channel_kinds:
        if not _is_hidden("channel kind", kind):
            return None
        return min(o for o in _owners[("channel kind", kind)] if o is not None)
    owner = _declared_kinds.get(kind)
    if owner is None or is_active(owner):
        return None
    return owner


def register_audit_export_format(
    name: str, formatter: Callable[[Sequence[Any]], str], media_type: str, filename: str
) -> None:
    """Add a ``?format=<name>`` to ``GET /admin/audit-log/export``."""
    _require_declared("audit export format", name, lambda m: name in m.audit_formats)
    if name in CORE_AUDIT_EXPORT_FORMATS:
        refuse_override("audit export format", name, "it is built into NETMapper Core")
    if name in _audit_export_formats:
        refuse_override("audit export format", name, "it is already registered")
    _audit_export_formats[name] = AuditExportFormat(
        name, formatter, media_type, filename
    )
    _note_owner("audit export format", name)


def audit_export_format(name: str) -> Optional[AuditExportFormat]:
    load_plugins()
    if _is_hidden("audit export format", name):
        return None
    return _audit_export_formats.get(name)


def audit_export_format_names() -> List[str]:
    load_plugins()
    return sorted(
        n for n in _audit_export_formats if not _is_hidden("audit export format", n)
    )


def register_token_scopes(scopes: Sequence[str]) -> None:
    """Add API token scopes on top of Core's coarse ``read`` / ``write``."""
    for scope in scopes:
        _require_declared("token scope", scope, lambda m: scope in m.token_scopes)
        if scope in CORE_TOKEN_SCOPES:
            refuse_override("token scope", scope, "it is built into NETMapper Core")
    _token_scopes.update(scopes)
    for scope in scopes:
        _note_owner("token scope", scope)


def token_scopes() -> frozenset:
    """The extra token scopes of the extensions that are on."""
    load_plugins()
    return frozenset(s for s in _token_scopes if not _is_hidden("token scope", s))


def off_token_scopes() -> frozenset:
    """The scopes that "off" takes away, registered or only declared. A stored
    token can still hold them."""
    load_plugins()
    registered = {s for s in _token_scopes if _is_hidden("token scope", s)}
    declared = {
        scope
        for scope, owner in _declared_scopes.items()
        if scope not in _token_scopes and not is_active(owner)
    }
    return frozenset(registered | declared) - CORE_TOKEN_SCOPES


def extension_permissions() -> List[ExtensionPermission]:
    """The permission keys that extensions registered."""
    load_plugins()
    return [_permissions[key] for key in sorted(_permissions)]


def _register_permission(extension_id: str, key: str, description: str) -> None:
    from netmapper.permissions import ALL_PERMISSION_KEYS  # noqa: PLC0415

    if key in ALL_PERMISSION_KEYS:
        refuse_override("permission", key, "it is built into NETMapper Core")
    if key in _permissions:
        refuse_override("permission", key, "it is already registered")
    _permissions[key] = ExtensionPermission(key, description, extension_id)


def register_legal_acceptance_hook(hook: Callable[..., None]) -> None:
    """Call ``hook(db=, acceptance=, doc=, username=, ip=)`` after a user
    accepts a legal document. Failures are logged and swallowed by Core."""
    _require_declared(
        "a legal acceptance hook", "hook", lambda m: m.legal_acceptance_hook
    )
    _legal_acceptance_hooks.append(hook)
    _note_owner("legal acceptance hook", id(hook))


def legal_acceptance_hooks() -> List[Callable[..., None]]:
    load_plugins()
    return [
        h
        for h in _legal_acceptance_hooks
        if not _is_hidden("legal acceptance hook", id(h))
    ]


def register_secrets_provider(name: str, factory: Callable[[], Any]) -> None:
    """Make ``NETMAPPER_SECRETS_PROVIDER=<name>`` resolve to ``factory()``."""
    name = name.lower().strip()
    _require_declared("secrets provider", name, lambda m: name in m.secrets_providers)
    if name in CORE_SECRETS_PROVIDERS:
        refuse_override("secrets provider", name, "it is built into NETMapper Core")
    if name in _secrets_providers:
        refuse_override("secrets provider", name, "it is already registered")
    _secrets_providers[name] = factory


def secrets_provider_factory(name: str) -> Optional[Callable[[], Any]]:
    load_plugins()
    return _secrets_providers.get(name.lower().strip())


def set_scheduler_coordinator(coordinator: Any) -> None:
    """Install the object that decides which replica runs the scheduler.

    Contract: ``start(engine, start_scheduler)``, ``cancel_pending()``,
    ``stop(engine)`` and ``is_leader(engine) -> Optional[bool]`` (for
    ``/health``). Without a coordinator Core runs the scheduler on every
    process (single-node)."""
    global _scheduler_coordinator
    _require_declared(
        "a scheduler coordinator",
        _describe_object(coordinator),
        lambda m: m.scheduler_coordinator,
    )
    if _scheduler_coordinator is not None:
        raise ValueError("a scheduler coordinator is already registered")
    _scheduler_coordinator = coordinator
    logger.info(
        "Scheduler coordinator installed: %s", _safe(_describe_object(coordinator))
    )


def _describe_object(obj: Any) -> str:
    """``module.QualName`` of ``obj`` (or of its class), for log lines."""
    target = obj if isinstance(obj, type) else type(obj)
    return (
        f"{getattr(target, '__module__', '?')}.{getattr(target, '__qualname__', '?')}"
    )


def scheduler_coordinator() -> Optional[Any]:
    load_plugins()
    return _scheduler_coordinator


def disable_update_check(reason: str) -> None:
    """Turn off Core's update check (``GET /update-check``).

    Core's check polls the public Core image tags. An extension whose builds
    ship on another release channel calls this, so that its users are not told
    about Core releases that they cannot install. ``reason`` goes to the log."""
    global _update_check_disabled_reason
    _require_declared(
        "an update check switch", reason, lambda m: m.disable_update_check
    )
    _update_check_disabled_reason = reason
    _note_owner("update check switch", reason)


def update_check_disabled_reason() -> Optional[str]:
    """The reason given to :func:`disable_update_check`, or None if the update
    check is on."""
    load_plugins()
    if _is_hidden("update check switch", _update_check_disabled_reason):
        return None
    return _update_check_disabled_reason


# ---------------------------------------------------------------------------
# The context that the hooks get
# ---------------------------------------------------------------------------


def _dependency_calls(dependant: Any) -> Iterator[Callable]:
    for sub in dependant.dependencies:
        yield sub.call
        yield from _dependency_calls(sub)


def _router_routes(router: Any) -> Iterator[Tuple[str, Set[str], Any]]:
    """``(path, methods, dependant)`` of each route of a router. Anything that
    is not an HTTP API route is refused: Core cannot check its permission."""
    from fastapi.routing import APIRoute  # noqa: PLC0415

    for route in router.routes:
        if isinstance(route, APIRoute):
            yield route.path, set(route.methods or ()), route.dependant
            continue
        # FastAPI wraps a nested include_router() in one object.
        contexts = getattr(route, "effective_route_contexts", None)
        found = list(contexts()) if contexts else []
        if not found or any(
            not getattr(c, "methods", None) or getattr(c, "dependant", None) is None
            for c in found
        ):
            path = getattr(route, "path", type(route).__name__)
            _refuse_action(f"Route {path!r} is not an HTTP API route.")
        for item in found:
            yield item.path, set(item.methods), item.dependant


def _check_router(extension: Extension, router: Any) -> None:
    """Refuse a route outside the extension's prefixes, without a declared
    permission, without sign-in, or without the CSRF check."""
    from netmapper import auth  # noqa: PLC0415
    from netmapper.permissions import ALL_PERMISSION_KEYS  # noqa: PLC0415

    manifest = extension.manifest
    own_keys = {key for key, _ in manifest.permissions}
    for path, methods, dependant in _router_routes(router):
        if not path.startswith(manifest.route_prefixes):
            _refuse_action(
                f"Route {path!r} of extension {manifest.id!r} is outside its "
                f"declared route prefixes {list(manifest.route_prefixes)}."
            )
        calls = list(_dependency_calls(dependant))
        if auth.get_current_user not in calls:
            _refuse_action(
                f"Route {path!r} of extension {manifest.id!r} needs no sign-in. "
                "Public routes are refused."
            )
        keys = {
            cell.cell_contents
            for call in calls
            if getattr(call, "__qualname__", "").startswith("require_permission.")
            for cell in call.__closure__ or ()
            if isinstance(cell.cell_contents, str)
        }
        if len(keys) > 1:
            _refuse_action(f"Route {path!r} checks more than one permission.")
        if keys:
            need = next(iter(keys))
        else:
            need = "admin" if auth.require_admin in calls else "user"
        if need not in {"admin", "user"} | own_keys | set(ALL_PERMISSION_KEYS):
            _refuse_action(
                f"Route {path!r} checks permission {need!r}, which extension "
                f"{manifest.id!r} does not declare and Core does not have."
            )
        if need == "admin" and not path.startswith("/admin/"):
            _refuse_action(
                f"Route {path!r} needs admin, so it must be under "
                f"/admin/ext/{manifest.id}/."
            )
        for method in sorted(methods - {"HEAD"}):
            declared = extension.route_permissions.get(f"{method} {path}")
            if declared != need:
                _refuse_action(
                    f"Route '{method} {path}' of extension {manifest.id!r} checks "
                    f"{need!r}, but route_permissions declares {declared!r}."
                )
            if method in _MUTATING_METHODS and auth.require_csrf not in calls:
                _refuse_action(
                    f"Route '{method} {path}' of extension {manifest.id!r} lacks "
                    "Depends(require_csrf)."
                )


class ExtensionContext:
    """What an extension's hooks may do. One per loaded extension."""

    def __init__(self, extension: Extension) -> None:
        self.extension = extension
        self.manifest: ExtensionManifest = extension.manifest
        self.id: str = self.manifest.id
        self._app: Any = None
        self._scheduler: Any = None
        #: ``app.router.routes`` entries that include_router() added.
        self._added_routes: Set[int] = set()

    # -- app ----------------------------------------------------------------

    def include_router(self, router: Any) -> None:
        """Add a router, after checking every route in it. Use in
        ``setup_app``."""
        with _acting(self.manifest):
            if self._app is None:
                _refuse_action("include_router() is only available in setup_app().")
            _check_router(self.extension, router)
            before = {id(route) for route in self._app.router.routes}
            self._app.include_router(router)
            self._added_routes.update(
                {id(route) for route in self._app.router.routes} - before
            )

    def add_job(self, func: Callable[..., Any], id: str, **trigger: Any) -> None:
        """Add a job to Core's scheduler as ``ext.<extension id>.<id>``. Use in
        ``on_startup``. ``trigger`` takes the APScheduler ``add_job`` keywords,
        for example ``trigger="interval", seconds=60``."""
        with _acting(self.manifest):
            _require_declared("job", id, lambda m: id in m.jobs)
            if self._scheduler is None:
                _refuse_action("add_job() is only available in on_startup().")
            if inspect.iscoroutinefunction(func):
                _refuse_action("add_job() takes a plain function, not a coroutine.")
        extension_id = self.id
        scheduler = self._scheduler

        @functools.wraps(func)
        def run_while_active(*args: Any, **kwargs: Any) -> Any:
            if is_active(extension_id):
                return func(*args, **kwargs)
            from netmapper import extension_state  # noqa: PLC0415

            # Remove only on an explicit "off", never on a missing state.
            if extension_state.enabled_states().get(extension_id) is False:
                _remove_jobs(extension_id, scheduler)
            return None

        scheduler.add_job(
            run_while_active,
            id=f"ext.{extension_id}.{id}",
            replace_existing=True,
            **trigger,
        )

    # -- audit --------------------------------------------------------------

    def audit(self, db: Any, action: str, **fields: Any) -> Any:
        """``netmapper.audit.write_audit`` with the action prefixed by
        ``ext.<extension id>.``. The row joins the caller's transaction."""
        from netmapper.audit import write_audit  # noqa: PLC0415

        prefix = f"ext.{self.id}."
        if not action.startswith(prefix):
            action = prefix + action
        return write_audit(db, action=action, **fields)

    # -- registries ---------------------------------------------------------

    def register_notification_channel(
        self,
        kind: str,
        handler: ChannelHandler,
        validate: Optional[ChannelValidator] = None,
    ) -> None:
        with _acting(self.manifest):
            register_notification_channel(kind, handler, validate)

    def register_audit_export_format(
        self,
        name: str,
        formatter: Callable[[Sequence[Any]], str],
        media_type: str,
        filename: str,
    ) -> None:
        with _acting(self.manifest):
            register_audit_export_format(name, formatter, media_type, filename)

    def register_token_scopes(self, scopes: Sequence[str]) -> None:
        with _acting(self.manifest):
            register_token_scopes(scopes)

    def register_permissions(self, keys: Sequence[str]) -> None:
        """Add permission keys that the manifest declares, with their
        descriptions from the manifest."""
        with _acting(self.manifest):
            declared = dict(self.manifest.permissions)
            for key in keys:
                _require_declared("permission", key, lambda m: key in declared)
                _register_permission(self.id, key, declared[key])

    def register_secrets_provider(self, name: str, factory: Callable[[], Any]) -> None:
        with _acting(self.manifest):
            register_secrets_provider(name, factory)

    def set_scheduler_coordinator(self, coordinator: Any) -> None:
        with _acting(self.manifest):
            set_scheduler_coordinator(coordinator)

    def register_legal_acceptance_hook(self, hook: Callable[..., None]) -> None:
        with _acting(self.manifest):
            register_legal_acceptance_hook(hook)

    def disable_update_check(self, reason: str) -> None:
        with _acting(self.manifest):
            disable_update_check(reason)


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

_plugins: Optional[List[Extension]] = None
#: Ids that were not imported because the database gave an error.
_state_unread: List[str] = []
#: True if the load found no installed, allowlisted extension.
_none_installed = False
_contexts: Dict[str, ExtensionContext] = {}
_killed_by_env: List[str] = []
_load_lock = threading.RLock()


def _plugins_disabled() -> bool:
    if os.environ.get(ENV_DISABLE, "").lower() not in {"1", "true", "yes"}:
        return False
    if os.environ.get(ENV_TESTING, "").lower() in {"1", "true", "yes"}:
        return True
    logger.warning(
        "%s is set but ignored: it is only honoured together with %s=1.",
        ENV_DISABLE,
        ENV_TESTING,
    )
    return False


_NAME_NORMALIZE_RE = re.compile(r"[-_.]+")


def _normalize_name(name: str) -> str:
    """PEP 503 normalisation: ``Example_Plugin`` and ``example-plugin`` match."""
    return _NAME_NORMALIZE_RE.sub("-", name.strip()).lower()


def _env_list(*variables: str) -> List[str]:
    """The comma- or space-separated values of the variables, together."""
    raw = ",".join(os.environ.get(v, "") for v in variables)
    return [n for n in re.split(r"[,\s]+", raw) if n]


def plugin_allowlist() -> frozenset:
    """Normalised distribution names that may load as extensions, from both
    allowlist variables. Else :data:`DEFAULT_PLUGIN_ALLOWLIST` (empty)."""
    names = _env_list(ENV_EXTENSION_ALLOWLIST, ENV_ALLOWLIST)
    if not names:
        names = list(DEFAULT_PLUGIN_ALLOWLIST)
    return frozenset(_normalize_name(n) for n in names)


def killed_extension_ids() -> frozenset:
    """The ids that ``NETMAPPER_EXTENSIONS_DISABLED`` names."""
    return frozenset(_env_list(ENV_KILL))


def _entry_point_dist(ep: Any) -> tuple:
    """``(distribution name, distribution version)`` of an entry point, or
    ``(None, None)`` when the entry point names no distribution."""
    dist = getattr(ep, "dist", None)
    if dist is None:
        return None, None
    name = getattr(dist, "name", None)
    if not name:
        try:
            name = dist.metadata["Name"]
        except Exception:  # noqa: BLE001 - unreadable metadata means "unknown"
            name = None
    return name, getattr(dist, "version", None)


def _core_version() -> str:
    """Core's running version, for log lines. Never imports ``main``."""
    from netmapper.__version__ import __version__  # noqa: PLC0415

    return __version__


def _core_line() -> str:
    parts = _core_version().split(".")
    if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
        return f"Core {parts[0]}.{parts[1]}.x"
    return "this Core release"


def _load_error(ep: Any, reason: Any) -> PluginLoadError:
    message = (
        f"Extension {ep.name!r} ({ep.value}) is installed but failed to load: "
        f"{reason} Refusing to start without it on NETMapper Core "
        f"{_core_version()}. Fix or uninstall it, or install a build made for "
        f"{_core_line()}."
    )
    logger.error("%s", _safe(message))
    return PluginLoadError(message)


def _allowed_entry_points() -> List[Any]:
    """Entry points of both groups whose distribution is on the allowlist."""
    allowlist = plugin_allowlist()
    out: List[Any] = []
    seen: Set[tuple] = set()
    for group in (ENTRY_POINT_GROUP, LEGACY_ENTRY_POINT_GROUP):
        for ep in sorted(metadata.entry_points(group=group), key=lambda e: e.name):
            dist_name, dist_version = _entry_point_dist(ep)
            if dist_name is None or _normalize_name(dist_name) not in allowlist:
                # Values from package metadata: log_safe, never raw.
                logger.warning(
                    "Extension %s from distribution %s %s is not on the extension "
                    "allowlist (%s and %s=%s); not loaded. Add the distribution "
                    "name to %s to load it.",
                    _safe(ep.name),
                    _safe(dist_name or "<unknown>"),
                    _safe(dist_version or "<unknown>"),
                    ENV_EXTENSION_ALLOWLIST,
                    ENV_ALLOWLIST,
                    _safe(",".join(sorted(allowlist)) or "<empty>"),
                    ENV_EXTENSION_ALLOWLIST,
                )
                continue
            # A package may advertise its object in both groups.
            key = (_normalize_name(dist_name), ep.value)
            if key in seen:
                continue
            seen.add(key)
            if group == LEGACY_ENTRY_POINT_GROUP:
                logger.warning(
                    "Extension %s uses the entry point group %s, which is "
                    "deprecated and goes away after 0.5.x. Use %s.",
                    _safe(ep.name),
                    LEGACY_ENTRY_POINT_GROUP,
                    ENTRY_POINT_GROUP,
                )
            out.append(ep)
    return out


def _apply_manifest(extension: Extension, manifest: ExtensionManifest, ep: Any):
    extension.manifest = manifest
    extension.id = manifest.id
    extension.name = manifest.name
    extension.summary = manifest.summary
    extension.version = manifest.version
    extension.requires = manifest.requires
    extension.critical = manifest.critical
    extension.default_enabled = manifest.default_enabled
    extension.min_core_revision = manifest.min_core_revision
    extension.table_prefix = manifest.table_prefix
    extension._migration_dir = (
        str(ep.dist.locate_file(manifest.migrations)) if manifest.migrations else None
    )
    return extension


def _load_order(found: Dict[str, tuple]) -> List[str]:
    """Ids in ``requires`` order; equal ranks by id."""
    order: List[str] = []
    done: Set[str] = set()

    def visit(extension_id: str, path: Tuple[str, ...]) -> None:
        if extension_id in done:
            return
        ep, manifest = found[extension_id]
        if extension_id in path:
            cycle = path[path.index(extension_id) :] + (extension_id,)
            raise _load_error(ep, f"'requires' has a cycle: {' -> '.join(cycle)}.")
        for needed in sorted(manifest.requires):
            if needed not in found:
                raise _load_error(
                    ep,
                    f"it requires the extension {needed!r}, which is not installed "
                    "and allowlisted.",
                )
            visit(needed, path + (extension_id,))
        done.add(extension_id)
        order.append(extension_id)

    for extension_id in sorted(found):
        visit(extension_id, ())
    return order


def _discover() -> Tuple[List[tuple], List[tuple], List[str]]:
    """Read every manifest, without importing anything.

    Returns ``(to_load, not_imported, killed)``: the first two hold
    ``(entry point, manifest)`` pairs, ``to_load`` in load order."""
    killed = killed_extension_ids()
    found: Dict[str, tuple] = {}
    skipped: Dict[str, tuple] = {}
    for ep in _allowed_entry_points():
        try:
            manifest = read_manifest(ep.dist)
        except ManifestError as exc:
            if exc.extension_id in killed:
                logger.warning(
                    "Extension %s is disabled by %s and its manifest is invalid: %s",
                    _safe(exc.extension_id),
                    ENV_KILL,
                    _safe(exc),
                )
                continue
            raise _load_error(ep, f"{exc}.") from exc
        target = skipped if manifest.id in killed else found
        if manifest.id in target:
            raise _load_error(ep, f"two extensions use the id {manifest.id!r}.")
        target[manifest.id] = (ep, manifest)

    named = sorted(skipped)
    for unknown in sorted(killed - set(named)):
        logger.warning(
            "%s names %s, which is not an installed, allowlisted extension.",
            ENV_KILL,
            _safe(unknown),
        )
    for extension_id in named:
        logger.warning(
            "Extension %s is disabled by %s; not imported.",
            _safe(extension_id),
            ENV_KILL,
        )
    # An extension cannot run without one that it requires. Skip it too, so
    # that the kill switch never stops startup.
    unavailable = set(killed)
    while True:
        blocked = [i for i, (_, m) in found.items() if unavailable & set(m.requires)]
        if not blocked:
            break
        for extension_id in sorted(blocked):
            logger.warning(
                "Extension %s requires an extension that %s disables; not imported.",
                _safe(extension_id),
                ENV_KILL,
            )
            skipped[extension_id] = found.pop(extension_id)
            unavailable.add(extension_id)
    return (
        [found[i] for i in _load_order(found)],
        [skipped[i] for i in sorted(skipped)],
        named,
    )


def _check_plugin_api(extension: Extension) -> None:
    """Refuse an object that says it was written for another interface."""
    declared = extension.plugin_api
    if declared not in (None, EXTENSION_API_VERSION):
        raise RuntimeError(
            f"it declares plugin API {declared!r}, but this Core provides "
            f"extension interface {EXTENSION_API_VERSION!r}."
        )


def _check_migration_paths(extension: Extension) -> None:
    def resolved(paths: Sequence[str]) -> Set[Path]:
        return {Path(p).resolve() for p in paths}

    declared = [extension._migration_dir] if extension._migration_dir else []
    if resolved(extension.migration_paths()) != resolved(declared):
        raise RuntimeError(
            "migration_paths() does not match 'migrations' in "
            "netmapper-extension.toml."
        )


def _remember_declared(manifests: Sequence[ExtensionManifest]) -> None:
    for manifest in manifests:
        for kind in manifest.channel_kinds:
            _declared_kinds.setdefault(kind, manifest.id)
        for scope in manifest.token_scopes:
            _declared_scopes.setdefault(scope, manifest.id)


def _load_one(ep: Any, manifest: ExtensionManifest) -> Extension:
    with _acting(manifest):
        obj = ep.load()
        extension = obj() if isinstance(obj, type) else obj
        if not isinstance(extension, Extension):
            raise TypeError(
                f"entry point {ep.name!r} resolved to {type(extension).__name__}, "
                "expected a netmapper.extensions.Extension."
            )
        _check_plugin_api(extension)
        _apply_manifest(extension, manifest, ep)
        _check_migration_paths(extension)
        context = _contexts[manifest.id] = ExtensionContext(extension)
        extension.register(context)
    return extension


def _switched_on(to_load: List[tuple], killed: List[tuple]) -> List[tuple]:
    """The pairs of ``to_load`` that are on and whose requirements are on.

    Records every installed extension in the state table, the killed ones
    too. Returns nothing if the state cannot be read."""
    global _none_installed
    if not to_load and not killed:
        _none_installed = True
        return []
    from netmapper import extension_state  # noqa: PLC0415

    try:
        states = extension_state.sync_installed(
            [manifest for _, manifest in to_load + killed],
            frozenset(_env_list(ENV_ENABLE)),
        )
    except extension_state.StateUnavailable as exc:
        ids = [manifest.id for _, manifest in to_load]
        logger.warning(
            "No extension is imported: %s. Not imported: %s",
            _safe(exc),
            _safe(", ".join(ids) or "<none>"),
        )
        if exc.unreachable:
            _state_unread.extend(ids)
        return []

    out: List[tuple] = []
    on: Set[str] = set()
    for ep, manifest in to_load:
        if not states.get(manifest.id):
            logger.info("Extension %s is off; not imported.", _safe(manifest.id))
        elif set(manifest.requires) - on:
            logger.warning(
                "Extension %s requires an extension that is off; not imported.",
                _safe(manifest.id),
            )
        else:
            on.add(manifest.id)
            out.append((ep, manifest))
    return out


def load_plugins() -> List[Extension]:
    """Discover, import and register the extensions that are on. Idempotent.

    Returns them in load order. A distribution that is not on
    :func:`plugin_allowlist`, and an extension that the kill switch names or
    that is off, is never imported. Raises :class:`PluginLoadError` if another
    one fails."""
    global _plugins, _none_installed
    if _plugins is not None:
        return _plugins
    with _load_lock:
        if _plugins is not None:
            return _plugins
        loaded: List[Extension] = []
        # Publish the (still empty) list first: register() hooks may call
        # registry getters, which call back into load_plugins().
        _plugins = loaded
        _state_unread.clear()
        _none_installed = False
        _killed_by_env.clear()
        _contexts.clear()
        if _plugins_disabled():
            logger.info("Extensions disabled for this test process.")
            return loaded
        try:
            to_load, skipped, killed = _discover()
            _killed_by_env.extend(killed)
            _remember_declared([manifest for _, manifest in to_load + skipped])
            for ep, manifest in _switched_on(to_load, skipped):
                try:
                    extension = _load_one(ep, manifest)
                except Exception as exc:
                    raise _load_error(ep, exc) from exc
                loaded.append(extension)
                dist_name, dist_version = _entry_point_dist(ep)
                logger.info(
                    "Loaded extension %s (version=%s, distribution=%s %s, "
                    "interface=%s)",
                    _safe(manifest.id),
                    _safe(manifest.version),
                    _safe(dist_name),
                    _safe(dist_version),
                    _safe(manifest.interface),
                )
        except BaseException:
            _plugins = None
            raise
        return loaded


def get_plugins() -> List[Extension]:
    return load_plugins()


def migration_extensions() -> List[Extension]:
    """Every installed, allowlisted extension, built from its manifest. On,
    off or killed, each one migrates its tables. Imports nothing, so the
    Alembic environment runs no extension code of its own accord."""
    if _plugins_disabled():
        return []
    to_load, killed, _ = _discover()
    return [
        _apply_manifest(Extension(), manifest, ep) for ep, manifest in to_load + killed
    ]


def is_active(extension_id: str) -> bool:
    """True if the extension is loaded and on now.

    "On" comes from the cached state, so another worker sees a change within
    ``extension_state.CACHE_TTL_SECONDS``."""
    return any(p.id == extension_id for p in load_plugins()) and _is_on(extension_id)


def _active_extensions() -> List[Extension]:
    return [p for p in load_plugins() if _is_on(p.id)]


def _remove_jobs(extension_id: str, scheduler: Any) -> None:
    from netmapper.scheduler import remove_extension_jobs  # noqa: PLC0415

    if remove_extension_jobs(extension_id, scheduler):
        _jobs_removed.add(extension_id)


def jobs_removed(extension_id: str) -> bool:
    """True if this process removed the extension's scheduled jobs. They come
    back at the next restart, also if the extension is on again before that."""
    return extension_id in _jobs_removed


def on_extension_disabled(extension_id: str) -> None:
    """Act on "off" in this process. Call it after the commit that turns an
    extension off. It never raises: the change is already stored.

    Other workers see the change when their state cache expires. Their job
    wrappers then skip the jobs and remove them."""
    from netmapper import extension_state  # noqa: PLC0415

    try:
        extension_state.invalidate_cache()
        context = _contexts.get(extension_id)
        if context is not None and context._scheduler is not None:
            _remove_jobs(extension_id, context._scheduler)
    except Exception:  # noqa: BLE001 - the job wrapper still skips the runs
        logger.warning(
            "Could not remove the jobs of extension %s",
            _safe(extension_id),
            exc_info=True,
        )


#: Path of an extension route: ``/ext/<id>/...`` or ``/admin/ext/<id>/...``.
_EXTENSION_PATH_RE = re.compile(r"(?:/admin)?/ext/([^/]+)(?:/|$)")


def _install_off_guard(app: Any) -> None:
    """Answer 404 ``extension_off`` under the prefixes of an extension that is
    off or unknown.

    The guard wraps the router, inside all middleware, so that security
    headers, CORS, rate limits and the admin IP allowlist apply to it too."""
    router = getattr(app, "router", None)
    if router is None or getattr(router, "_extension_off_guard", False):
        return
    from starlette.concurrency import run_in_threadpool  # noqa: PLC0415
    from starlette.responses import JSONResponse  # noqa: PLC0415

    from netmapper.api_errors import error_body  # noqa: PLC0415

    inner = router.middleware_stack

    async def guard(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            path, root = scope["path"], scope.get("root_path", "")
            # The router matches the path without root_path. Do the same.
            if root and path.startswith(root + "/"):
                path = path[len(root) :]
            match = _EXTENSION_PATH_RE.match(path)
            if match and not await run_in_threadpool(is_active, match.group(1)):
                response = JSONResponse(
                    status_code=404,
                    content=error_body(
                        "This extension is off or not installed.", "extension_off"
                    ),
                )
                await response(scope, receive, send)
                return
        await inner(scope, receive, send)

    router.middleware_stack = guard
    router._extension_off_guard = True


def edition() -> str:
    """Always "core". Deprecated; kept for ``GET /capabilities``."""
    load_plugins()
    return CORE_EDITION


def features() -> List[str]:
    out: List[str] = []
    for plugin in _active_extensions():
        out.extend(plugin.features)
    return sorted(set(out))


def plugin_versions() -> Dict[str, str]:
    """``{extension id: release version}`` of the extensions that are on."""
    return {p.id: str(p.version) for p in _active_extensions()}


def _app_state(app: Any) -> Dict[str, list]:
    """The parts of the app that an extension must not change by itself."""
    router = getattr(app, "router", None)
    return {
        "middleware": [id(m) for m in getattr(app, "user_middleware", ())],
        "routes": [id(r) for r in getattr(router, "routes", ())],
        "exception handlers": sorted(
            (repr(k), id(v)) for k, v in getattr(app, "exception_handlers", {}).items()
        ),
        "dependency overrides": sorted(
            (repr(k), id(v))
            for k, v in getattr(app, "dependency_overrides", {}).items()
        ),
    }


def _run_hook(hook: str, context: ExtensionContext) -> None:
    """Call one hook and refuse changes that bypass the context."""
    extension = context.extension
    try:
        with _acting(context.manifest):
            before = _app_state(context._app)
            getattr(extension, hook)(context)
            after = _app_state(context._app)
            after["routes"] = [
                r for r in after["routes"] if r not in context._added_routes
            ]
            before["routes"] = [
                r for r in before["routes"] if r not in context._added_routes
            ]
            changed = sorted(k for k in before if before[k] != after[k])
            if changed:
                _refuse_action(
                    f"Extension {context.id!r} changed the app's "
                    f"{', '.join(changed)}. Middleware, direct routes, exception "
                    "handlers and dependency overrides are refused; add routes "
                    "with ctx.include_router()."
                )
    except Exception as exc:
        raise PluginLoadError(
            f"Extension {context.id!r} failed in {hook}(): {exc}"
        ) from exc


def setup_app(app: Any) -> None:
    _install_off_guard(app)
    for plugin in load_plugins():
        context = _contexts[plugin.id]
        context._app = app
        _run_hook("setup_app", context)


def _audit_killed() -> None:
    """One audit row for each extension that the kill switch stopped."""
    if not _killed_by_env:
        return
    try:
        from netmapper.audit import write_audit  # noqa: PLC0415
        from netmapper.database import SessionLocal  # noqa: PLC0415

        with SessionLocal() as db:
            for extension_id in _killed_by_env:
                write_audit(
                    db,
                    actor_username="system",
                    action="extension.killed_by_env",
                    target_type="extension",
                    target_id=extension_id,
                )
            db.commit()
    except Exception:  # noqa: BLE001 - the kill switch must not stop startup
        logger.warning("Could not audit the disabled extensions", exc_info=True)


def _end_upgrade_seed() -> None:
    """With no extension installed, the first start after an upgrade still
    counts as the first sync. Done here, not at load, so that a Core without
    extensions opens no database at import."""
    from netmapper import extension_state  # noqa: PLC0415

    try:
        extension_state.sync_installed([], frozenset())
    except extension_state.StateUnavailable as exc:
        logger.debug("Extension seed mode not updated: %s", _safe(exc))


def run_startup(app: Any, scheduler: Any) -> None:
    load_plugins()
    if _state_unread:
        # A passing database error must not start the app without extensions
        # that may be on. A restart reads the state again.
        message = (
            "The extension state could not be read when Core loaded, so these "
            f"extensions were not imported: {', '.join(_state_unread)}. Check "
            "the database and restart."
        )
        logger.error("%s", _safe(message))
        raise PluginLoadError(message)
    if _none_installed:
        _end_upgrade_seed()
    _audit_killed()
    for plugin in load_plugins():
        context = _contexts[plugin.id]
        context._app, context._scheduler = app, scheduler
        _run_hook("on_startup", context)


def run_shutdown(app: Any) -> None:
    for plugin in reversed(load_plugins()):
        try:
            context = _contexts[plugin.id]
            context._app = app
            plugin.on_shutdown(context)
        except Exception:  # shutdown must visit every extension
            logger.exception("Extension %s failed during shutdown", plugin.id)


def migration_paths() -> List[str]:
    out: List[str] = []
    for plugin in migration_extensions():
        out.extend(str(p) for p in plugin.migration_paths())
    return out


def _reset_for_tests() -> None:
    """Forget loaded extensions and registrations. Tests only."""
    global _plugins, _scheduler_coordinator, _update_check_disabled_reason
    global _none_installed
    with _load_lock:
        _plugins = None
        _state_unread.clear()
        _none_installed = False
        _contexts.clear()
        _killed_by_env.clear()
        _update_check_disabled_reason = None
        _channel_kinds.clear()
        _audit_export_formats.clear()
        _token_scopes.clear()
        _permissions.clear()
        _legal_acceptance_hooks.clear()
        _secrets_providers.clear()
        _owners.clear()
        _declared_kinds.clear()
        _declared_scopes.clear()
        _jobs_removed.clear()
        _scheduler_coordinator = None
