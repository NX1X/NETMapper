"""Plugin API: the extension point for NETMapper.

NETMapper Core runs with no plugins. A plugin package installs next to Core
and advertises one object in the ``netmapper.plugins`` entry-point group::

    [project.entry-points."netmapper.plugins"]
    myplugin = "my_package.plugin:plugin"

That object subclasses :class:`Plugin`. Core calls its hooks at fixed points
(see ``main.py``) and consults the registries below wherever behavior is
extensible. Core never imports a plugin package by name.

A plugin declares the plugin API version it was written for in
:attr:`Plugin.plugin_api`. Core loads it only if that value equals
:data:`PLUGIN_API_VERSION`. A missing or different value aborts startup.

Only allowlisted plugins load. Core reads the distribution (package) name of
each entry point and loads it only if that name is in
``NETMAPPER_PLUGIN_ALLOWLIST`` (comma-separated). When the variable is unset
or empty, the allowlist is :data:`DEFAULT_PLUGIN_ALLOWLIST`, which is empty:
deny by default, Core loads no plugin. To load a plugin, set the variable to
the distribution names of the plugins you install. A plugin that is not on
the list is never imported: Core logs a warning that names it and goes on
without it. This stops any installed package (for example a
compromised dependency) from running code in Core just by advertising the
entry point. The allowlist is environment-only, like the other bootstrap
values (see ``settings_registry``): plugins load before a database exists.

Extensions add, never replace. A registry refuses a name that Core already
provides (a built-in DHCP provider, scanner, notification channel kind,
audit export format or secrets provider), logs an error and raises
``ValueError``. Inside ``Plugin.register()`` that aborts startup.

Fail closed: a plugin that is allowlisted and installed but cannot be loaded
aborts startup. Silently starting without it would run the deployment without
features and checks the operator installed. For the same reason
``NETMAPPER_DISABLE_PLUGINS`` is honoured only together with
``NETMAPPER_TESTING=1``.

This module imports nothing from the rest of ``netmapper`` at import time, so
any Core module can import it without cycles.
"""

from __future__ import annotations

import logging
import os
import re
import sys
import threading
from dataclasses import dataclass
from importlib import metadata
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence

logger = logging.getLogger(__name__)

ENTRY_POINT_GROUP = "netmapper.plugins"
ENV_DISABLE = "NETMAPPER_DISABLE_PLUGINS"
ENV_TESTING = "NETMAPPER_TESTING"
ENV_ALLOWLIST = "NETMAPPER_PLUGIN_ALLOWLIST"

#: Distribution names of the plugins Core loads when NETMAPPER_PLUGIN_ALLOWLIST
#: is unset or empty: none. Deny by default; a deployment that installs a
#: plugin names its distribution in NETMAPPER_PLUGIN_ALLOWLIST.
DEFAULT_PLUGIN_ALLOWLIST: tuple = ()

CORE_EDITION = "core"

#: Names that Core provides itself. A plugin may add other names to these
#: registries, but never one of these (extensions add, never replace). Keep
#: them equal to ``main._ALL_KNOWN_CHANNEL_KINDS``, ``main._AUDIT_EXPORT_FORMATS``
#: and the built-ins of ``secrets_provider.get_active_provider``; a test checks.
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

#: Version of the plugin interface. Bump only when an existing plugin would
#: break. A plugin must declare the same value or Core refuses to load it.
PLUGIN_API_VERSION = "1"


class PluginLoadError(RuntimeError):
    """An installed plugin could not be loaded. Startup must not continue."""


class Plugin:
    """Base class for edition plugins. Every hook is optional."""

    #: Short unique name, used in logs and ``GET /capabilities``.
    name: str = "plugin"
    #: Edition this plugin turns the deployment into, or None to leave it.
    edition: Optional[str] = None
    #: Feature flags reported by ``GET /capabilities``.
    features: Sequence[str] = ()
    #: Plugin API version this plugin was written for. Must equal
    #: PLUGIN_API_VERSION. Declare it as a literal: a value imported from
    #: Core always matches, so the check would prove nothing.
    plugin_api: Optional[str] = None
    #: Release version of the plugin package, reported by ``GET /capabilities``
    #: under ``plugin_versions`` and in the startup log. None to omit it.
    version: Optional[str] = None

    def register(self) -> None:
        """Fill the registries in this module. Runs once, at load time, before
        the FastAPI app exists. Import the plugin's ORM models here so they
        attach to ``netmapper.database.Base``."""

    def setup_app(self, app: Any) -> None:
        """Add routers and middleware. Runs at import of ``netmapper.main``,
        after Core's own middleware is installed."""

    def on_startup(self, app: Any, scheduler: Any) -> None:
        """Runs inside Core's startup event, after the database is ready and
        the background scheduler exists. Register scheduler jobs here."""

    def on_shutdown(self, app: Any) -> None:
        """Runs inside Core's shutdown event."""

    def migration_paths(self) -> Sequence[str]:
        """Alembic ``versions`` directories owned by this plugin. Revisions in
        them must live on their own branch label."""
        return ()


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


_channel_kinds: Dict[str, ChannelKind] = {}
_audit_export_formats: Dict[str, AuditExportFormat] = {}
_secrets_providers: Dict[str, Callable[[], Any]] = {}
_token_scopes: set = set()
_legal_acceptance_hooks: List[Callable[..., None]] = []
_scheduler_coordinator: Optional[Any] = None
_update_check_disabled_reason: Optional[str] = None


def _safe(value: Any) -> str:
    """``redaction.log_safe``, imported late so this module stays a leaf."""
    from netmapper.redaction import log_safe  # noqa: PLC0415

    return log_safe(value)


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
    if kind in CORE_NOTIFICATION_CHANNEL_KINDS:
        refuse_override(
            "notification channel kind", kind, "it is built into NETMapper Core"
        )
    if kind in _channel_kinds:
        refuse_override("notification channel kind", kind, "it is already registered")
    _channel_kinds[kind] = ChannelKind(kind, handler, validate)


def notification_channel(kind: str) -> Optional[ChannelKind]:
    load_plugins()
    return _channel_kinds.get(kind)


def notification_channel_kinds() -> List[str]:
    load_plugins()
    return sorted(_channel_kinds)


def register_audit_export_format(
    name: str, formatter: Callable[[Sequence[Any]], str], media_type: str, filename: str
) -> None:
    """Add a ``?format=<name>`` to ``GET /admin/audit-log/export``."""
    if name in CORE_AUDIT_EXPORT_FORMATS:
        refuse_override("audit export format", name, "it is built into NETMapper Core")
    if name in _audit_export_formats:
        refuse_override("audit export format", name, "it is already registered")
    _audit_export_formats[name] = AuditExportFormat(
        name, formatter, media_type, filename
    )


def audit_export_format(name: str) -> Optional[AuditExportFormat]:
    load_plugins()
    return _audit_export_formats.get(name)


def audit_export_format_names() -> List[str]:
    load_plugins()
    return sorted(_audit_export_formats)


def register_token_scopes(scopes: Sequence[str]) -> None:
    """Add API token scopes on top of Core's coarse ``read`` / ``write``."""
    _token_scopes.update(scopes)


def token_scopes() -> frozenset:
    load_plugins()
    return frozenset(_token_scopes)


def register_legal_acceptance_hook(hook: Callable[..., None]) -> None:
    """Call ``hook(db=, acceptance=, doc=, username=, ip=)`` after a user
    accepts a legal document. Failures are logged and swallowed by Core."""
    _legal_acceptance_hooks.append(hook)


def legal_acceptance_hooks() -> List[Callable[..., None]]:
    load_plugins()
    return list(_legal_acceptance_hooks)


def register_secrets_provider(name: str, factory: Callable[[], Any]) -> None:
    """Make ``NETMAPPER_SECRETS_PROVIDER=<name>`` resolve to ``factory()``."""
    name = name.lower().strip()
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

    Core's check polls the public Core image tags. A plugin whose builds ship
    on another release channel calls this, so that its users are not told
    about Core releases that they cannot install. ``reason`` goes to the log."""
    global _update_check_disabled_reason
    _update_check_disabled_reason = reason


def update_check_disabled_reason() -> Optional[str]:
    """The reason given to :func:`disable_update_check`, or None if the update
    check is on."""
    load_plugins()
    return _update_check_disabled_reason


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

_plugins: Optional[List[Plugin]] = None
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


def plugin_allowlist() -> frozenset:
    """Normalised distribution names that may load as plugins.

    ``NETMAPPER_PLUGIN_ALLOWLIST`` (comma- or space-separated) when it is set
    and not empty, else :data:`DEFAULT_PLUGIN_ALLOWLIST` (empty: no plugin)."""
    raw = os.environ.get(ENV_ALLOWLIST, "")
    names = [n for n in re.split(r"[,\s]+", raw) if n.strip()]
    if not names:
        names = list(DEFAULT_PLUGIN_ALLOWLIST)
    return frozenset(_normalize_name(n) for n in names)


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
    main = sys.modules.get("netmapper.main")
    version = getattr(getattr(main, "app", None), "version", None)
    if isinstance(version, str) and version:
        return version
    try:
        return metadata.version("netmapper")
    except metadata.PackageNotFoundError:
        return "unknown"


def _check_plugin_api(ep_name: str, plugin: Plugin) -> None:
    """Refuse a plugin whose ``plugin_api`` is not exactly PLUGIN_API_VERSION.

    Runs before ``register()``, so a refused plugin never touches the
    registries. Logs one error line that names both values, then raises."""
    declared = getattr(plugin, "plugin_api", None)
    if declared == PLUGIN_API_VERSION:
        return
    name = getattr(plugin, "name", None) or ep_name
    core = _core_version()
    what = (
        "declares no plugin API"
        if declared is None
        else f"declares plugin API {declared!r}"
    )
    parts = core.split(".")
    target = (
        f"Core {parts[0]}.{parts[1]}.x"
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit()
        else "this Core release"
    )
    message = (
        f"Plugin {name!r} {what}, but this NETMapper Core {core} provides "
        f"plugin API {PLUGIN_API_VERSION!r}. Refusing to load it. "
        f"Install a plugin build made for {target}."
    )
    logger.error(message)
    raise RuntimeError(message)


def load_plugins() -> List[Plugin]:
    """Discover, instantiate and register every allowlisted plugin. Idempotent.

    An installed plugin whose distribution is not on :func:`plugin_allowlist`
    is skipped with a WARNING and never imported. Raises
    :class:`PluginLoadError` if an allowlisted plugin fails.
    """
    global _plugins
    if _plugins is not None:
        return _plugins
    with _load_lock:
        if _plugins is not None:
            return _plugins
        loaded: List[Plugin] = []
        # Publish the (still empty) list first: register() hooks may call
        # registry getters, which call back into load_plugins().
        _plugins = loaded
        if _plugins_disabled():
            logger.info("Plugins disabled for this test process.")
            return loaded
        allowlist = plugin_allowlist()
        try:
            for ep in sorted(
                metadata.entry_points(group=ENTRY_POINT_GROUP), key=lambda e: e.name
            ):
                dist_name, dist_version = _entry_point_dist(ep)
                if dist_name is None or _normalize_name(dist_name) not in allowlist:
                    # Values from package metadata: log_safe, never raw.
                    logger.warning(
                        "Plugin %s from distribution %s %s is not on the plugin "
                        "allowlist (%s=%s); not loaded. Add the distribution "
                        "name to %s to load it.",
                        _safe(ep.name),
                        _safe(dist_name or "<unknown>"),
                        _safe(dist_version or "<unknown>"),
                        ENV_ALLOWLIST,
                        _safe(",".join(sorted(allowlist)) or "<empty>"),
                        ENV_ALLOWLIST,
                    )
                    continue
                try:
                    obj = ep.load()
                    plugin = obj() if isinstance(obj, type) else obj
                    if not isinstance(plugin, Plugin):
                        raise TypeError(
                            f"entry point {ep.name!r} resolved to {type(plugin).__name__}, "
                            "expected a netmapper.extensions.Plugin"
                        )
                    _check_plugin_api(ep.name, plugin)
                    plugin.register()
                except Exception as exc:
                    raise PluginLoadError(
                        f"Plugin {ep.name!r} ({ep.value}) is installed but failed to load: {exc}. "
                        "Refusing to start without it. Fix or uninstall the plugin."
                    ) from exc
                loaded.append(plugin)
                logger.info(
                    "Loaded plugin %s (version=%s, distribution=%s %s, "
                    "edition=%s, plugin_api=%s)",
                    _safe(plugin.name),
                    _safe(plugin.version),
                    _safe(dist_name),
                    _safe(dist_version),
                    _safe(plugin.edition),
                    _safe(plugin.plugin_api),
                )
        except BaseException:
            _plugins = None
            raise
        return loaded


def get_plugins() -> List[Plugin]:
    return load_plugins()


def edition() -> str:
    for plugin in load_plugins():
        if plugin.edition:
            return plugin.edition
    return CORE_EDITION


def features() -> List[str]:
    out: List[str] = []
    for plugin in load_plugins():
        out.extend(plugin.features)
    return sorted(set(out))


def plugin_versions() -> Dict[str, str]:
    """``{plugin name: release version}`` for every loaded plugin that sets
    :attr:`Plugin.version`. Empty for Core without plugins."""
    return {
        plugin.name: str(plugin.version) for plugin in load_plugins() if plugin.version
    }


def setup_app(app: Any) -> None:
    for plugin in load_plugins():
        plugin.setup_app(app)


def run_startup(app: Any, scheduler: Any) -> None:
    for plugin in load_plugins():
        plugin.on_startup(app, scheduler)


def run_shutdown(app: Any) -> None:
    for plugin in reversed(load_plugins()):
        try:
            plugin.on_shutdown(app)
        except Exception:  # shutdown must visit every plugin
            logger.exception("Plugin %s failed during shutdown", plugin.name)


def migration_paths() -> List[str]:
    out: List[str] = []
    for plugin in load_plugins():
        out.extend(str(p) for p in plugin.migration_paths())
    return out


def _reset_for_tests() -> None:
    """Forget loaded plugins and registrations. Tests only."""
    global _plugins, _scheduler_coordinator, _update_check_disabled_reason
    with _load_lock:
        _plugins = None
        _update_check_disabled_reason = None
        _channel_kinds.clear()
        _audit_export_formats.clear()
        _token_scopes.clear()
        _legal_acceptance_hooks.clear()
        _secrets_providers.clear()
        _scheduler_coordinator = None
