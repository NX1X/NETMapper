"""Read and check ``netmapper-extension.toml``.

Each extension ships this file in its wheel. Core finds it in the file list of
the installed distribution and reads it as data. It never imports the package
to read it, so an extension that is not loaded runs no code.

The rules are those of ``docs/extensions/manifest.schema.json``, checked here in
plain Python, plus the checks that the schema cannot express (the route
prefixes, permission keys and table prefix must use the manifest's own id).

This module imports nothing from the rest of ``netmapper``, so
``netmapper.extensions`` can import it without cycles.
"""

from __future__ import annotations

import hashlib
import re
import tomllib
from dataclasses import dataclass
from typing import Any, Mapping, NoReturn, Optional, Tuple

MANIFEST_FILENAME = "netmapper-extension.toml"

#: The interface version this Core provides.
INTERFACE_VERSION = "2"

#: Longest id. PostgreSQL cuts identifiers at 63 bytes, and the longest name
#: made from an id is ``alembic_version_ext_<id>_pkc``.
EXTENSION_ID_MAX = 39

_ID_RE = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
_VERSION_RE = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?"
)
_REVISION_RE = re.compile(r"[0-9A-Za-z_]+")
_PERMISSION_RE = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*:[a-z0-9_.:-]+")
_SCOPE_RE = re.compile(r"[a-z][a-z0-9_.:-]*")
_NAME_RE = re.compile(r"[a-z][a-z0-9_-]*")
_PATH_PART_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")

_TOP_KEYS = frozenset(
    {
        "id",
        "name",
        "summary",
        "version",
        "interface",
        "requires",
        "critical",
        "default_enabled",
        "min_core_revision",
        "migrations",
        "provides",
        "data",
    }
)
_PROVIDES_KEYS = frozenset(
    {
        "route_prefixes",
        "permissions",
        "token_scopes",
        "channel_kinds",
        "audit_formats",
        "secrets_providers",
        "scheduler_coordinator",
        "legal_acceptance_hook",
        "disable_update_check",
        "jobs",
        "table_prefix",
        "ui",
    }
)


class ManifestError(ValueError):
    """The manifest is missing or breaks a rule.

    ``extension_id`` is the manifest's id if it could be read and is valid, so
    that the kill switch can still name a broken extension."""

    def __init__(self, message: str, extension_id: Optional[str] = None) -> None:
        super().__init__(message)
        self.extension_id = extension_id


@dataclass(frozen=True)
class ExtensionManifest:
    id: str
    name: str
    version: str
    interface: str
    summary: str = ""
    requires: Tuple[str, ...] = ()
    critical: bool = False
    default_enabled: bool = False
    min_core_revision: Optional[str] = None
    #: Alembic ``versions`` directory, relative to the install location.
    migrations: Optional[str] = None
    route_prefixes: Tuple[str, ...] = ()
    #: ``(key, description)`` pairs.
    permissions: Tuple[Tuple[str, str], ...] = ()
    token_scopes: Tuple[str, ...] = ()
    channel_kinds: Tuple[str, ...] = ()
    audit_formats: Tuple[str, ...] = ()
    secrets_providers: Tuple[str, ...] = ()
    scheduler_coordinator: bool = False
    legal_acceptance_hook: bool = False
    disable_update_check: bool = False
    jobs: Tuple[str, ...] = ()
    table_prefix: Optional[str] = None
    ui: bool = False
    data_reads: str = ""
    data_sends: str = ""
    #: SHA-256 of the file as shipped.
    sha256: str = ""


def is_valid_id(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) <= EXTENSION_ID_MAX
        and _ID_RE.fullmatch(value) is not None
    )


def table_prefix_for(extension_id: str) -> str:
    """The prefix every table of one extension starts with."""
    return f"ext_{extension_id.replace('-', '_')}_"


def _fail(message: str) -> NoReturn:
    raise ManifestError(message)


def _string(value: Any, field: str, longest: int, shortest: int = 0) -> str:
    if not isinstance(value, str) or not shortest <= len(value) <= longest:
        _fail(f"{field} must be a string of {shortest} to {longest} characters")
    return value


def _boolean(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        _fail(f"{field} must be true or false")
    return value


def _table(value: Any, field: str, allowed: frozenset) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        _fail(f"{field} must be a table")
    unknown = sorted(set(value) - allowed)
    if unknown:
        _fail(f"{field} has unknown keys: {', '.join(map(repr, unknown))}")
    return value


def _names(
    value: Any, field: str, pattern: re.Pattern, longest: int = 64
) -> Tuple[str, ...]:
    """A list of unique strings that each match ``pattern``."""
    if not isinstance(value, list):
        _fail(f"{field} must be a list")
    for item in value:
        if (
            not isinstance(item, str)
            or len(item) > longest
            or not pattern.fullmatch(item)
        ):
            _fail(f"{field} has an invalid entry: {item!r}")
    if len(set(value)) != len(value):
        _fail(f"{field} has a repeated entry")
    return tuple(value)


def _permissions(value: Any, extension_id: str) -> Tuple[Tuple[str, str], ...]:
    if not isinstance(value, list):
        _fail("provides.permissions must be a list")
    out = []
    for entry in value:
        item = _table(
            entry, "provides.permissions entry", frozenset({"key", "description"})
        )
        key = item.get("key")
        if not isinstance(key, str) or not _PERMISSION_RE.fullmatch(key):
            _fail(f"provides.permissions has an invalid key: {key!r}")
        if not key.startswith(f"{extension_id}:"):
            _fail(f"permission key {key!r} must start with '{extension_id}:'")
        text = _string(item.get("description"), f"description of {key}", 200, 1)
        out.append((key, text))
    if len({key for key, _ in out}) != len(out):
        _fail("provides.permissions has a repeated key")
    return tuple(out)


def _migrations_path(value: Any) -> str:
    """A relative directory inside the install location."""
    if not isinstance(value, str) or not all(
        _PATH_PART_RE.fullmatch(part) for part in value.split("/")
    ):
        _fail("migrations must be a relative directory, such as 'pkg/versions'")
    return value


def _build(data: Mapping[str, Any], digest: str) -> ExtensionManifest:
    _table(data, "the manifest", _TOP_KEYS)
    missing = [k for k in ("id", "name", "version", "interface") if k not in data]
    if missing:
        _fail(f"missing required keys: {', '.join(missing)}")
    extension_id = data["id"]
    if not is_valid_id(extension_id):
        _fail(
            f"invalid id {extension_id!r}: use lowercase letters, digits and single "
            f"hyphens, start with a letter, at most {EXTENSION_ID_MAX} characters"
        )
    if data["interface"] != INTERFACE_VERSION:
        _fail(
            f"interface is {data['interface']!r}, but this Core provides "
            f"extension interface {INTERFACE_VERSION!r}"
        )
    version = data["version"]
    if not isinstance(version, str) or not _VERSION_RE.fullmatch(version):
        _fail(f"version {version!r} is not a Semantic Version")

    requires = _names(
        data.get("requires", []), "requires", _ID_RE, longest=EXTENSION_ID_MAX
    )
    revision = data.get("min_core_revision")
    if revision is not None and (
        not isinstance(revision, str) or not _REVISION_RE.fullmatch(revision)
    ):
        _fail(f"invalid min_core_revision: {revision!r}")

    provides = _table(data.get("provides", {}), "provides", _PROVIDES_KEYS)

    def names(key: str, pattern: re.Pattern = _NAME_RE) -> Tuple[str, ...]:
        return _names(provides.get(key, []), f"provides.{key}", pattern)

    def flag(key: str) -> bool:
        return _boolean(provides.get(key, False), f"provides.{key}")

    own_prefixes = (f"/admin/ext/{extension_id}/", f"/ext/{extension_id}/")
    route_prefixes = provides.get("route_prefixes", [])
    if not isinstance(route_prefixes, list) or any(
        p not in own_prefixes for p in route_prefixes
    ):
        _fail(f"provides.route_prefixes may only hold {' and '.join(own_prefixes)}")
    if len(set(route_prefixes)) != len(route_prefixes):
        _fail("provides.route_prefixes has a repeated entry")

    prefix = provides.get("table_prefix")
    if prefix is not None and prefix != table_prefix_for(extension_id):
        _fail(f"provides.table_prefix must be '{table_prefix_for(extension_id)}'")

    migrations = data.get("migrations")
    if migrations is not None:
        migrations = _migrations_path(migrations)
        if revision is None or prefix is None:
            _fail("migrations needs min_core_revision and provides.table_prefix")

    texts = _table(data.get("data", {}), "data", frozenset({"reads", "sends"}))
    manifest = ExtensionManifest(
        id=extension_id,
        name=_string(data["name"], "name", 80, 1),
        version=version,
        interface=data["interface"],
        summary=_string(data.get("summary", ""), "summary", 200),
        requires=requires,
        critical=_boolean(data.get("critical", False), "critical"),
        default_enabled=_boolean(data.get("default_enabled", False), "default_enabled"),
        min_core_revision=revision,
        migrations=migrations,
        route_prefixes=tuple(route_prefixes),
        permissions=_permissions(provides.get("permissions", []), extension_id),
        token_scopes=names("token_scopes", _SCOPE_RE),
        channel_kinds=names("channel_kinds"),
        audit_formats=names("audit_formats"),
        secrets_providers=names("secrets_providers"),
        scheduler_coordinator=flag("scheduler_coordinator"),
        legal_acceptance_hook=flag("legal_acceptance_hook"),
        disable_update_check=flag("disable_update_check"),
        jobs=names("jobs"),
        table_prefix=prefix,
        ui=flag("ui"),
        data_reads=_string(texts.get("reads", ""), "data.reads", 1000),
        data_sends=_string(texts.get("sends", ""), "data.sends", 1000),
        sha256=digest,
    )
    if (manifest.secrets_providers or manifest.scheduler_coordinator) and not (
        manifest.critical
    ):
        _fail("a secrets provider or scheduler coordinator needs critical = true")
    return manifest


def parse_manifest(raw: bytes) -> ExtensionManifest:
    """Parse and check the content of one manifest file."""
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ManifestError(f"{MANIFEST_FILENAME} is not valid TOML: {exc}") from exc
    try:
        return _build(data, hashlib.sha256(raw).hexdigest())
    except ManifestError as exc:
        found = data.get("id")
        exc.extension_id = found if is_valid_id(found) else None
        raise


def read_manifest(dist: Any) -> ExtensionManifest:
    """The manifest of an installed distribution
    (``importlib.metadata.Distribution``). Does not import anything."""
    found = [f for f in (dist.files or ()) if f.name == MANIFEST_FILENAME]
    if len(found) != 1:
        problem = "has no" if not found else "has more than one"
        raise ManifestError(
            f"the distribution {problem} {MANIFEST_FILENAME}. This Core provides "
            f"extension interface {INTERFACE_VERSION!r}, which needs exactly one. "
            "Install an extension build made for this Core release (an editable "
            "install does not list the file)."
        )
    try:
        raw = found[0].locate().read_bytes()
    except OSError as exc:
        raise ManifestError(f"cannot read {MANIFEST_FILENAME}: {exc}") from exc
    return parse_manifest(raw)
