"""Per-switch SSH profile: which algorithms (or which protocol) a scan uses.

Every SSH scanner opens its connection through
``ssh_host_keys.open_netmiko``, which calls :func:`effective_profile` and
then :func:`apply_profile` (netmiko) or ``ssh_legacy.open_legacy``
(asyncssh). So the profile is resolved and applied in one place, at
connect time.

Values of the column ``switches.ssh_profile`` (migrations 0062 and 0064):

``default`` (column default from 0.4.0)
    Use the global default, the setting ``ssh_profile_default``
    ("Default SSH profile for switches": strict, compat or legacy; strict
    when not set). Resolved at connect time by :func:`effective_profile`.
    When the global default is ``legacy`` and the switch's device type has
    no legacy adapter (:data:`LEGACY_NETMIKO_TYPES`), the switch uses
    ``compat`` instead.

``strict``
    paramiko 5.1 still offers CBC ciphers, ``3des-cbc`` and the MD5 and
    SHA1 MACs by default. ``strict`` removes them per connection through
    netmiko ``disabled_algorithms``. What is left: AES-CTR and AES-GCM
    ciphers, and the SHA2 MACs (plain and ``-etm@openssh.com``).

``compat``
    paramiko's full default lists (what every scan used before 0.4.0), so a
    switch that only offers CBC ciphers or ``hmac-sha1`` still works.

``legacy``
    asyncssh instead of netmiko and paramiko (``netmapper/ssh_legacy.py``),
    with SHA-1 key exchange (``diffie-hellman-group1-sha1``,
    ``group14-sha1``, ``group-exchange-sha1``), ``ssh-rsa`` (SHA-1) and
    ``ssh-dss`` host keys, CBC ciphers and ``hmac-sha1`` added for this one
    connection (:func:`legacy_algorithm_options`). Nothing global changes.
    Only device types with a legacy adapter may use it
    (:data:`LEGACY_DEVICE_TYPES`). The host key check is the same store
    and policy as every other SSH connection.

``telnet``
    netmiko's ``<device_type>_telnet`` driver. Telnet sends the user name,
    password and all output in clear text, and it has no host key, so no
    host key check runs. Only vendors with a netmiko Telnet driver may use
    it (:data:`TELNET_DEVICE_TYPES`). Per switch only: the global default
    never offers Telnet.

paramiko cannot do what ``legacy`` does: paramiko 5.0 removed SHA-1 key
exchange and ``ssh-rsa`` SHA-1, and paramiko 4.0 removed DSA.
``disabled_algorithms`` can only remove algorithms, never add them.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

PROFILE_DEFAULT = "default"
PROFILE_STRICT = "strict"
PROFILE_COMPAT = "compat"
PROFILE_LEGACY = "legacy"
PROFILE_TELNET = "telnet"
# Every value a switch may store.
SSH_PROFILES = (
    PROFILE_DEFAULT,
    PROFILE_STRICT,
    PROFILE_COMPAT,
    PROFILE_LEGACY,
    PROFILE_TELNET,
)
# Values the global default may take (no Telnet, no "default").
GLOBAL_SSH_PROFILES = (PROFILE_STRICT, PROFILE_COMPAT, PROFILE_LEGACY)
# Column default for a new switch: follow the global default.
DEFAULT_SSH_PROFILE = PROFILE_DEFAULT
# Global default when the setting is not set or cannot be read.
DEFAULT_GLOBAL_SSH_PROFILE = PROFILE_STRICT

# settings_registry key of the global default.
SETTING_KEY = "ssh_profile_default"

SSH_PORT = 22
TELNET_PORT = 23

# Names exactly as in paramiko 5.1 ``Transport._preferred_ciphers`` and
# ``_preferred_macs`` (checked in paramiko/transport.py).
STRICT_DISABLED_CIPHERS = (
    "aes128-cbc",
    "aes192-cbc",
    "aes256-cbc",
    "3des-cbc",
)
STRICT_DISABLED_MACS = (
    "hmac-sha1",
    "hmac-sha1-96",
    "hmac-md5",
    "hmac-md5-96",
)

# NETMapper switch device_type -> netmiko Telnet device type. Only vendors
# whose netmiko 4.8 CLASS_MAPPER has a ``_telnet`` driver for the netmiko
# type the scanner uses. Kept in step with the scanners by
# tests/test_ssh_profiles.py.
TELNET_DEVICE_TYPES: Dict[str, str] = {
    "hp_comware": "hp_comware_telnet",
    "hp_procurve": "hp_procurve_telnet",
    "aruba_aos": "hp_procurve_telnet",
    "cisco_ios": "cisco_ios_telnet",
    "cisco_nxos": "cisco_nxos_telnet",
    "juniper_junos": "juniper_junos_telnet",
    "extreme_exos": "extreme_telnet",
}

# NETMapper switch device_type -> netmiko device type the scanner passes to
# open_netmiko. These are the vendors the asyncssh adapter
# (netmapper/ssh_legacy.py) knows the prompt and pager of. Kept in step with
# the scanners and the adapter by tests/test_ssh_legacy.py.
LEGACY_DEVICE_TYPES: Dict[str, str] = {
    "hp_procurve": "hp_procurve",
    "aruba_aos": "hp_procurve",
    "hp_comware": "hp_comware",
    "cisco_ios": "cisco_ios",
    "extreme_exos": "extreme",
    "juniper_junos": "juniper_junos",
}
LEGACY_NETMIKO_TYPES = frozenset(LEGACY_DEVICE_TYPES.values())

# Algorithms the legacy profile adds to asyncssh's defaults, per connection
# (asyncssh ``+`` syntax: append to the default list). asyncssh 2.24 already
# has diffie-hellman-group14-sha1, ssh-rsa and hmac-sha1 in its defaults;
# they are named here as well so the intent does not depend on that.
LEGACY_KEX_ALGS = (
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
)
LEGACY_HOST_KEY_ALGS = ("ssh-rsa", "ssh-dss")
LEGACY_ENCRYPTION_ALGS = (
    "aes128-cbc",
    "aes192-cbc",
    "aes256-cbc",
    "3des-cbc",
)
LEGACY_MAC_ALGS = ("hmac-sha1", "hmac-sha1-96")


def normalize_profile(value: Optional[str]) -> str:
    """Return a valid stored profile name. None or empty means ``default``.

    Raises ValueError for an unknown name.
    """
    if value is None:
        return DEFAULT_SSH_PROFILE
    name = str(value).strip().lower()
    if not name:
        return DEFAULT_SSH_PROFILE
    if name not in SSH_PROFILES:
        raise ValueError(f"ssh_profile must be one of {list(SSH_PROFILES)}")
    return name


def normalize_global_profile(value: Any) -> str:
    """A valid global default. Anything else (also Telnet) means strict."""
    name = str(value or "").strip().lower()
    return name if name in GLOBAL_SSH_PROFILES else DEFAULT_GLOBAL_SSH_PROFILE


def global_default_profile(db: Any = None) -> str:
    """The global default in force (setting ``ssh_profile_default``).

    Same precedence as every setting in ``settings_registry``. ``db`` is an
    optional session to read through (the API passes the request session);
    without it the registry's short cache is used. Fails closed to
    ``strict`` when the setting cannot be read.
    """
    try:
        from netmapper import settings_registry  # noqa: PLC0415

        return normalize_global_profile(settings_registry.get(SETTING_KEY, db))
    except Exception:  # noqa: BLE001 - fail closed to the strictest profile
        logger.warning(
            "ssh profiles: could not read %s; using strict", SETTING_KEY, exc_info=True
        )
        return DEFAULT_GLOBAL_SSH_PROFILE


def supports_telnet(device_type: Optional[str]) -> bool:
    """True when NETMapper can scan this switch device_type over Telnet."""
    return (device_type or "").strip().lower() in TELNET_DEVICE_TYPES


def supports_legacy(device_type: Optional[str]) -> bool:
    """True when the asyncssh adapter can scan this switch device_type."""
    return (device_type or "").strip().lower() in LEGACY_DEVICE_TYPES


def _legacy_capable(device_type: Optional[str]) -> bool:
    """True for a NETMapper or a netmiko device type the adapter knows."""
    value = (device_type or "").strip().lower()
    return value in LEGACY_DEVICE_TYPES or value in LEGACY_NETMIKO_TYPES


def effective_profile(
    profile: Optional[str],
    device_type: Optional[str] = None,
    global_profile: Optional[str] = None,
) -> str:
    """The profile a connection really uses. The one place that resolves it.

    * ``default`` (or None) becomes the global default (``global_profile``
      when given, else :func:`global_default_profile`).
    * A global ``legacy`` becomes ``compat`` for a device type the legacy
      adapter does not know (``device_type`` may be a NETMapper or a
      netmiko type; None means auto-detect, which needs netmiko).
    * Any explicit per-switch value is returned unchanged. The API rejects
      ``legacy`` and ``telnet`` for device types that cannot use them.
    """
    name = normalize_profile(profile)
    if name != PROFILE_DEFAULT:
        return name
    resolved = (
        normalize_global_profile(global_profile)
        if global_profile is not None
        else global_default_profile()
    )
    if resolved == PROFILE_LEGACY and not _legacy_capable(device_type):
        return PROFILE_COMPAT
    return resolved


def strict_disabled_algorithms() -> Dict[str, List[str]]:
    """The ``disabled_algorithms`` dict for the ``strict`` profile."""
    return {
        "ciphers": list(STRICT_DISABLED_CIPHERS),
        "macs": list(STRICT_DISABLED_MACS),
    }


def legacy_algorithm_options() -> Dict[str, str]:
    """asyncssh connect options for the ``legacy`` profile.

    Each value starts with ``+``: asyncssh appends the names to its own
    default list for this one connection.
    """
    return {
        "kex_algs": "+" + ",".join(LEGACY_KEX_ALGS),
        "server_host_key_algs": "+" + ",".join(LEGACY_HOST_KEY_ALGS),
        "encryption_algs": "+" + ",".join(LEGACY_ENCRYPTION_ALGS),
        "mac_algs": "+" + ",".join(LEGACY_MAC_ALGS),
    }


def _netmiko_telnet_type(device_type: str) -> str:
    from netmiko.ssh_dispatcher import CLASS_MAPPER  # noqa: PLC0415

    telnet_type = f"{device_type}_telnet"
    if telnet_type not in CLASS_MAPPER:
        raise ValueError(
            f"netmiko has no Telnet driver for device type {device_type!r}"
        )
    return telnet_type


def apply_profile(params: Dict[str, Any], profile: Optional[str]) -> Dict[str, Any]:
    """Return a copy of the netmiko ``params`` with the profile applied.

    ``profile`` must already be resolved (:func:`effective_profile`);
    ``default`` or None is resolved here as a fallback.

    * strict: adds the CBC ciphers and MD5/SHA1 MACs to
      ``disabled_algorithms`` (merged with any list already there).
    * compat: no change.
    * telnet: ``device_type`` gets the ``_telnet`` suffix. Raises
      ValueError when netmiko has no Telnet driver for it.
    * legacy: ValueError. A legacy connection does not use netmiko; see
      ``ssh_host_keys.open_netmiko``.
    """
    name = effective_profile(profile, params.get("device_type"))
    result = dict(params)
    if name == PROFILE_STRICT:
        merged: Dict[str, List[str]] = {
            key: list(values)
            for key, values in (result.get("disabled_algorithms") or {}).items()
        }
        for key, values in strict_disabled_algorithms().items():
            current = merged.setdefault(key, [])
            current.extend(v for v in values if v not in current)
        result["disabled_algorithms"] = merged
    elif name == PROFILE_TELNET:
        device_type = str(result.get("device_type") or "")
        if not device_type.endswith("_telnet"):
            result["device_type"] = _netmiko_telnet_type(device_type)
        # SSH-only options mean nothing to the Telnet driver.
        result.pop("disabled_algorithms", None)
    elif name == PROFILE_LEGACY:
        raise ValueError("the legacy SSH profile does not use netmiko")
    return result


_NEGOTIATION_MARKERS = (
    "no acceptable",
    "incompatible ssh",
    "can't match requested host key type",
    "no matching",
)


def is_negotiation_error(exc: BaseException) -> bool:
    """True when ``exc`` (or an exception it wraps) is an SSH algorithm
    negotiation failure, for example paramiko ``IncompatiblePeer`` or
    asyncssh ``KeyExchangeFailed``.

    netmiko wraps paramiko errors in NetmikoTimeoutException and keeps the
    paramiko text, so the text is checked too.
    """
    try:
        from paramiko.ssh_exception import IncompatiblePeer  # noqa: PLC0415
    except ImportError:  # pragma: no cover - paramiko is a hard dependency
        IncompatiblePeer = None  # type: ignore[assignment,misc]  # noqa: N806

    seen: set[int] = set()
    current: Optional[BaseException] = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if IncompatiblePeer is not None and isinstance(current, IncompatiblePeer):
            return True
        text = str(current).lower()
        if any(marker in text for marker in _NEGOTIATION_MARKERS):
            return True
        current = current.__cause__ or current.__context__
    return False


def negotiation_error_message(host: str, profile: Optional[str]) -> str:
    """Scan error text for a failed algorithm negotiation.

    ``profile`` is the effective profile. The text never lists the
    algorithms either side offered.
    """
    name = normalize_profile(profile)
    if name in (PROFILE_STRICT, PROFILE_DEFAULT):
        return (
            f"SSH algorithm negotiation with {host} failed with the strict "
            "SSH profile. The switch may only offer CBC ciphers or MD5/SHA1 "
            "MACs. Set the switch's SSH profile to compat and scan again."
        )
    if name == PROFILE_LEGACY:
        return (
            f"SSH algorithm negotiation with {host} failed with the legacy "
            "SSH profile. The switch offers no algorithm NETMapper supports, "
            "even with SHA-1 key exchange, ssh-rsa, DSA host keys and CBC "
            "ciphers allowed."
        )
    return (
        f"SSH algorithm negotiation with {host} failed with the compat SSH "
        "profile. A switch that only offers SHA-1 key exchange, ssh-rsa "
        "(SHA-1) or DSA host keys needs the legacy SSH profile. Set the "
        "switch's SSH profile to legacy and scan again."
    )
