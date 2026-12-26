"""Per-switch SSH profile: which algorithms (or which protocol) a scan uses.

Every SSH scanner opens netmiko through ``ssh_host_keys.open_netmiko``,
which calls :func:`apply_profile`. So the profile is applied in one place.

Profiles (column ``switches.ssh_profile``, migration 0062):

``strict`` (default)
    paramiko 5.1 still offers CBC ciphers, ``3des-cbc`` and the MD5 and
    SHA1 MACs by default. ``strict`` removes them per connection through
    netmiko ``disabled_algorithms``. What is left: AES-CTR and AES-GCM
    ciphers, and the SHA2 MACs (plain and ``-etm@openssh.com``).

``compat``
    paramiko's full default lists (what every scan used before 0.4.0), so a
    switch that only offers CBC ciphers or ``hmac-sha1`` still works.

``telnet``
    netmiko's ``<device_type>_telnet`` driver. Telnet sends the user name,
    password and all output in clear text, and it has no host key, so no
    host key check runs. Only vendors with a netmiko Telnet driver may use
    it (:data:`TELNET_DEVICE_TYPES`).

Not possible with any profile: switches that only offer SHA1 key exchange
(``diffie-hellman-group1-sha1``, ``group14-sha1``, ``group-exchange-sha1``),
``ssh-rsa`` (SHA1) host keys or DSA (``ssh-dss``) host keys. paramiko 5.0
removed SHA1 key exchange and ``ssh-rsa`` SHA1, and paramiko 4.0 removed
DSA. ``disabled_algorithms`` can only remove algorithms, never add them.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

PROFILE_STRICT = "strict"
PROFILE_COMPAT = "compat"
PROFILE_TELNET = "telnet"
SSH_PROFILES = (PROFILE_STRICT, PROFILE_COMPAT, PROFILE_TELNET)
DEFAULT_SSH_PROFILE = PROFILE_STRICT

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


def normalize_profile(value: Optional[str]) -> str:
    """Return a valid profile name. None or empty means ``strict``.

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


def supports_telnet(device_type: Optional[str]) -> bool:
    """True when NETMapper can scan this switch device_type over Telnet."""
    return (device_type or "").strip().lower() in TELNET_DEVICE_TYPES


def strict_disabled_algorithms() -> Dict[str, List[str]]:
    """The ``disabled_algorithms`` dict for the ``strict`` profile."""
    return {
        "ciphers": list(STRICT_DISABLED_CIPHERS),
        "macs": list(STRICT_DISABLED_MACS),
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

    * strict: adds the CBC ciphers and MD5/SHA1 MACs to
      ``disabled_algorithms`` (merged with any list already there).
    * compat: no change.
    * telnet: ``device_type`` gets the ``_telnet`` suffix. Raises
      ValueError when netmiko has no Telnet driver for it.
    """
    name = normalize_profile(profile)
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
    return result


_NEGOTIATION_MARKERS = (
    "no acceptable",
    "incompatible ssh",
    "can't match requested host key type",
)


def is_negotiation_error(exc: BaseException) -> bool:
    """True when ``exc`` (or an exception it wraps) is an SSH algorithm
    negotiation failure, for example paramiko ``IncompatiblePeer``.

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
    """Scan error text for a failed algorithm negotiation."""
    name = normalize_profile(profile)
    if name == PROFILE_STRICT:
        return (
            f"SSH algorithm negotiation with {host} failed with the strict "
            "SSH profile. The switch may only offer CBC ciphers or MD5/SHA1 "
            "MACs. Set the switch's SSH profile to compat and scan again."
        )
    return (
        f"SSH algorithm negotiation with {host} failed. The switch offers "
        "no algorithm NETMapper supports. Switches that need SHA1 key "
        "exchange, ssh-rsa (SHA1) or DSA host keys are not supported yet."
    )
