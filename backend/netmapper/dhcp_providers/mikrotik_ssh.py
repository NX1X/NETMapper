"""MikroTik RouterOS SSH DHCP provider.

Polls RouterOS v6 / v7-with-REST-disabled for DHCP leases via SSH.
This provider is the SSH-transport sibling of the REST-based
``mikrotik`` provider; it is useful when the RouterOS REST API is not
enabled (the default on v6 and on many hardened v7 installs).

Source row contract for kind='mikrotik_ssh':
    hostname:     RouterOS device IP or FQDN
    port:         (optional, default 22) SSH port
    username:     RouterOS SSH username
    password_enc: RouterOS SSH password (Fernet-encrypted at rest)
    transport:    (unused; always SSH)
    extra_json:   (optional; currently unused, reserved for future flags)

The provider executes:
    :put [/ip dhcp-server lease print detail without-paging as-value]

RouterOS ``as-value`` output is a sequence of key=value pairs separated
by semicolons, with each logical lease delimited by a blank line or the
``.id=`` key prefix.  Example output fragment::

    .id=*1;address=192.168.1.10;mac-address=AA:BB:CC:DD:EE:FF;\\
    host-name=mypc;status=bound;expires-after=12h30m00s;server=srv1

Field mapping:
    address        -> ip_address
    mac-address    -> mac_address  (lowercased)
    host-name      -> hostname     (optional)
    expires-after  -> expires_at   (now + parsed RouterOS duration, or None)
    status:
        "bound"    -> state="active"
        "waiting"  -> state="active"
        "offered"  -> state="expired"
        "expired"  -> state="expired"
        anything else -> state="expired"
"""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from netmapper.ssh_host_keys import HostKeyError, apply_host_key_policy

from .base import (
    DhcpProvider,
    LeaseDict,
    ProviderError,
    error_result,
    provider_error_from_host_key,
)
from .factory import DhcpProviderFactory

logger = logging.getLogger(__name__)

# Command to execute on the RouterOS CLI.
_COMMAND = ":put [/ip dhcp-server lease print detail without-paging as-value]"

# RouterOS status strings that represent an "active" lease.
_ACTIVE_STATUSES = {"bound", "waiting"}

# Parse RouterOS time strings: "1w2d3h4m5s", "12h30m00s", "45s", etc.
_TIME_PART_RE = re.compile(r"(\d+)([wdhms])")
_TIME_UNIT_KEYS = {
    "w": "weeks",
    "d": "days",
    "h": "hours",
    "m": "minutes",
    "s": "seconds",
}


def _parse_duration(text: str) -> Optional[timedelta]:
    """Parse a RouterOS time-spec string into a timedelta. None on failure."""
    if not text:
        return None
    delta = timedelta()
    found = False
    for match in _TIME_PART_RE.finditer(text):
        amount = int(match.group(1))
        unit = match.group(2)
        key = _TIME_UNIT_KEYS.get(unit)
        if key:
            delta += timedelta(**{key: amount})
            found = True
    return delta if found else None


def _normalize_mac(mac: str) -> str:
    """Lowercase MAC and normalise separator to colons."""
    mac = mac.lower().replace("-", ":").replace(".", ":")
    if len(mac) == 12 and ":" not in mac:
        mac = ":".join(mac[i : i + 2] for i in range(0, 12, 2))
    return mac


def _parse_as_value_output(text: str) -> List[LeaseDict]:
    """Parse RouterOS ``as-value`` formatted lease output.

    RouterOS separates lease blocks with a blank line; within a block
    fields are ``key=value`` pairs delimited by semicolons.  The
    ``.id=*N`` key marks the start of each record.

    We split on ``\n.id=`` (each new record starts with a dot-id field
    on a new line, or at the very start of the output) and parse each
    block independently.
    """
    # Normalise line endings.
    text = text.replace("\r\n", "\n").replace("\r", "\n")

    # Split on the .id= boundary that RouterOS places at the start of
    # each lease record.  The output may start directly with .id= or
    # with ;.id= (printed inline on the same line as the previous field).
    raw_blocks = re.split(r"(?:^|;|\n)\.id=", text)

    leases: List[LeaseDict] = []
    for block in raw_blocks:
        block = block.strip()
        if not block:
            continue
        # The block content after splitting out .id= is the rest of the
        # key=value pairs.  Prepend a dummy .id marker so we can re-use
        # the same kv parser uniformly.
        kv = _parse_kv_block(block)
        lease = _make_lease(kv)
        if lease is not None:
            leases.append(lease)
    return leases


def _parse_kv_block(block: str) -> Dict[str, str]:
    """Split a RouterOS key=value block into a dict.

    ``as-value`` output separates pairs with semicolons.  Values can
    contain ``=`` signs (e.g. base64 DUID strings), so we split only on
    the FIRST ``=`` per pair.
    """
    result: Dict[str, str] = {}
    # Pairs may be separated by ';' or newlines.
    block = block.replace("\n", ";")
    for pair in block.split(";"):
        pair = pair.strip()
        if not pair or "=" not in pair:
            continue
        key, _, value = pair.partition("=")
        result[key.strip()] = value.strip()
    return result


def _make_lease(kv: Dict[str, str]) -> Optional[LeaseDict]:
    """Convert a parsed kv dict to a LeaseDict. None if mandatory fields missing."""
    ip = kv.get("address")
    mac = kv.get("mac-address")
    if not ip or not mac:
        return None

    hostname = kv.get("host-name") or None
    if hostname and isinstance(hostname, str):
        hostname = hostname.strip() or None

    raw_status = kv.get("status", "").lower()
    state = "active" if raw_status in _ACTIVE_STATUSES else "expired"

    expires_at: Optional[datetime] = None
    expires_after = kv.get("expires-after")
    if expires_after:
        delta = _parse_duration(expires_after)
        if delta is not None:
            expires_at = datetime.now(timezone.utc) + delta

    return {
        "ip_address": str(ip),
        "mac_address": _normalize_mac(str(mac)),
        "hostname": hostname,
        "subnet_id": None,
        "client_id": None,
        "valid_lifetime": None,
        "expires_at": expires_at,
        "state": state,
        "source": "mikrotik_ssh",
    }


class MikrotikSshProvider(DhcpProvider):
    """MikroTik RouterOS SSH DHCP provider.

    Uses paramiko (already a backend dep via the SSH scanners) to connect
    over SSH and run the RouterOS ``/ip dhcp-server lease print`` command.
    The ``asyncio.to_thread`` helper keeps the blocking paramiko calls
    off the async event loop.
    """

    kind = "mikrotik_ssh"
    uses_ssh = True

    async def fetch_leases(self, source: Any) -> List[LeaseDict]:
        import paramiko  # noqa: PLC0415  (local import keeps module import-clean)

        host = source.hostname
        port = int(source.port or 22)
        user = source.username
        password = source.password_enc

        if not host or not user or not password:
            raise ProviderError(
                "mikrotik_ssh source requires hostname, username, and password."
            )

        def _run() -> str:
            client = paramiko.SSHClient()
            # The host key is checked against the store before login
            # (netmapper.ssh_host_keys).
            apply_host_key_policy(client, host=host, port=port)
            try:
                client.connect(
                    hostname=host,
                    port=port,
                    username=user,
                    password=password,
                    timeout=15,
                    auth_timeout=15,
                    banner_timeout=15,
                    look_for_keys=False,
                    allow_agent=False,
                )
            except HostKeyError as exc:
                client.close()
                raise provider_error_from_host_key(self.kind, exc) from exc
            except paramiko.AuthenticationException as exc:
                client.close()
                raise ProviderError(
                    f"mikrotik_ssh: SSH authentication failed: {exc}"
                ) from exc
            except Exception as exc:  # noqa: BLE001
                client.close()
                raise ProviderError(
                    f"mikrotik_ssh: SSH connection failed: {exc}"
                ) from exc

            try:
                # nosec B601 - _COMMAND is a hardcoded module-level constant
                # (line 53), not user input. No injection vector.
                _stdin, stdout, stderr = client.exec_command(
                    _COMMAND, timeout=30
                )  # nosec B601
                exit_status = stdout.channel.recv_exit_status()
                output = stdout.read().decode("utf-8", errors="replace")
                err_text = stderr.read().decode("utf-8", errors="replace")
                if exit_status != 0 and not output.strip():
                    raise ProviderError(
                        f"mikrotik_ssh: command failed (exit {exit_status}): "
                        f"{err_text.strip()[:300]}"
                    )
                return output
            finally:
                client.close()

        try:
            raw_output = await asyncio.to_thread(_run)
        except ProviderError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise ProviderError(
                f"mikrotik_ssh: unexpected error running SSH command: {exc}"
            ) from exc

        return _parse_as_value_output(raw_output)

    async def test_connection(self, source: Any) -> Dict[str, Any]:
        try:
            leases = await self.fetch_leases(source)
            return {
                "ok": True,
                "detail": (
                    f"Connected to RouterOS via SSH. {len(leases)} lease(s) returned."
                ),
            }
        except ProviderError as exc:
            return error_result(exc)


DhcpProviderFactory.register("mikrotik_ssh", MikrotikSshProvider)
