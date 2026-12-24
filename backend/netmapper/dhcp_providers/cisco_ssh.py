"""Cisco IOS / NX-OS SSH DHCP provider.

Polls a Cisco IOS or NX-OS device that is acting as a DHCP server. Both
platforms expose the same command shape::

    show ip dhcp binding

with output columns::

    IP address        Client-ID/                Lease expiration      Type      State  Interface
                      Hardware address
    10.0.20.15        0100.5079.6675.8b         May 27 2026 06:22 PM  Automatic Active
    10.0.20.42        aabb.ccdd.eeff            Infinite              Manual    Active

NX-OS emits a slightly different header (``show ip dhcp binding``) but the
data rows are the same shape. The parser matches on the presence of an
IPv4 address in the first token and a hex-only client-id in the second.

Source row contract for ``kind='cisco_ssh'``:
    hostname:     Cisco device IP or FQDN
    port:         (optional, default 22) SSH port
    username:     SSH username
    password_enc: SSH password (Fernet-encrypted at rest)
    transport:    (unused; always SSH)
    extra_json:   (optional) currently unused
"""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import datetime, timezone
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

_COMMAND = "show ip dhcp binding"

_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
# Cisco client-id shape: "0100.5079.6675.8b" (client type + 6 octets, dotted).
# We accept both that form and the plain 6-octet MAC ("aabb.ccdd.eeff") that
# NX-OS occasionally prints in the same column.
_CID_LONG_RE = re.compile(
    r"^01([0-9a-fA-F]{2})\.([0-9a-fA-F]{4})\.([0-9a-fA-F]{4})\.([0-9a-fA-F]{2})$"
)
_CID_MAC_RE = re.compile(r"^([0-9a-fA-F]{4})\.([0-9a-fA-F]{4})\.([0-9a-fA-F]{4})$")

_LEASE_TIME_RE = re.compile(
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"\d{1,2}\s+\d{4}\s+\d{1,2}:\d{2}\s+(?:AM|PM)",
    re.IGNORECASE,
)


def _mac_from_cid(cid: str) -> Optional[str]:
    """Extract a lowercase-colon MAC from a Cisco client-id or dotted-mac."""
    m = _CID_LONG_RE.match(cid)
    if m:
        # 01<XX>.<YYYY>.<YYYY>.<ZZ> - drop the leading "01" client-type nibble.
        octets = (
            m.group(1),
            m.group(2)[:2],
            m.group(2)[2:],
            m.group(3)[:2],
            m.group(3)[2:],
            m.group(4),
        )
        return ":".join(o.lower() for o in octets)
    m = _CID_MAC_RE.match(cid)
    if m:
        raw = "".join(m.groups())
        return ":".join(raw[i : i + 2] for i in range(0, 12, 2)).lower()
    return None


def _parse_lease_expiration(text: str) -> Optional[datetime]:
    """Parse "May 27 2026 06:22 PM" into a naive UTC datetime.

    Cisco emits "Infinite" or an empty column when the lease is static /
    permanent; both cases return None (no expiration).
    """
    if not text or text.lower().startswith("infinite"):
        return None
    m = _LEASE_TIME_RE.search(text)
    if not m:
        return None
    for fmt in ("%b %d %Y %I:%M %p", "%b %d %Y %I:%M%p"):
        try:
            return datetime.strptime(m.group(0), fmt)
        except ValueError:
            continue
    return None


def _parse_show_ip_dhcp_binding(text: str) -> List[LeaseDict]:
    """Parse Cisco's ``show ip dhcp binding`` output into ``LeaseDict`` rows."""
    leases: List[LeaseDict] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("-"):
            continue

        tokens = stripped.split()
        if len(tokens) < 2:
            continue
        if not _IPV4_RE.match(tokens[0]):
            continue

        ip = tokens[0]
        mac = _mac_from_cid(tokens[1])
        if not mac:
            continue

        # Everything after the client-id token can carry the lease-time,
        # the type (Automatic/Manual/Relay), the state and an interface.
        # We re-join and re-search for the datetime pattern.
        remainder = " ".join(tokens[2:])
        expires_at = _parse_lease_expiration(remainder)

        # State: default active unless output explicitly says otherwise.
        state = "active"
        low = remainder.lower()
        if "expired" in low:
            state = "expired"
        elif "released" in low:
            state = "expired"

        leases.append(
            {
                "ip_address": ip,
                "mac_address": mac,
                "hostname": None,
                "subnet_id": None,
                "client_id": tokens[1],
                "valid_lifetime": None,
                "expires_at": expires_at,
                "state": state,
                "source": "cisco_ssh",
            }
        )
    return leases


class CiscoSshProvider(DhcpProvider):
    """Cisco IOS / NX-OS SSH DHCP provider."""

    kind = "cisco_ssh"
    uses_ssh = True

    async def fetch_leases(self, source: Any) -> List[LeaseDict]:
        import paramiko  # noqa: PLC0415

        host = source.hostname
        port = int(source.port or 22)
        user = source.username
        password = source.password_enc

        if not host or not user or not password:
            raise ProviderError(
                "cisco_ssh source requires hostname, username, and password."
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
                    f"cisco_ssh: SSH authentication failed: {exc}"
                ) from exc
            except Exception as exc:  # noqa: BLE001
                client.close()
                raise ProviderError(f"cisco_ssh: SSH connection failed: {exc}") from exc

            try:
                # nosec B601 - _COMMAND is a module-level constant. IOS also
                # requires disabling paged output; the `terminal length 0`
                # prefix is baked into the command string below.
                combined = "terminal length 0\n" + _COMMAND
                _stdin, stdout, stderr = client.exec_command(
                    combined, timeout=30
                )  # nosec B601
                exit_status = stdout.channel.recv_exit_status()
                output = stdout.read().decode("utf-8", errors="replace")
                err_text = stderr.read().decode("utf-8", errors="replace")
                if exit_status != 0 and not output.strip():
                    raise ProviderError(
                        f"cisco_ssh: command failed (exit {exit_status}): "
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
                f"cisco_ssh: unexpected error running SSH command: {exc}"
            ) from exc

        return _parse_show_ip_dhcp_binding(raw_output)

    async def test_connection(self, source: Any) -> Dict[str, Any]:
        try:
            leases = await self.fetch_leases(source)
        except ProviderError as exc:
            return error_result(exc)
        return {
            "ok": True,
            "detail": f"Connected. {len(leases)} lease(s) returned.",
        }


DhcpProviderFactory.register("cisco_ssh", CiscoSshProvider)


# Suppress the unused-import warning; the imports up top are what we need.
_ = timezone
