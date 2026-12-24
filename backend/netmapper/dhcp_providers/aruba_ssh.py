"""Aruba Instant / ArubaOS SSH DHCP provider.

Polls an Aruba Instant AP cluster or ArubaOS controller over SSH for the
DHCP binding table. Both AOS 6/8 (controllers) and Aruba Instant
(cluster master) expose::

    show ip dhcp-binding

The output columns are documented as::

    IP address        Client Info       Lease Expiration      Type       VLAN
    10.0.20.15        aa:bb:cc:dd:ee:ff Wed May 27 18:22:35   automatic  20

The parser is deliberately loose - it recognises IP + MAC on each row and
best-effort captures the lease expiration and VLAN. Rows that do not
carry both an IPv4 address and a MAC are dropped.

Source row contract for ``kind='aruba_ssh'``:
    hostname:     Aruba controller / cluster-master IP or FQDN
    port:         (optional, default 22) SSH port
    username:     SSH username
    password_enc: SSH password (Fernet-encrypted at rest)
    transport:    (unused; always SSH)
    extra_json:   (optional) currently unused; reserved for a ``vlan`` filter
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

_COMMAND = "show ip dhcp-binding"

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_MAC_RE = re.compile(r"\b([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
_LEASE_EXPIRE_RE = re.compile(
    r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"\d{1,2}\s+\d{1,2}:\d{2}:\d{2}(?:\s+\d{4})?",
)


def _normalize_mac(mac: str) -> str:
    """Return canonical lowercase-colon MAC address."""
    return mac.lower().replace("-", ":")


def _parse_lease_time(text: str) -> Optional[datetime]:
    """Parse the "Wed May 27 18:22:35" (with optional year) format.

    Returns a naive UTC datetime (matches DhcpLease.expires_at). Aruba's
    output omits the year when the current year is intended; assume the
    current year when it's absent.
    """
    if not text:
        return None
    for fmt in ("%a %b %d %H:%M:%S %Y", "%a %b %d %H:%M:%S"):
        try:
            dt = datetime.strptime(text, fmt)
        except ValueError:
            continue
        if "%Y" not in fmt:
            dt = dt.replace(year=datetime.now(timezone.utc).year)
        return dt
    return None


def _parse_show_ip_dhcp_binding(text: str) -> List[LeaseDict]:
    """Parse the ``show ip dhcp-binding`` output into ``LeaseDict`` rows."""
    leases: List[LeaseDict] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("---"):
            continue
        # Skip the header row heuristically: real rows start with an IPv4.
        ip_match = _IPV4_RE.search(stripped)
        if not ip_match:
            continue
        mac_match = _MAC_RE.search(stripped)
        if not mac_match:
            continue
        expire_match = _LEASE_EXPIRE_RE.search(stripped)
        expires_at = _parse_lease_time(expire_match.group(0)) if expire_match else None

        # VLAN: last token that is an integer <= 4094 works in practice.
        vlan: Optional[int] = None
        for tok in reversed(stripped.split()):
            if tok.isdigit():
                v = int(tok)
                if 1 <= v <= 4094:
                    vlan = v
                    break

        lease: LeaseDict = {
            "ip_address": ip_match.group(0),
            "mac_address": _normalize_mac(mac_match.group(0)),
            "hostname": None,
            "subnet_id": vlan,
            "client_id": None,
            "valid_lifetime": None,
            "expires_at": expires_at,
            "state": "active",
            "source": "aruba_ssh",
        }
        leases.append(lease)
    return leases


class ArubaSshProvider(DhcpProvider):
    """Aruba Instant / ArubaOS SSH DHCP provider.

    Uses paramiko to SSH into the controller / cluster master and run
    ``show ip dhcp-binding``. Blocking I/O runs on ``asyncio.to_thread``
    so it does not stall the FastAPI event loop.
    """

    kind = "aruba_ssh"
    uses_ssh = True

    async def fetch_leases(self, source: Any) -> List[LeaseDict]:
        import paramiko  # noqa: PLC0415

        host = source.hostname
        port = int(source.port or 22)
        user = source.username
        password = source.password_enc

        if not host or not user or not password:
            raise ProviderError(
                "aruba_ssh source requires hostname, username, and password."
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
                    f"aruba_ssh: SSH authentication failed: {exc}"
                ) from exc
            except Exception as exc:  # noqa: BLE001
                client.close()
                raise ProviderError(f"aruba_ssh: SSH connection failed: {exc}") from exc

            try:
                # nosec B601 - _COMMAND is a hardcoded module-level constant
                # (see line 43), not user input. No injection vector.
                _stdin, stdout, stderr = client.exec_command(
                    _COMMAND, timeout=30
                )  # nosec B601
                exit_status = stdout.channel.recv_exit_status()
                output = stdout.read().decode("utf-8", errors="replace")
                err_text = stderr.read().decode("utf-8", errors="replace")
                if exit_status != 0 and not output.strip():
                    raise ProviderError(
                        f"aruba_ssh: command failed (exit {exit_status}): "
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
                f"aruba_ssh: unexpected error running SSH command: {exc}"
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


DhcpProviderFactory.register("aruba_ssh", ArubaSshProvider)
