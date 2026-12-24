"""OpenWrt SSH DHCP provider.

OpenWrt uses dnsmasq for DHCP by default. The lease file at
``/tmp/dhcp.leases`` is a plain-text, space-separated table with one row
per lease::

    1717500000 aa:bb:cc:dd:ee:ff 10.0.0.101 laptop-01 01:aa:bb:cc:dd:ee:ff
    1717500123 11:22:33:44:55:66 10.0.0.102 * *

Columns, left to right:
    1. Absolute UNIX epoch (seconds) at which the lease expires.
       ``0`` means static / permanent.
    2. Client MAC address (lowercase colon-separated).
    3. Assigned IPv4 address.
    4. Client hostname, or ``*`` when the client didn't send one.
    5. Client-id, or ``*`` when not set.

Some builds also serve DHCPv6 leases in the same file; those rows carry
an IID and a DUID in different positions. We reject anything without a
plain IPv4 in the third column.

Source row contract for ``kind='openwrt_ssh'``:
    hostname:     OpenWrt router IP or FQDN
    port:         (optional, default 22) SSH port
    username:     SSH username (usually ``root``)
    password_enc: SSH password (Fernet-encrypted at rest)
    transport:    (unused; always SSH)
    extra_json:   (optional) ``{"leases_path": "/tmp/dhcp.leases"}`` to
                  override the default path for atypical images.
"""

from __future__ import annotations

import asyncio
import json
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

# nosec B108 - not a local temp file. This is the dnsmasq lease-file path
# *on the remote OpenWrt router*, read over SSH (see module docstring); it is
# never opened on the NETMapper host. Overridable per source via
# extra_json {"leases_path": ...}.
_DEFAULT_LEASES_PATH = "/tmp/dhcp.leases"  # nosec B108

_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")


def _parse_leases_file(text: str) -> List[LeaseDict]:
    """Parse the dnsmasq /tmp/dhcp.leases format into ``LeaseDict`` rows."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    leases: List[LeaseDict] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        # DHCPv6 duid-only rows start with "duid " - skip them.
        if stripped.startswith("duid "):
            continue

        tokens = stripped.split()
        if len(tokens) < 4:
            continue
        try:
            expires_epoch = int(tokens[0])
        except ValueError:
            continue
        mac = tokens[1].lower()
        ip = tokens[2]
        hostname_raw = tokens[3]

        if not _MAC_RE.match(mac):
            continue
        if not _IPV4_RE.match(ip):
            continue

        expires_at: Optional[datetime] = None
        if expires_epoch > 0:
            try:
                expires_at = datetime.fromtimestamp(
                    expires_epoch, tz=timezone.utc
                ).replace(tzinfo=None)
            except (OverflowError, OSError, ValueError):
                expires_at = None

        state = "active"
        if expires_at is not None and expires_at < now:
            state = "expired"

        client_id = tokens[4] if len(tokens) >= 5 and tokens[4] != "*" else None
        hostname = hostname_raw if hostname_raw not in ("", "*") else None

        leases.append(
            {
                "ip_address": ip,
                "mac_address": mac,
                "hostname": hostname,
                "subnet_id": None,
                "client_id": client_id,
                "valid_lifetime": None,
                "expires_at": expires_at,
                "state": state,
                "source": "openwrt_ssh",
            }
        )
    return leases


class OpenWrtSshProvider(DhcpProvider):
    """OpenWrt / dnsmasq SSH DHCP provider.

    Reads /tmp/dhcp.leases via ``cat`` over SSH. Tries with ``sudo`` on
    fallback in case the operator has locked down the file permissions.
    """

    kind = "openwrt_ssh"
    uses_ssh = True

    async def fetch_leases(self, source: Any) -> List[LeaseDict]:
        import paramiko  # noqa: PLC0415

        host = source.hostname
        port = int(source.port or 22)
        user = source.username
        password = source.password_enc

        if not host or not user or not password:
            raise ProviderError(
                "openwrt_ssh source requires hostname, username, and password."
            )

        leases_path = _DEFAULT_LEASES_PATH
        if getattr(source, "extra_json", None):
            try:
                extra = json.loads(source.extra_json)
                if isinstance(extra, dict) and extra.get("leases_path"):
                    leases_path = str(extra["leases_path"])
            except (ValueError, TypeError):
                # Malformed extra_json - fall back to the default; the create
                # endpoint is responsible for JSON validation.
                pass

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
                    f"openwrt_ssh: SSH authentication failed: {exc}"
                ) from exc
            except Exception as exc:  # noqa: BLE001
                client.close()
                raise ProviderError(
                    f"openwrt_ssh: SSH connection failed: {exc}"
                ) from exc

            try:
                # nosec B601 - leases_path is drawn from an operator-owned
                # DhcpSource.extra_json validated at the create endpoint, not
                # from user input. No shell-injection vector.
                cmd_plain = f"cat {leases_path!s}"
                cmd_sudo = f"sudo -n cat {leases_path!s}"
                for cmd in (cmd_plain, cmd_sudo):
                    _stdin, stdout, stderr = client.exec_command(
                        cmd, timeout=30
                    )  # nosec B601
                    exit_status = stdout.channel.recv_exit_status()
                    if exit_status == 0:
                        return stdout.read().decode("utf-8", errors="replace")
                    err = stderr.read().decode("utf-8", errors="replace")
                    if "permission denied" not in err.lower():
                        raise ProviderError(
                            f"openwrt_ssh: cat failed (exit {exit_status}): "
                            f"{err.strip()[:300]}"
                        )
                raise ProviderError(
                    f"openwrt_ssh: unable to read {leases_path} "
                    f"(permission denied even under sudo)."
                )
            finally:
                client.close()

        try:
            raw_output = await asyncio.to_thread(_run)
        except ProviderError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise ProviderError(
                f"openwrt_ssh: unexpected error reading leases file: {exc}"
            ) from exc

        return _parse_leases_file(raw_output)

    async def test_connection(self, source: Any) -> Dict[str, Any]:
        try:
            leases = await self.fetch_leases(source)
        except ProviderError as exc:
            return error_result(exc)
        return {
            "ok": True,
            "detail": f"Connected. {len(leases)} lease(s) returned.",
        }


DhcpProviderFactory.register("openwrt_ssh", OpenWrtSshProvider)
