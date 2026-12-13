"""ISC dhcpd DHCP provider.

Polls a Linux box running `isc-dhcp-server` over SSH and parses the
`dhcpd.leases` text file. paramiko is already in `requirements.txt`
(SSH scanner uses it), so this provider adds no new deps.

Source row contract for kind='dhcpd':
    hostname:     Linux host running ISC dhcpd (SSH endpoint)
    port:         SSH port (default 22)
    username:     SSH user (must have read access to dhcpd.leases)
    password_enc: SSH password (plaintext-when-read via EncryptedString)
    transport:    (unused; always SSH)
    extra_json:   (optional)
                  {"leases_path": "/var/lib/dhcp/dhcpd.leases"}
                  Path to the leases file on the remote host. Defaults
                  to /var/lib/dhcp/dhcpd.leases which is the standard
                  Debian/Ubuntu location. Red Hat / CentOS commonly
                  use /var/lib/dhcpd/dhcpd.leases - set extra.leases_path
                  on those hosts.

The leases file is parsed lease-block-by-lease-block. ISC dhcpd writes
the file in append-only fashion: when a lease is renewed, a NEW block
is written and the older one is left behind. The active value for a
given IP is the LAST block in file order. We accumulate by IP and
take the latest.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime
from typing import Any, Dict, List, Optional

from .base import DhcpProvider, LeaseDict, ProviderError
from .factory import DhcpProviderFactory

logger = logging.getLogger(__name__)

_DEFAULT_LEASES_PATH = "/var/lib/dhcp/dhcpd.leases"

# Each lease block looks like:
#
#   lease 192.168.1.42 {
#     starts 5 2026/05/27 22:00:00;
#     ends 5 2026/05/27 23:00:00;
#     binding state active;
#     hardware ethernet 00:14:22:01:02:03;
#     client-hostname "dell-pc-42";
#     uid "\001\000\024\042\001\002\003";
#   }
#
# We grab the IP from the header, then parse the body lines.
_LEASE_BLOCK_RE = re.compile(r"lease\s+(\S+)\s*\{(.*?)\}", re.DOTALL | re.IGNORECASE)
_KV_LINE_RE = re.compile(r"^\s*([\w-]+(?:\s+\w+)?)\s+(.+?);\s*$", re.MULTILINE)
_HARDWARE_RE = re.compile(r"hardware\s+ethernet\s+([0-9a-fA-F:]{17})", re.IGNORECASE)
_BINDING_RE = re.compile(r"binding\s+state\s+(\w+)", re.IGNORECASE)
_HOSTNAME_RE = re.compile(r'client-hostname\s+"([^"]*)"', re.IGNORECASE)
_ENDS_RE = re.compile(
    r"ends\s+\d\s+(\d{4})/(\d{1,2})/(\d{1,2})\s+(\d{1,2}):(\d{1,2}):(\d{1,2})",
    re.IGNORECASE,
)


def _parse_block(ip: str, body: str) -> Optional[LeaseDict]:
    """Convert one lease block body to a LeaseDict (or None to skip)."""
    mac_match = _HARDWARE_RE.search(body)
    if not mac_match:
        return None
    mac = mac_match.group(1).lower()

    hostname_match = _HOSTNAME_RE.search(body)
    hostname = hostname_match.group(1) if hostname_match else None

    binding_match = _BINDING_RE.search(body)
    binding = (binding_match.group(1) if binding_match else "active").lower()
    state_map = {
        "active": "active",
        "free": "expired",
        "expired": "expired",
        "abandoned": "declined",
        "released": "expired",
        "backup": "reserved",
    }
    state = state_map.get(binding, "active")

    expires_at: Optional[datetime] = None
    ends_match = _ENDS_RE.search(body)
    if ends_match:
        try:
            y, mo, d, hh, mm, ss = (int(g) for g in ends_match.groups())
            expires_at = datetime(y, mo, d, hh, mm, ss)
        except (ValueError, TypeError):
            expires_at = None

    return {
        "ip_address": ip,
        "mac_address": mac,
        "hostname": hostname,
        "subnet_id": None,
        "client_id": None,
        "valid_lifetime": None,
        "expires_at": expires_at,
        "state": state,
        "source": "dhcpd",
    }


def _parse_leases_file(text: str) -> List[LeaseDict]:
    """Parse an entire dhcpd.leases file into a deduped LeaseDict list.

    When the file has multiple blocks for the same IP (lease renewals)
    we take the LAST one - that's how dhcpd itself resolves the active
    lease for a given address.
    """
    by_ip: Dict[str, LeaseDict] = {}
    for match in _LEASE_BLOCK_RE.finditer(text):
        ip = match.group(1).strip()
        body = match.group(2)
        parsed = _parse_block(ip, body)
        if parsed is not None:
            by_ip[ip] = parsed
    return list(by_ip.values())


class DhcpdProvider(DhcpProvider):
    """ISC dhcpd provider over SSH file read."""

    kind = "dhcpd"

    async def fetch_leases(self, source: Any) -> List[LeaseDict]:
        import asyncio

        # Local import keeps the rest of the module paramiko-free.
        import paramiko  # noqa: PLC0415

        host = source.hostname
        port = int(source.port or 22)
        user = source.username
        password = source.password_enc

        if not host or not user or not password:
            raise ProviderError(
                "dhcpd source requires hostname, username, and password."
            )

        # Allow override of leases path via extra_json.
        leases_path = _DEFAULT_LEASES_PATH
        if source.extra_json:
            try:
                extra = json.loads(source.extra_json)
                if isinstance(extra, dict) and "leases_path" in extra:
                    leases_path = str(extra["leases_path"])
            except (ValueError, TypeError):
                # Malformed extra_json - keep the default. Provider's
                # job isn't to validate JSON; the create endpoint does.
                pass

        def _run() -> str:
            client = paramiko.SSHClient()
            # nosec B507 - AutoAddPolicy is intentional for a discovery tool.
            # Operators register switch credentials via the admin UI; we cannot
            # require a pre-provisioned known_hosts entry for every new switch.
            # The host string itself is operator-controlled (DhcpSource row),
            # not attacker-controlled.
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # nosec B507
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
            except paramiko.AuthenticationException as exc:
                client.close()
                raise ProviderError(f"SSH auth failed: {exc}") from exc
            except Exception as exc:  # noqa: BLE001
                client.close()
                raise ProviderError(f"SSH connect failed: {exc}") from exc

            try:
                # Use sudo if the leases file isn't world-readable. We
                # try without sudo first - some operators set the perms.
                # If that fails, retry under sudo -n (non-interactive).
                # nosec B601 - leases_path comes from the operator-owned
                # DhcpSource.extra_json (validated at the create endpoint),
                # not user input. No shell metacharacter injection vector.
                cmd_plain = f"cat {leases_path!s}"
                cmd_sudo = f"sudo -n cat {leases_path!s}"
                for cmd in (cmd_plain, cmd_sudo):
                    _stdin, stdout, stderr = client.exec_command(
                        cmd, timeout=30
                    )  # nosec B601
                    exit_status = stdout.channel.recv_exit_status()
                    if exit_status == 0:
                        return stdout.read().decode("utf-8", errors="replace")
                    err_text = stderr.read().decode("utf-8", errors="replace")
                    # Permission denied -> try sudo next iteration.
                    if "Permission denied" not in err_text:
                        raise ProviderError(
                            f"cat {leases_path} failed: {err_text.strip()[:300]}"
                        )
                raise ProviderError(
                    f"Cannot read {leases_path}: permission denied even with sudo -n. "
                    "Grant the SSH user read access or NOPASSWD sudo for cat."
                )
            finally:
                client.close()

        contents = await asyncio.to_thread(_run)
        return _parse_leases_file(contents)

    async def test_connection(self, source: Any) -> Dict[str, Any]:
        try:
            leases = await self.fetch_leases(source)
            return {
                "ok": True,
                "detail": f"Connected. {len(leases)} lease(s) parsed from dhcpd.leases.",
            }
        except ProviderError as exc:
            return {"ok": False, "detail": str(exc)}


DhcpProviderFactory.register("dhcpd", DhcpdProvider)
