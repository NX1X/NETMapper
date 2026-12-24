"""Windows Server DHCP provider.

Runs PowerShell against a Windows Server's DHCP role to enumerate
leases. Two transports are supported:

  - 'ssh'   - PowerShell-over-SSH via the OpenSSH server feature
              (Windows Server 2019+). Uses paramiko (already a project
              dep). Cleaner cross-platform story.
  - 'winrm' - WinRM with Kerberos / NTLM auth. Requires the `pywinrm`
              Python package which has NOT yet passed the
              security-auditor gate. The class accepts this transport
              and emits a clear ProviderError pointing at the audit
              until pywinrm lands.

Source row contract for kind='windows':
    hostname:     Windows Server hostname or IP
    port:         SSH 22 / WinRM 5985 (default per transport)
    username:     Domain\\user or local user
    password_enc: Plaintext-when-read via EncryptedString
    transport:    'ssh' | 'winrm'
    extra_json:   (optional) {"scope_filter": ["10.0.0.0", "192.168.0.0"]}
                  to limit Get-DhcpServerv4Scope to a subset.

PowerShell command run on the target:
    Get-DhcpServerv4Scope | ForEach-Object {
        Get-DhcpServerv4Lease -ScopeId $_.ScopeId -AllLeases
    } | ConvertTo-Json -Compress

Output is JSON; we parse it into the canonical LeaseDict shape.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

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

# The PowerShell pipeline that gathers leases from every scope on the
# Windows DHCP server. -AllLeases includes expired + declined rows so
# we can render the full picture (the frontend can filter by state).
_PS_COMMAND_ALL_SCOPES = (
    "$ErrorActionPreference = 'Stop'; "
    "Get-DhcpServerv4Scope | ForEach-Object { "
    "Get-DhcpServerv4Lease -ScopeId $_.ScopeId -AllLeases "
    "} | ConvertTo-Json -Compress -Depth 5"
)


# Mapping from Get-DhcpServerv4Lease.AddressState to our canonical state.
_WIN_STATE_MAP = {
    "Active": "active",
    "ActiveReservation": "reserved",
    "InactiveReservation": "reserved",
    "Declined": "declined",
    "Expired": "expired",
}


def _parse_windows_lease(raw: dict) -> Optional[LeaseDict]:
    """Convert a Get-DhcpServerv4Lease entry to the canonical LeaseDict.

    Returns None when the row is missing the bare-minimum keys (IP and
    ClientId). PowerShell sometimes emits rows with empty addresses for
    placeholder scopes; we skip those rather than fail the whole batch.
    """
    ip = raw.get("IPAddress")
    # IPAddress in PowerShell JSON is an object {Address, AddressFamily, ...}
    # when serialized via ConvertTo-Json. Pull the IPAddressToString field
    # if present; otherwise stringify the Address int as a fallback.
    if isinstance(ip, dict):
        ip = ip.get("IPAddressToString") or ip.get("Address") or None
    if not ip:
        return None

    client_id = raw.get("ClientId")
    if not client_id:
        return None
    # ClientId is typically dash-separated hex (e.g. "00-1a-6d-aa-bb-cc").
    # Normalise to lowercase colon format used by NETMapper.
    mac = str(client_id).strip().lower().replace("-", ":")

    hostname = raw.get("HostName") or None
    address_state = raw.get("AddressState") or "Active"
    state = _WIN_STATE_MAP.get(address_state, "active")

    expires_at: Optional[datetime] = None
    expiry = raw.get("LeaseExpiryTime")
    # PowerShell ConvertTo-Json emits dates as "/Date(123456789000)/" with
    # millisecond epochs; or as an ISO-8601 string depending on serializer.
    if isinstance(expiry, str):
        # Try the /Date(...)/ format first
        if expiry.startswith("/Date("):
            try:
                ms = int(expiry[6:-2])  # strip "/Date(" and ")/"
                expires_at = datetime.fromtimestamp(ms / 1000, tz=timezone.utc)
            except (ValueError, IndexError):
                expires_at = None
        else:
            # ISO-8601
            try:
                expires_at = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
                # Drop tzinfo to keep naive-UTC convention used elsewhere.
                if expires_at.tzinfo is not None:
                    expires_at = expires_at.replace(tzinfo=None)
            except ValueError:
                expires_at = None

    return {
        "ip_address": str(ip),
        "mac_address": mac,
        "hostname": hostname if hostname else None,
        "subnet_id": None,  # Windows uses ScopeId; we don't map it 1:1
        "client_id": str(client_id),
        "valid_lifetime": None,
        "expires_at": expires_at,
        "state": state,
        "source": "windows",
    }


def _parse_powershell_json(stdout: str) -> List[LeaseDict]:
    """Parse the PowerShell command output into a list of LeaseDicts.

    PowerShell's ConvertTo-Json emits a bare object when there's exactly
    one row and an array when there are several. Normalise to a list.
    """
    text = stdout.strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ProviderError(f"PowerShell output not valid JSON: {exc}") from exc

    if isinstance(data, dict):
        items = [data]
    elif isinstance(data, list):
        items = data
    else:
        raise ProviderError(f"Unexpected PowerShell JSON shape: {type(data)!r}")

    leases: List[LeaseDict] = []
    for raw in items:
        parsed = _parse_windows_lease(raw)
        if parsed is not None:
            leases.append(parsed)
    return leases


class WindowsServerProvider(DhcpProvider):
    """Windows Server DHCP provider with ssh/winrm transport."""

    kind = "windows"
    # Only the ssh transport (the default) uses SSH; WinRM does not.
    uses_ssh = True

    def ssh_endpoint(self, source: Any) -> Optional[Tuple[str, int]]:
        if (source.transport or "ssh").lower() != "ssh":
            return None
        return source.hostname, int(source.port or 22)

    async def fetch_leases(self, source: Any) -> List[LeaseDict]:
        transport = (source.transport or "ssh").lower()
        if transport == "ssh":
            return await self._fetch_via_ssh(source)
        if transport == "winrm":
            return await self._fetch_via_winrm(source)
        raise ProviderError(
            f"Unknown Windows transport {transport!r}; expected 'ssh' or 'winrm'"
        )

    async def _fetch_via_ssh(self, source: Any) -> List[LeaseDict]:
        """SSH into the Windows DHCP server and run the PowerShell command.

        Uses paramiko (already a project dep). Runs in a worker thread
        via asyncio.to_thread so we don't block the FastAPI event loop -
        SSH negotiation is sync I/O.
        """
        import asyncio

        # Local import so the rest of the module doesn't pay paramiko's
        # startup cost when only the Kea provider is used.
        import paramiko  # noqa: PLC0415

        host = source.hostname
        port = int(source.port or 22)
        user = source.username
        password = source.password_enc  # decrypted by EncryptedString

        if not host or not user or not password:
            raise ProviderError(
                "Windows SSH source requires hostname, username, and password."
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
                raise ProviderError(f"SSH auth failed: {exc}") from exc
            except Exception as exc:  # noqa: BLE001 - network errors
                client.close()
                raise ProviderError(f"SSH connect failed: {exc}") from exc

            try:
                # `powershell.exe -NoProfile -Command ...` keeps profile
                # init out of the command stream so we get clean JSON.
                # nosec B601 - _PS_COMMAND_ALL_SCOPES is a hardcoded
                # module-level constant (line 48), not user input.
                full = (
                    "powershell.exe -NoProfile -ExecutionPolicy Bypass "
                    f'-Command "{_PS_COMMAND_ALL_SCOPES}"'
                )
                _stdin, stdout, stderr = client.exec_command(
                    full, timeout=60
                )  # nosec B601
                exit_status = stdout.channel.recv_exit_status()
                out = stdout.read().decode("utf-8", errors="replace")
                err = stderr.read().decode("utf-8", errors="replace")
                if exit_status != 0:
                    raise ProviderError(
                        f"PowerShell exited {exit_status}: {err.strip()[:500]}"
                    )
                return out
            finally:
                client.close()

        stdout = await asyncio.to_thread(_run)
        return _parse_powershell_json(stdout)

    async def _fetch_via_winrm(self, source: Any) -> List[LeaseDict]:
        """WinRM transport via pypsrp.

        pypsrp 0.9.1 wraps PowerShell Remoting Protocol over WinRM with
        pyspnego for NTLM/Kerberos auth. The Client uses a synchronous
        I/O loop internally (requests-based), so we run it through
        `asyncio.to_thread` to avoid blocking the FastAPI event loop.

        Default transport is HTTP on 5985 with NTLM. For HTTPS / Kerberos /
        domain accounts, the source row's port + extra_json carry the
        knobs:
            port:       5985 (http, default) | 5986 (https)
            extra_json: {"ssl": true|false,
                         "auth": "ntlm"|"kerberos"|"basic",
                         "cert_validation": true|false}
        """
        import asyncio
        import json as _json

        # Local import keeps the rest of the module pypsrp-free in case
        # the dep isn't available for any reason (e.g. tests that mock
        # the provider).
        from pypsrp.client import Client  # noqa: PLC0415

        host = source.hostname
        port = int(source.port or 5985)
        user = source.username
        password = source.password_enc

        if not host or not user or not password:
            raise ProviderError(
                "Windows WinRM source requires hostname, username, and password."
            )

        # Defaults: HTTP / NTLM / no cert validation (LAN use case).
        ssl = False
        auth = "ntlm"
        cert_validation = False
        if source.extra_json:
            try:
                extra = _json.loads(source.extra_json)
                if isinstance(extra, dict):
                    if isinstance(extra.get("ssl"), bool):
                        ssl = extra["ssl"]
                    if extra.get("auth") in ("ntlm", "kerberos", "basic"):
                        auth = extra["auth"]
                    if isinstance(extra.get("cert_validation"), bool):
                        cert_validation = extra["cert_validation"]
            except (ValueError, TypeError):
                logger.debug("windows: extra_json is not valid JSON; using defaults")

        def _run() -> str:
            try:
                with Client(
                    host,
                    username=user,
                    password=password,
                    port=port,
                    ssl=ssl,
                    auth=auth,
                    cert_validation=cert_validation,
                ) as client:
                    out, _streams, had_errors = client.execute_ps(
                        _PS_COMMAND_ALL_SCOPES
                    )
            except Exception as exc:  # noqa: BLE001
                raise ProviderError(f"WinRM connect/execute failed: {exc}") from exc
            if had_errors:
                # `out` may still have partial JSON; pass through error
                # stream as the failure message.
                raise ProviderError(
                    f"PowerShell reported errors over WinRM: {str(out)[:500]}"
                )
            return out if isinstance(out, str) else str(out)

        stdout = await asyncio.to_thread(_run)
        return _parse_powershell_json(stdout)

    async def test_connection(self, source: Any) -> Dict[str, Any]:
        """Run a tiny PowerShell command and confirm the channel works.

        For SSH we just call fetch_leases and count results - if SSH +
        DHCP cmdlet both succeed, we're connected. The user sees the
        count, which is more informative than a vague "OK".
        """
        try:
            leases = await self.fetch_leases(source)
            return {
                "ok": True,
                "detail": f"Connected via {source.transport}. {len(leases)} lease(s) returned.",
            }
        except ProviderError as exc:
            return error_result(exc)


# Register on import.
DhcpProviderFactory.register("windows", WindowsServerProvider)
