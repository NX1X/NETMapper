"""Abstract base class for DHCP providers.

Each concrete provider implements `fetch_leases` and `test_connection`.
The factory in `factory.py` registers providers by `kind` string and
hands instances to the endpoint layer.

`LeaseDict` is the canonical lease shape NETMapper persists into the
`dhcp_leases` table. All providers MUST emit this shape - the conversion
from provider-native format happens inside the provider, not at the
endpoint.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple, TypedDict


class LeaseDict(TypedDict, total=False):
    """Canonical DHCP lease shape persisted to `dhcp_leases`.

    Required keys: `ip_address`, `mac_address`, `source`.
    Everything else is provider-best-effort.
    """

    ip_address: str
    mac_address: str
    hostname: Optional[str]
    subnet_id: Optional[int]
    client_id: Optional[str]
    valid_lifetime: Optional[int]
    expires_at: Optional[datetime]
    state: str  # "active" | "expired" | "reserved" | "declined"
    source: str  # provider kind, e.g. "kea" | "windows" | "dhcpd"


class ProviderError(Exception):
    """Raised by a provider when fetch fails for a recoverable reason.

    The endpoint layer catches this and writes `last_error` on the
    DhcpSource row. Unhandled exceptions still propagate as 500s so
    operators see bugs.

    `code` is an optional machine-readable reason (for example
    ``ssh_host_key_changed``), stored in `last_error_code`.
    """

    def __init__(self, *args: Any, code: Optional[str] = None) -> None:
        super().__init__(*args)
        self.code = code


def error_result(exc: ProviderError) -> Dict[str, Any]:
    """`test_connection` failure body: ok, detail, and code when there is one."""
    result: Dict[str, Any] = {"ok": False, "detail": str(exc)}
    if exc.code:
        result["code"] = exc.code
    return result


def provider_error_from_host_key(kind: str, exc: Any) -> ProviderError:
    """ProviderError for a refused SSH host key (see netmapper.ssh_host_keys)."""
    return ProviderError(f"{kind}: {exc}", code=getattr(exc, "code", None))


class DhcpProvider(ABC):
    """Base class for every DHCP provider plugin.

    Concrete subclasses implement `fetch_leases` (the hot path) and
    `test_connection` (used by the admin "Test" button on each source).
    They MUST NOT touch the DB - persistence is the endpoint's job.
    """

    #: Provider kind string. Set by the subclass.
    kind: str = ""

    #: True when the provider connects over SSH, so its host key is checked
    #: against the SSH host key store. A provider with more than one
    #: transport also overrides :meth:`ssh_endpoint`.
    uses_ssh: bool = False

    def ssh_endpoint(self, source: Any) -> Optional[Tuple[str, int]]:
        """``(host, port)`` the provider connects to over SSH for ``source``,
        or None when this source does not use SSH."""
        if not self.uses_ssh:
            return None
        return source.hostname, int(source.port or 22)

    @abstractmethod
    async def fetch_leases(self, source: Any) -> List[LeaseDict]:
        """Pull every active lease from the configured DHCP server.

        Args:
            source: A `database.DhcpSource` row carrying hostname, port,
                username, decrypted password (read via the
                EncryptedString TypeDecorator), and `extra_json`.

        Returns:
            A list of `LeaseDict` rows. Empty list when the server has
            no leases. NEVER return None.

        Raises:
            ProviderError: on recoverable failure (timeout, auth, parse).
        """

    @abstractmethod
    async def test_connection(self, source: Any) -> Dict[str, Any]:
        """Quick health probe used by the admin "Test" button.

        Returns:
            `{"ok": True, "detail": "..."}` on success, or
            `{"ok": False, "detail": "..."}` on failure. Never raises -
            the detail string is shown verbatim in the UI.
        """
