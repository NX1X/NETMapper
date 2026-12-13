"""dhcp_kea.py - Kea DHCP Control Agent integration (v0.1).

Polls the Kea Control Agent JSON-RPC endpoint for DHCPv4 leases and persists
them in the ``dhcp_leases`` table.

v0.1 scope: fetch-and-persist leases via the Kea Control Agent HTTP API.
Feature is disabled (endpoints return 503) when ``DHCP_KEA_URL`` is unset.

Future v0.2 - passive switch snoop (deferred):
    An alternative to the Kea API pull approach is to listen on the switch for
    DHCP relay packets (via SPAN/port-mirror or sFlow) and parse the lease
    information directly from the wire. This removes the dependency on Kea's
    Control Agent being exposed, but requires raw-packet capture access (root
    or CAP_NET_RAW on the container). Implementation is queued for v0.2 pending
    a decision on the network access model and container security profile.

Environment variables:
    DHCP_KEA_URL                    - Kea Control Agent base URL
                                      (e.g. http://kea-ctrl-agent:8000)
    DHCP_KEA_USERNAME               - Optional HTTP Basic auth username
    DHCP_KEA_PASSWORD               - Optional HTTP Basic auth password
    DHCP_KEA_REFRESH_INTERVAL_SECONDS - Refresh interval in seconds (default 300)
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from typing import Any, Optional

import aiohttp

logger = logging.getLogger(__name__)

# ============================================
# Configuration
# ============================================

KEA_URL_ENV = "DHCP_KEA_URL"
KEA_USERNAME_ENV = "DHCP_KEA_USERNAME"
KEA_PASSWORD_ENV = "DHCP_KEA_PASSWORD"
KEA_INTERVAL_ENV = "DHCP_KEA_REFRESH_INTERVAL_SECONDS"

DEFAULT_REFRESH_INTERVAL = 300
_TIMEOUT_SECONDS = 10


def kea_url() -> Optional[str]:
    """Return the configured Kea Control Agent URL, or None when unset."""
    return os.environ.get(KEA_URL_ENV) or None


def kea_username() -> Optional[str]:
    return os.environ.get(KEA_USERNAME_ENV) or None


def kea_password() -> Optional[str]:
    return os.environ.get(KEA_PASSWORD_ENV) or None


def kea_refresh_interval() -> int:
    """Return the configured refresh interval in seconds."""
    try:
        return max(60, int(os.environ.get(KEA_INTERVAL_ENV, DEFAULT_REFRESH_INTERVAL)))
    except (ValueError, TypeError):
        return DEFAULT_REFRESH_INTERVAL


def is_enabled() -> bool:
    """Return True iff DHCP_KEA_URL is configured."""
    return bool(kea_url())


# ============================================
# Lease parsing
# ============================================

# Shape returned to callers and stored in DB.
# Maps directly to the DhcpLease ORM model.
DhcpLeaseDict = dict  # type alias for readability in annotations


def _parse_kea_epoch(epoch: Any) -> Optional[datetime]:
    """Convert a Kea epoch (integer Unix seconds) to a naive UTC datetime."""
    if epoch is None:
        return None
    try:
        # Naive parity with DhcpLease.expires_at DB column.
        return datetime.fromtimestamp(int(epoch), tz=timezone.utc).replace(tzinfo=None)
    except (ValueError, TypeError, OSError):
        return None


def _kea_state_to_str(state: Any) -> str:
    """Convert a Kea lease state integer to a human-readable string.

    Kea encodes lease state as an integer:
        0 = default/active, 1 = declined, 2 = expired-reclaimed
        3 = reserved (returned by lease4-get-all when configured).
    """
    _MAP = {
        0: "active",
        1: "declined",
        2: "expired",
        3: "reserved",
    }
    try:
        return _MAP.get(int(state), "active")
    except (ValueError, TypeError):
        return "active"


def _parse_lease(raw: dict) -> DhcpLeaseDict:
    """Parse one Kea lease dict into our internal shape."""
    ip = raw.get("ip-address", "")
    mac = raw.get("hw-address", "")
    hostname = raw.get("hostname") or None
    subnet_id = raw.get("subnet-id")
    client_id = raw.get("client-id") or None
    valid_lifetime = raw.get("valid-lft")
    cltt = raw.get("cltt")  # client-last-transaction-time (Unix epoch)

    # expires_at = cltt + valid_lifetime  (approximate)
    expires_at: Optional[datetime] = None
    if cltt is not None and valid_lifetime is not None:
        try:
            # Naive parity with DhcpLease.expires_at DB column.
            expires_at = datetime.fromtimestamp(
                int(cltt) + int(valid_lifetime), tz=timezone.utc
            ).replace(tzinfo=None)
        except (ValueError, TypeError, OSError):
            expires_at = None

    state = _kea_state_to_str(raw.get("state", 0))

    return {
        "ip_address": ip,
        "mac_address": mac,
        "hostname": hostname,
        "subnet_id": int(subnet_id) if subnet_id is not None else None,
        "client_id": client_id,
        "valid_lifetime": int(valid_lifetime) if valid_lifetime is not None else None,
        "expires_at": expires_at,
        "state": state,
        "source": "kea",
    }


# ============================================
# Kea API client
# ============================================


async def fetch_leases(
    ca_url: str,
    username: Optional[str] = None,
    password: Optional[str] = None,
) -> list[DhcpLeaseDict]:
    """Fetch all DHCPv4 leases from the Kea Control Agent.

    Posts ``{command: "lease4-get-all", service: ["dhcp4"]}`` to the Control
    Agent endpoint. Parses the ``arguments.leases`` array.

    Args:
        ca_url:   Base URL of the Kea Control Agent (e.g. http://kea:8000).
        username: Optional HTTP Basic auth username.
        password: Optional HTTP Basic auth password.

    Returns:
        A list of lease dicts; empty list on empty response.

    Raises:
        aiohttp.ClientError: On network failure (timeout, connection refused).
        ValueError:          On unexpected JSON shape or Kea error result code.
    """
    endpoint = ca_url.rstrip("/") + "/"

    auth = None
    if username and password:
        auth = aiohttp.BasicAuth(username, password)

    payload = {
        "command": "lease4-get-all",
        "service": ["dhcp4"],
    }

    timeout = aiohttp.ClientTimeout(total=_TIMEOUT_SECONDS)
    async with aiohttp.ClientSession(auth=auth, timeout=timeout) as session:
        async with session.post(endpoint, json=payload) as resp:
            resp.raise_for_status()
            data = await resp.json(content_type=None)

    # Kea returns a list with one result object per service.
    if not isinstance(data, list) or len(data) == 0:
        raise ValueError(f"Unexpected Kea response shape: {type(data)!r}")

    result = data[0]
    result_code = result.get("result", -1)

    # result == 0 = success; result == 3 = empty (no leases yet, not an error)
    if result_code not in (0, 3):
        text = result.get("text", "")
        raise ValueError(f"Kea lease4-get-all returned result={result_code}: {text!r}")

    if result_code == 3:
        # Kea "empty" response - not an error, just no leases.
        return []

    arguments = result.get("arguments", {})
    raw_leases = arguments.get("leases", [])
    if not isinstance(raw_leases, list):
        raise ValueError(f"Kea arguments.leases is not a list: {type(raw_leases)!r}")

    return [_parse_lease(r) for r in raw_leases]


# ============================================
# DB persistence
# ============================================


def persist_leases(db, leases: list[DhcpLeaseDict]) -> int:
    """Upsert a fresh batch of Kea leases into the ``dhcp_leases`` table.

    Strategy: replace-all for the 'kea' source.  Clear all existing kea rows
    and insert the new snapshot.  This is intentionally simple: the table is
    a point-in-time snapshot, not a history log.  Lease deletions (device
    released its lease) are reflected immediately.

    Returns the count of rows inserted.
    """
    from netmapper.database import DhcpLease

    now = datetime.now(timezone.utc)
    db.query(DhcpLease).filter(DhcpLease.source == "kea").delete(
        synchronize_session=False
    )

    for lease_dict in leases:
        row = DhcpLease(
            ip_address=lease_dict["ip_address"],
            mac_address=lease_dict["mac_address"],
            hostname=lease_dict.get("hostname"),
            subnet_id=lease_dict.get("subnet_id"),
            client_id=lease_dict.get("client_id"),
            valid_lifetime=lease_dict.get("valid_lifetime"),
            expires_at=lease_dict.get("expires_at"),
            state=lease_dict.get("state", "active"),
            source="kea",
            fetched_at=now,
        )
        db.add(row)

    db.commit()
    return len(leases)


async def refresh_leases_from_kea(db) -> int:
    """Top-level coroutine: fetch from Kea + persist. Returns lease count.

    Logs but does not raise on failure; the scheduler job wraps this.
    """
    url = kea_url()
    if not url:
        logger.warning("dhcp_kea.refresh: DHCP_KEA_URL not set, skipping")
        return 0

    try:
        leases = await fetch_leases(url, kea_username(), kea_password())
        count = persist_leases(db, leases)
        logger.info("dhcp_kea.refresh: persisted %d leases from %s", count, url)
        return count
    except Exception:  # noqa: BLE001
        logger.warning(
            "dhcp_kea.refresh: failed to fetch/persist leases", exc_info=True
        )
        return 0
