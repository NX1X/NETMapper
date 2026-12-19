"""
firewall_scanners - Firewall ARP scanner package.

FIREWALL_REGISTRY maps vendor name strings to their scanner classes.
Use it for scheduler wiring:

    cls = FIREWALL_REGISTRY[channel["vendor"]]
    scanner = cls(channel["config"])
    result = await scanner.run(vlan_filter=vlan_id)

The registry is read-only. Firewall scanners handle firewall API
credentials, so there is no plugin hook to add or replace one: a new vendor
is Core code (extensions add, never replace).
"""

from types import MappingProxyType

from .checkpoint import CheckpointScanner
from .fortinet import FortinetScanner
from .palo_alto import PaloAltoScanner

FIREWALL_REGISTRY = MappingProxyType(
    {
        "checkpoint": CheckpointScanner,
        "fortinet": FortinetScanner,
        "palo_alto": PaloAltoScanner,
    }
)

__all__ = [
    "CheckpointScanner",
    "FortinetScanner",
    "PaloAltoScanner",
    "FIREWALL_REGISTRY",
]
