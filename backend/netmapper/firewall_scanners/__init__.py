"""
firewall_scanners - Firewall ARP scanner package.

FIREWALL_REGISTRY maps vendor name strings to their scanner classes.
Use it for scheduler wiring:

    cls = FIREWALL_REGISTRY[channel["vendor"]]
    scanner = cls(channel["config"])
    result = await scanner.run(vlan_filter=vlan_id)
"""

from .checkpoint import CheckpointScanner
from .fortinet import FortinetScanner
from .palo_alto import PaloAltoScanner

FIREWALL_REGISTRY = {
    "checkpoint": CheckpointScanner,
    "fortinet": FortinetScanner,
    "palo_alto": PaloAltoScanner,
}

__all__ = [
    "CheckpointScanner",
    "FortinetScanner",
    "PaloAltoScanner",
    "FIREWALL_REGISTRY",
]
