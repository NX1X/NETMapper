"""DHCP provider plugin system.

Mirrors `backend/scanners/scanner_factory.py`: each provider implements
the abstract `DhcpProvider` interface and registers itself with the
factory. Endpoint / scheduler code asks the factory for a provider
instance by `DhcpSource.kind`, then calls `fetch_leases(source)`.

Registered provider kinds (see `factory.py`):
  - kea, windows, dhcpd, mikrotik, mikrotik_ssh, unifi, pfsense,
    opnsense, aruba_ssh, cisco_ssh, openwrt_ssh
"""

from .base import DhcpProvider, ProviderError, LeaseDict
from .factory import DhcpProviderFactory, get_provider

__all__ = [
    "DhcpProvider",
    "ProviderError",
    "LeaseDict",
    "DhcpProviderFactory",
    "get_provider",
]
