"""DHCP provider factory.

Concrete providers register themselves by `kind` string. The endpoint
layer asks the factory for a provider instance and never imports a
specific provider module directly. This is the same shape as
`backend/scanners/scanner_factory.py`.
"""

from __future__ import annotations

import logging
from typing import Dict, FrozenSet, Optional, Type

from .base import DhcpProvider

logger = logging.getLogger(__name__)


class DhcpProviderFactory:
    """Registry of provider implementations keyed by `kind` string."""

    _registry: Dict[str, Type[DhcpProvider]] = {}
    #: Kinds that ship with Core. Filled once, after the built-in provider
    #: modules at the bottom of this file have registered.
    _builtin_kinds: FrozenSet[str] = frozenset()

    @classmethod
    def register(cls, kind: str, provider: Type[DhcpProvider]) -> None:
        """Register `provider` under a new `kind`.

        Extensions add, never replace: a `kind` that is already registered
        (a built-in or an earlier registration) is refused with an ERROR log
        line and ``ValueError``. Registering the same class again under the
        same kind is a no-op.
        """
        kind_lower = kind.lower()
        existing = cls._registry.get(kind_lower)
        if existing is provider:
            return
        if existing is not None:
            from netmapper.extensions import refuse_override  # noqa: PLC0415

            refuse_override(
                "DHCP provider kind",
                kind_lower,
                (
                    "it is a built-in provider"
                    if kind_lower in cls._builtin_kinds
                    else "it is already registered"
                )
                + f" ({existing.__module__}.{existing.__qualname__})",
            )
        cls._registry[kind_lower] = provider
        logger.debug(
            "DhcpProviderFactory: registered kind=%r -> %s",
            kind_lower,
            provider.__name__,
        )

    @classmethod
    def create(cls, kind: str) -> Optional[DhcpProvider]:
        """Instantiate the provider class for `kind`, or None if unknown."""
        provider_cls = cls._registry.get(kind.lower())
        if provider_cls is None:
            return None
        return provider_cls()

    @classmethod
    def known_kinds(cls) -> list[str]:
        """List every registered provider kind."""
        return sorted(cls._registry.keys())


def get_provider(kind: str) -> Optional[DhcpProvider]:
    """Top-level convenience function. Wraps `DhcpProviderFactory.create`."""
    return DhcpProviderFactory.create(kind)


# Register built-in providers. Importing the module triggers the
# subclass's registration call - cheap and avoids the user having to
# remember to call a function at startup.
# Imports go at the bottom of the module so they happen AFTER the
# factory class definition above.
from . import kea as _kea  # noqa: E402, F401
from . import windows_server as _windows  # noqa: E402, F401
from . import dhcpd as _dhcpd  # noqa: E402, F401
from . import mikrotik as _mikrotik  # noqa: E402, F401
from . import unifi as _unifi  # noqa: E402, F401
from . import pfsense as _pfsense  # noqa: E402, F401
from . import opnsense as _opnsense  # noqa: E402, F401
from . import mikrotik_ssh as _mikrotik_ssh  # noqa: E402, F401
from . import aruba_ssh as _aruba_ssh  # noqa: E402, F401
from . import cisco_ssh as _cisco_ssh  # noqa: E402, F401
from . import openwrt_ssh as _openwrt_ssh  # noqa: E402, F401

DhcpProviderFactory._builtin_kinds = frozenset(DhcpProviderFactory._registry)
