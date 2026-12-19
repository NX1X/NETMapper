"""secrets_provider.py - Pluggable secrets backend for NETMapper.

Motivation: a single-host .env file is fine for evaluation and simple
deployments, but an operator running NETMapper inside a Kubernetes cluster
or on a hardened server may want to pull secrets from a mounted secrets file
or, with a plugin that registers one, from a secrets manager such as
HashiCorp Vault.  This module gives the operator that choice without changing
any call site.

Provider selection
------------------
Set NETMAPPER_SECRETS_PROVIDER to one of:

  env   (default) - reads from os.environ.  Matches existing behavior; any
                    deployment that does not set this env var sees no change.
  file            - reads from a JSON file whose path is NETMAPPER_SECRETS_FILE
                    (default /etc/netmapper/secrets.json).  The file must be
                    owner-readable only (0600 permissions) or the provider
                    refuses to read it and logs the refusal in the audit log
                    at process startup.  If both an env var and the file
                    define the same key, the env var wins.
  <plugin>        - plugins can register more providers through
                    netmapper.extensions.register_secrets_provider().
                    The "vault" provider (HashiCorp Vault) is part of
                    NETMapper Pro.

Call sites
----------
Use the module-level ``resolve()`` helper instead of os.environ.get() for
all sensitive variables.  Example:

    Before: key = os.environ.get("NETMAPPER_ENCRYPTION_KEY", "")
    After:  key = secrets_provider.resolve("NETMAPPER_ENCRYPTION_KEY") or ""

Backwards compatibility: the EnvSecretsProvider falls back to os.environ, so
all existing deployments that rely on environment variables see no behavior
change.
"""

from __future__ import annotations

import json
import logging
import os
import pathlib
import stat
from abc import ABC, abstractmethod
from functools import lru_cache
from typing import Optional

from netmapper.redaction import log_safe

logger = logging.getLogger(__name__)

ENV_PROVIDER = "NETMAPPER_SECRETS_PROVIDER"
ENV_SECRETS_FILE = "NETMAPPER_SECRETS_FILE"
_DEFAULT_SECRETS_FILE = "/etc/netmapper/secrets.json"


class SecretsProvider(ABC):
    """Abstract base for all secrets providers."""

    @abstractmethod
    def get_secret(self, name: str) -> Optional[str]:
        """Return the secret value for ``name``, or None if not found."""

    @abstractmethod
    def name(self) -> str:
        """Human-readable provider name for logging."""


class EnvSecretsProvider(SecretsProvider):
    """Reads secrets from os.environ.

    This is the default provider and matches the current behavior of every
    existing call site that reads sensitive variables directly from the
    environment.  No configuration is required for existing deployments.
    """

    def get_secret(self, name: str) -> Optional[str]:
        return os.environ.get(name)

    def name(self) -> str:
        return "env"


class FileSecretsProvider(SecretsProvider):
    """Reads secrets from a JSON file at NETMAPPER_SECRETS_FILE.

    File schema::

        {
          "NETMAPPER_ENCRYPTION_KEY": "...",
          "NETMAPPER_JWT_SECRET": "...",
          ...
        }

    Security requirements
    ---------------------
    * The file must be accessible and must have mode 0600 (owner read/write
      only) on POSIX systems.  If the file has group- or world-readable bits
      set, this provider refuses to read any values and logs an ERROR.
    * env vars still override file values when both are set, so an operator
      can pin a single secret via the environment without switching providers.

    Windows
    -------
    On Windows, POSIX file permission bits are not enforced; the permission
    check is skipped and a WARNING is logged instead.  Operators running on
    Windows in production should use ACLs or a Vault-backed provider.
    """

    def __init__(self) -> None:
        self._path: str = os.environ.get(ENV_SECRETS_FILE, _DEFAULT_SECRETS_FILE)
        self._data: Optional[dict] = None
        self._load_error: Optional[str] = None
        self._loaded = False

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        p = pathlib.Path(self._path)

        if not p.exists():
            self._load_error = f"secrets file {self._path!r} does not exist"
            logger.error(
                "SecretsProvider(file): %s; secrets will not be available "
                "from this provider.",
                self._load_error,
            )
            return

        # Permission check (POSIX only).
        if hasattr(os, "stat"):
            try:
                mode = p.stat().st_mode
                if os.name == "nt":
                    # Windows does not expose meaningful POSIX permission bits.
                    logger.warning(
                        "SecretsProvider(file): running on Windows; POSIX "
                        "permission check skipped for %r.  Ensure the file "
                        "is protected via ACLs in production.",
                        self._path,
                    )
                else:
                    # Mask group + other read/write/execute bits.
                    bad_bits = mode & (
                        stat.S_IRGRP
                        | stat.S_IWGRP
                        | stat.S_IXGRP
                        | stat.S_IROTH
                        | stat.S_IWOTH
                        | stat.S_IXOTH
                    )
                    if bad_bits:
                        self._load_error = (
                            f"secrets file {self._path!r} has insecure permissions "
                            f"(mode {oct(mode & 0o777)}); expected 0600 or stricter. "
                            "Refusing to read secrets from this file."
                        )
                        logger.error(
                            "SecretsProvider(file): %s",
                            self._load_error,
                        )
                        return
            except OSError as exc:
                self._load_error = f"could not stat {self._path!r}: {exc}"
                logger.error("SecretsProvider(file): %s", self._load_error)
                return

        try:
            raw = p.read_text(encoding="utf-8")
        except OSError as exc:
            self._load_error = f"could not read {self._path!r}: {exc}"
            logger.error("SecretsProvider(file): %s", self._load_error)
            return

        try:
            loaded = json.loads(raw)
        except json.JSONDecodeError as exc:
            self._load_error = f"{self._path!r} is not valid JSON: {exc}"
            logger.error("SecretsProvider(file): %s", self._load_error)
            return

        if not isinstance(loaded, dict):
            self._load_error = (
                f"{self._path!r} must contain a top-level JSON object (dict), "
                f"got {type(loaded).__name__}"
            )
            logger.error("SecretsProvider(file): %s", self._load_error)
            return

        self._data = loaded
        logger.info(
            "SecretsProvider(file): loaded %d secrets from %r",
            len(self._data),
            self._path,
        )

    def get_secret(self, name: str) -> Optional[str]:
        # env vars take priority over file values.
        env_val = os.environ.get(name)
        if env_val is not None:
            return env_val

        self._ensure_loaded()
        if self._data is None:
            return None
        val = self._data.get(name)
        if val is None:
            return None
        return str(val)

    def name(self) -> str:
        return "file"

    @property
    def load_error(self) -> Optional[str]:
        """Non-None when the file could not be loaded (for tests)."""
        self._ensure_loaded()
        return self._load_error


@lru_cache(maxsize=1)
def get_active_provider() -> SecretsProvider:
    """Return the configured provider instance, cached at module level.

    Reads NETMAPPER_SECRETS_PROVIDER; defaults to 'env' when unset so existing
    deployments require zero configuration change.

    The cache is module-level (process lifetime).  Tests that need to exercise
    multiple providers should call ``_clear_provider_cache()`` between cases.

    Logs the active provider once per process (per cache fill), so an
    operator can see which provider resolves secrets.
    """
    provider = _select_provider()
    logger.info(
        "Secrets provider active: %s (%s.%s)",
        log_safe(provider.name()),
        type(provider).__module__,
        type(provider).__qualname__,
    )
    return provider


def _select_provider() -> SecretsProvider:
    provider_name = os.environ.get(ENV_PROVIDER, "env").lower().strip()

    # The built-ins are resolved first; extensions.register_secrets_provider
    # refuses these names, so a plugin can never replace them.
    if provider_name == "env":
        return EnvSecretsProvider()
    if provider_name == "file":
        return FileSecretsProvider()
    # Providers contributed by a plugin. Resolved lazily, so a plugin can
    # register before first use.
    from netmapper import extensions  # noqa: PLC0415

    factory = extensions.secrets_provider_factory(provider_name)
    if factory is not None:
        return factory()

    logger.warning(
        "Unknown NETMAPPER_SECRETS_PROVIDER=%r; falling back to 'env'.%s",
        provider_name,
        (
            " The 'vault' provider is part of NETMapper Pro."
            if provider_name == "vault"
            else ""
        ),
    )
    return EnvSecretsProvider()


def _clear_provider_cache() -> None:
    """Clear the lru_cache on get_active_provider() - for tests only."""
    get_active_provider.cache_clear()


def resolve(name: str, default: Optional[str] = None) -> Optional[str]:
    """Public helper: resolve a secret name through the active provider.

    Falls back to ``default`` when the provider returns None.

    Usage (replaces os.environ.get() at sensitive call sites)::

        key = secrets_provider.resolve("NETMAPPER_ENCRYPTION_KEY") or ""
        jwt = secrets_provider.resolve("NETMAPPER_JWT_SECRET")

    Args:
        name: Environment-variable-style name (e.g. 'NETMAPPER_JWT_SECRET').
        default: Value to return when the provider has no entry for ``name``.
            Defaults to None.

    Returns:
        The secret string, or ``default`` when not found.
    """
    val = get_active_provider().get_secret(name)
    if val is not None:
        return val
    return default
