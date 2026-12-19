"""SSH host key policy for the SSH-based DHCP providers.

The SSH providers (aruba_ssh, cisco_ssh, dhcpd, mikrotik_ssh, openwrt_ssh,
windows) connect with paramiko. Two environment variables choose how the
server's host key is checked:

``NETMAPPER_SSH_HOST_KEY_POLICY``
    ``auto-add`` (default)
        Accept any host key, as NETMapper always did. Nothing is stored, so
        a changed key is not noticed.
    ``accept-new``
        Trust on first use. The first key seen for a host is recorded in the
        known-hosts file; a later connection with a different key fails.
    ``strict``
        Only connect when the host key is already in the known-hosts file.

``NETMAPPER_SSH_KNOWN_HOSTS_FILE``
    Path of the OpenSSH-format known-hosts file. Required for
    ``accept-new`` and ``strict``. Put it on a persistent volume.

The default keeps existing installs working unchanged. An unknown policy
value or a missing file setting fails closed with a ``ProviderError``.

Switch scans (netmiko) are not covered by this setting.
"""

from __future__ import annotations

import logging
import os
import threading
from typing import Any

from netmapper.redaction import log_safe

from .base import ProviderError

logger = logging.getLogger(__name__)

ENV_POLICY = "NETMAPPER_SSH_HOST_KEY_POLICY"
ENV_KNOWN_HOSTS_FILE = "NETMAPPER_SSH_KNOWN_HOSTS_FILE"

POLICY_AUTO_ADD = "auto-add"
POLICY_ACCEPT_NEW = "accept-new"
POLICY_STRICT = "strict"
POLICIES = (POLICY_AUTO_ADD, POLICY_ACCEPT_NEW, POLICY_STRICT)

# Serialises read-modify-write of the known-hosts file between threads of
# this process (provider connections run in worker threads).
_FILE_LOCK = threading.Lock()


def host_key_policy() -> str:
    """Return the configured policy name. Raises ProviderError if unknown."""
    raw = (os.environ.get(ENV_POLICY) or "").strip().lower()
    if not raw:
        return POLICY_AUTO_ADD
    if raw not in POLICIES:
        raise ProviderError(
            f"{ENV_POLICY} must be one of {', '.join(POLICIES)}; "
            f"got {raw!r}. Refusing to connect."
        )
    return raw


def _known_hosts_file(policy: str) -> str:
    path = (os.environ.get(ENV_KNOWN_HOSTS_FILE) or "").strip()
    if not path:
        raise ProviderError(
            f"{ENV_POLICY}={policy} needs {ENV_KNOWN_HOSTS_FILE} "
            "(path of a known-hosts file). Refusing to connect."
        )
    return path


def _record_new_key_policy(paramiko: Any, path: str) -> Any:
    """Build a paramiko policy that records an unknown host key in ``path``.

    paramiko raises ``BadHostKeyException`` before it asks the policy when a
    host is already known with a different key, so this policy only ever
    sees hosts that are not in the file yet.
    """

    class _RecordNewHostKey(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, client, hostname, key):  # noqa: ANN001
            with _FILE_LOCK:
                keys = paramiko.HostKeys()
                if os.path.exists(path):
                    keys.load(path)
                keys.add(hostname, key.get_name(), key)
                keys.save(path)
            client.get_host_keys().add(hostname, key.get_name(), key)
            logger.warning(
                "ssh: recorded new host key for %s (%s, fingerprint %s) in %s",
                log_safe(hostname),
                key.get_name(),
                key.get_fingerprint().hex(),
                log_safe(path),
            )

    return _RecordNewHostKey()


def apply_host_key_policy(client: Any) -> None:
    """Configure ``client`` (a ``paramiko.SSHClient``) for the chosen policy.

    Call it after creating the client and before ``connect``.
    """
    import paramiko  # noqa: PLC0415  (local import keeps module import-clean)

    policy = host_key_policy()
    if policy == POLICY_AUTO_ADD:
        # Default, unchanged behaviour: a discovery tool cannot require a
        # pre-provisioned known_hosts entry for every new DHCP server. The
        # host string is operator-controlled. Opt in to accept-new or strict
        # with NETMAPPER_SSH_HOST_KEY_POLICY.
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # nosec B507
        return

    path = _known_hosts_file(policy)
    if os.path.exists(path):
        try:
            with _FILE_LOCK:
                client.load_host_keys(path)
        except (OSError, paramiko.SSHException) as exc:
            raise ProviderError(
                f"could not read {ENV_KNOWN_HOSTS_FILE}: {type(exc).__name__}"
            ) from exc
    elif policy == POLICY_STRICT:
        raise ProviderError(
            f"{ENV_POLICY}=strict but {ENV_KNOWN_HOSTS_FILE} does not exist. "
            "Refusing to connect."
        )

    if policy == POLICY_STRICT:
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
    else:
        client.set_missing_host_key_policy(_record_new_key_policy(paramiko, path))
