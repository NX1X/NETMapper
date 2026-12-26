"""SSH host key checking for every SSH connection NETMapper opens.

Switch scans (netmiko, or asyncssh for the legacy SSH profile, see
``ssh_legacy``), switch auto-detect and the SSH DHCP sources (paramiko)
check the device's SSH host key against one store in the
database, the ``ssh_host_keys`` table (one row per ``(host, port)``, like a
line of an OpenSSH known_hosts file).

Policy (setting ``ssh_host_key_policy``, env ``NETMAPPER_SSH_HOST_KEY_POLICY``):

``accept-new`` (default)
    Trust on first use. The first key of an endpoint is stored as trusted.
    A later connection with a different key is refused.
``strict``
    Connect only when an admin has trusted the endpoint's key. An unknown
    key is stored as pending and the connection is refused.

The value ``auto-add`` (accept any key, store nothing) was removed in
0.2.0. If the environment still sets it, NETMapper logs a warning at
startup and uses ``accept-new``. Any other unknown value in the
environment means ``strict`` (fail closed).

Precedence is the one ``settings_registry`` uses: a value saved in the UI
wins, the environment variable is the start value, then the default.
With ``NETMAPPER_SETTINGS_ENV_LOCK`` on, the environment wins again.

paramiko calls the policy after the key exchange and before any
authentication, so **a refused device never receives the password or the
SSH key**. A key that differs from the trusted one is stored as pending
(the admin can compare and trust it) and written to the audit log once per
new fingerprint.

The store opens its own short database session for each check, so the
caller's session and transaction are not touched. When the database
cannot be read or written, the check fails closed with
``ssh_host_key_store_unavailable``.

``NETMAPPER_SSH_KNOWN_HOSTS_FILE`` (deprecated in 0.2.0, removed in 0.3.0):
when it is set, the keys in that file are imported once at startup. An
import never replaces a trusted key that differs.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import logging
import os
import re
import socket
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

import paramiko
from netmiko.base_connection import BaseConnection
from netmiko.ssh_autodetect import SSHDetect
from netmiko.ssh_dispatcher import ConnectHandler

from netmapper import ssh_profiles
from netmapper.exceptions import ScannerError, SshAlgorithmError
from netmapper.redaction import log_safe

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Names shared with the API and the UI
# ---------------------------------------------------------------------------

SETTING_KEY = "ssh_host_key_policy"
ENV_POLICY = "NETMAPPER_SSH_HOST_KEY_POLICY"
ENV_KNOWN_HOSTS_FILE = "NETMAPPER_SSH_KNOWN_HOSTS_FILE"

POLICY_ACCEPT_NEW = "accept-new"
POLICY_STRICT = "strict"
POLICIES = (POLICY_ACCEPT_NEW, POLICY_STRICT)
# Removed in 0.2.0; mapped to accept-new when it still comes from the env.
LEGACY_POLICY_AUTO_ADD = "auto-add"

PERMISSION_MANAGE = "ssh_host_keys:manage"

CODE_CHANGED = "ssh_host_key_changed"
CODE_UNKNOWN = "ssh_host_key_unknown"
CODE_STORE_UNAVAILABLE = "ssh_host_key_store_unavailable"
ERROR_CODES = (CODE_CHANGED, CODE_UNKNOWN, CODE_STORE_UNAVAILABLE)

TRUST_FIRST_USE = "first_use"
TRUST_ADMIN = "admin"
TRUST_IMPORT = "import"

REASON_CHANGED = "changed"
REASON_UNKNOWN = "unknown"

OUTCOME_MATCHED = "matched"
OUTCOME_TRUSTED_FIRST_USE = "trusted_first_use"

AUDIT_TARGET_TYPE = "ssh_host_key"
AUDIT_FIRST_USE_TRUSTED = "ssh_host_key.first_use_trusted"
AUDIT_MISMATCH = "ssh_host_key.mismatch"
AUDIT_UNKNOWN_REFUSED = "ssh_host_key.unknown_refused"
AUDIT_IMPORTED = "ssh_host_key.imported"
# Written by the API (not by this module).
AUDIT_TRUSTED = "ssh_host_key.trusted"
AUDIT_FORGOTTEN = "ssh_host_key.forgotten"
AUDIT_PROBED = "ssh_host_key.probed"

SYSTEM_ACTOR = "system"

DEFAULT_PORT = 22

# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class HostKeyError(ScannerError):
    """The SSH host key check refused a connection.

    Subclasses ``ScannerError`` and NOT ``paramiko.SSHException``: netmiko
    turns every ``SSHException`` into ``NetmikoTimeoutException`` and so
    would lose the reason. ``BaseScanner.scan()`` re-raises ScannerError
    unchanged, so the scan loop sees ``code``.
    """

    code: str = ""

    def __init__(
        self,
        message: str,
        *,
        host: str,
        port: int,
        key_type: Optional[str] = None,
        fingerprint: Optional[str] = None,
        trusted_fingerprint: Optional[str] = None,
    ) -> None:
        self.host = host
        self.port = port
        self.key_type = key_type
        self.fingerprint = fingerprint
        self.trusted_fingerprint = trusted_fingerprint
        super().__init__(message, details=self.as_detail(message))

    def as_detail(self, message: Optional[str] = None) -> Dict[str, Any]:
        """Structured form for an HTTP error body (no secrets in it)."""
        return {
            "code": self.code,
            "message": message if message is not None else self.message,
            "host": self.host,
            "port": self.port,
            "key_type": self.key_type,
            "fingerprint": self.fingerprint,
            "trusted_fingerprint": self.trusted_fingerprint,
        }


class HostKeyChangedError(HostKeyError):
    """The device offered a key that differs from the trusted one."""

    code = CODE_CHANGED


class HostKeyUnknownError(HostKeyError):
    """Policy strict, and no key is trusted for the endpoint yet."""

    code = CODE_UNKNOWN


class HostKeyStoreError(HostKeyError):
    """The store could not be read or written; the connection is refused."""

    code = CODE_STORE_UNAVAILABLE


class PendingKeyMismatchError(Exception):
    """``trust_pending``: the pending key is not the one the admin confirmed."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def normalize_host(host: str) -> str:
    """Canonical store form of a host: lower case, no brackets or final dot,
    compressed IP literal. Raises ValueError for an empty host."""
    value = (host or "").strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    value = value.rstrip(".").lower()
    if not value:
        raise ValueError("empty host")
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        return value


def normalize_port(port: Any) -> int:
    """Port as int; None, 0 and "" mean 22 (netmiko and paramiko default)."""
    if port in (None, "", 0):
        return DEFAULT_PORT
    return int(port)


def fingerprint_sha256(blob: bytes) -> str:
    """OpenSSH ``SHA256:`` fingerprint of a public key in wire format."""
    digest = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class PresentedKey:
    """A public host key as a device presented it."""

    key_type: str
    blob_b64: str
    fingerprint: str

    @classmethod
    def from_blob(cls, key_type: str, blob: bytes) -> "PresentedKey":
        return cls(
            key_type=key_type,
            blob_b64=base64.b64encode(blob).decode("ascii"),
            fingerprint=fingerprint_sha256(blob),
        )

    @classmethod
    def from_paramiko(cls, key: Any) -> "PresentedKey":
        return cls.from_blob(key.get_name(), key.asbytes())


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------


def current_policy() -> str:
    """The policy in force: ``accept-new`` or ``strict``.

    Same order as every setting in ``settings_registry``: the stored row
    first, then the environment, then the default. With
    ``NETMAPPER_SETTINGS_ENV_LOCK`` on, the environment comes first.
    ``auto-add`` from the environment means accept-new; any other unknown
    value in the environment means strict (fail closed).
    """
    from netmapper import settings_registry  # noqa: PLC0415

    if not settings_registry.env_lock_enabled():
        stored = settings_registry.stored_value(SETTING_KEY)
        if stored is not None:
            value = str(stored).lower()
            return value if value in POLICIES else POLICY_STRICT

    setting = settings_registry.BY_KEY[SETTING_KEY]
    raw = settings_registry.env_value(setting)
    if raw is not None:
        value = raw.lower()
        if value in POLICIES:
            return value
        if value == LEGACY_POLICY_AUTO_ADD:
            return POLICY_ACCEPT_NEW
        return POLICY_STRICT
    value = str(settings_registry.get(SETTING_KEY)).lower()
    return value if value in POLICIES else POLICY_STRICT


# ---------------------------------------------------------------------------
# The store
# ---------------------------------------------------------------------------


def _set_trusted(
    row: Any, key: PresentedKey, source: str, actor: Optional[str], now: datetime
) -> None:
    row.trusted_key_type = key.key_type
    row.trusted_key_blob = key.blob_b64
    row.trusted_fingerprint = key.fingerprint
    row.trust_source = source
    row.trusted_at = now
    row.trusted_by = actor


def _clear_pending(row: Any) -> None:
    row.pending_key_type = None
    row.pending_key_blob = None
    row.pending_fingerprint = None
    row.pending_reason = None
    row.pending_first_seen_at = None
    row.pending_last_seen_at = None
    row.pending_count = 0


def _record_pending(row: Any, key: PresentedKey, reason: str, now: datetime) -> bool:
    """Store ``key`` as the pending key. True when it is a new fingerprint
    (or a new reason), so the caller audits it once and not on every scan."""
    is_new = row.pending_fingerprint != key.fingerprint or row.pending_reason != reason
    if is_new:
        row.pending_key_type = key.key_type
        row.pending_key_blob = key.blob_b64
        row.pending_fingerprint = key.fingerprint
        row.pending_reason = reason
        row.pending_first_seen_at = now
        row.pending_count = 1
    else:
        row.pending_count = (row.pending_count or 0) + 1
    row.pending_last_seen_at = now
    row.last_seen_at = now
    return is_new


def _new_row(host: str, port: int, now: datetime) -> Any:
    from netmapper.database import SshHostKey  # noqa: PLC0415

    return SshHostKey(
        host=host, port=port, first_seen_at=now, last_seen_at=now, pending_count=0
    )


def _query_row(db: Any, host: str, port: int, *, for_update: bool = False) -> Any:
    from netmapper.database import SshHostKey  # noqa: PLC0415

    query = db.query(SshHostKey).filter(
        SshHostKey.host == host, SshHostKey.port == port
    )
    if for_update:
        # Serialises two checks of the same endpoint on Postgres; SQLite
        # ignores it and relies on its database-wide write lock.
        query = query.with_for_update()
    return query.one_or_none()


def _audit_context(
    host: str, port: int, key: PresentedKey, row: Any, policy: Optional[str]
) -> Dict[str, Any]:
    # No key named "key": the audit layer masks such names as secrets.
    ctx: Dict[str, Any] = {
        "host": host,
        "port": port,
        "algorithm": key.key_type,
        "fingerprint": key.fingerprint,
    }
    if row is not None and row.trusted_fingerprint:
        ctx["trusted_fingerprint"] = row.trusted_fingerprint
    if policy:
        ctx["policy"] = policy
    return ctx


class HostKeyStore:
    """Checks presented host keys against the ``ssh_host_keys`` table.

    ``session_factory`` returns a new SQLAlchemy session; it defaults to
    ``database.SessionLocal``. ``policy`` returns the policy name; it
    defaults to :func:`current_policy`. Both are injectable for tests.
    """

    # Attempts for one check. A unique-constraint race (two connections
    # to a new endpoint at the same moment) needs one retry.
    _ATTEMPTS = 3

    def __init__(
        self,
        session_factory: Optional[Callable[[], Any]] = None,
        policy: Optional[Callable[[], str]] = None,
    ) -> None:
        self._session_factory = session_factory
        self._policy = policy or current_policy

    def _session(self) -> Any:
        if self._session_factory is not None:
            return self._session_factory()
        from netmapper.database import SessionLocal  # noqa: PLC0415

        return SessionLocal()

    def check(self, host: str, port: Any, key_type: str, blob: bytes) -> str:
        """Check a presented key. Returns ``matched`` or ``trusted_first_use``.

        Raises HostKeyChangedError, HostKeyUnknownError or (database
        trouble, fail closed) HostKeyStoreError.
        """
        host_n = normalize_host(host)
        port_n = normalize_port(port)
        key = PresentedKey.from_blob(key_type, blob)
        try:
            policy = self._policy()
        except Exception as exc:  # noqa: BLE001 - fail closed
            raise self._store_error(host_n, port_n, key) from exc

        from sqlalchemy.exc import IntegrityError, OperationalError  # noqa: PLC0415

        last_exc: Optional[BaseException] = None
        for attempt in range(self._ATTEMPTS):
            try:
                outcome, error = self._check_once(host_n, port_n, key, policy)
            except (IntegrityError, OperationalError) as exc:
                # IntegrityError: another connection inserted the row first.
                # OperationalError: a lock conflict (SQLite "database is
                # locked") or a dropped connection. Read again, then give up
                # and fail closed below.
                last_exc = exc
                time.sleep(0.05 * (attempt + 1))
                continue
            except Exception as exc:  # noqa: BLE001 - fail closed
                logger.warning(
                    "ssh host key store unavailable for %s:%s: %s",
                    log_safe(host_n),
                    port_n,
                    type(exc).__name__,
                )
                raise self._store_error(host_n, port_n, key) from exc
            if error is not None:
                raise error
            return outcome
        logger.warning(
            "ssh host key store unavailable for %s:%s after %d attempts: %s",
            log_safe(host_n),
            port_n,
            self._ATTEMPTS,
            type(last_exc).__name__,
        )
        raise self._store_error(host_n, port_n, key) from last_exc

    @staticmethod
    def _store_error(host: str, port: int, key: PresentedKey) -> HostKeyStoreError:
        return HostKeyStoreError(
            f"SSH host key of {host}:{port} could not be checked because the "
            "key store is unavailable. NETMapper did not log in.",
            host=host,
            port=port,
            key_type=key.key_type,
            fingerprint=key.fingerprint,
        )

    def _check_once(
        self, host: str, port: int, key: PresentedKey, policy: str
    ) -> Tuple[str, Optional[HostKeyError]]:
        from netmapper.audit import write_audit  # noqa: PLC0415

        db = self._session()
        try:
            row = _query_row(db, host, port, for_update=True)
            now = _utcnow()

            if row is not None and row.trusted_fingerprint:
                if (
                    row.trusted_key_type == key.key_type
                    and row.trusted_key_blob == key.blob_b64
                ):
                    row.last_seen_at = now
                    db.commit()
                    return OUTCOME_MATCHED, None
                trusted_fp = row.trusted_fingerprint
                if _record_pending(row, key, REASON_CHANGED, now):
                    write_audit(
                        db,
                        actor_username=SYSTEM_ACTOR,
                        action=AUDIT_MISMATCH,
                        target_type=AUDIT_TARGET_TYPE,
                        target_id=row.id,
                        context=_audit_context(host, port, key, row, policy),
                    )
                db.commit()
                logger.warning(
                    "ssh host key of %s:%s CHANGED: offered %s %s, trusted %s; "
                    "connection refused before login",
                    log_safe(host),
                    port,
                    key.key_type,
                    key.fingerprint,
                    trusted_fp,
                )
                return "", HostKeyChangedError(
                    f"SSH host key of {host}:{port} has changed (offered "
                    f"{key.key_type} {key.fingerprint}, trusted {trusted_fp}). "
                    "NETMapper did not log in. Check the device, then trust the "
                    "new key or forget the old one.",
                    host=host,
                    port=port,
                    key_type=key.key_type,
                    fingerprint=key.fingerprint,
                    trusted_fingerprint=trusted_fp,
                )

            if policy == POLICY_ACCEPT_NEW:
                if row is None:
                    row = _new_row(host, port, now)
                    db.add(row)
                _set_trusted(row, key, TRUST_FIRST_USE, None, now)
                _clear_pending(row)
                row.last_seen_at = now
                db.flush()  # IntegrityError here when another thread won
                write_audit(
                    db,
                    actor_username=SYSTEM_ACTOR,
                    action=AUDIT_FIRST_USE_TRUSTED,
                    target_type=AUDIT_TARGET_TYPE,
                    target_id=row.id,
                    context=_audit_context(host, port, key, None, policy),
                )
                db.commit()
                logger.info(
                    "ssh host key of %s:%s trusted on first use: %s %s",
                    log_safe(host),
                    port,
                    key.key_type,
                    key.fingerprint,
                )
                return OUTCOME_TRUSTED_FIRST_USE, None

            # strict, no trusted key
            if row is None:
                row = _new_row(host, port, now)
                db.add(row)
            is_new = _record_pending(row, key, REASON_UNKNOWN, now)
            db.flush()
            if is_new:
                write_audit(
                    db,
                    actor_username=SYSTEM_ACTOR,
                    action=AUDIT_UNKNOWN_REFUSED,
                    target_type=AUDIT_TARGET_TYPE,
                    target_id=row.id,
                    context=_audit_context(host, port, key, None, policy),
                )
            db.commit()
            return "", HostKeyUnknownError(
                f"SSH host key of {host}:{port} is not trusted yet (offered "
                f"{key.key_type} {key.fingerprint}) and the policy is strict. "
                "NETMapper did not log in. Check the fingerprint, then trust "
                "the key.",
                host=host,
                port=port,
                key_type=key.key_type,
                fingerprint=key.fingerprint,
            )
        except BaseException:
            try:
                db.rollback()
            except Exception:  # noqa: BLE001
                pass
            raise
        finally:
            db.close()

    def import_key(self, host: str, port: Any, key_type: str, blob: bytes) -> str:
        """Import one key as trusted (source ``import``).

        Returns ``imported``, ``same`` (already trusted) or ``conflict`` (a
        different key is trusted; it is kept). Raises on database errors.
        """
        from netmapper.audit import write_audit  # noqa: PLC0415

        host_n = normalize_host(host)
        port_n = normalize_port(port)
        key = PresentedKey.from_blob(key_type, blob)
        db = self._session()
        try:
            row = _query_row(db, host_n, port_n, for_update=True)
            if row is not None and row.trusted_fingerprint:
                if (
                    row.trusted_key_type == key.key_type
                    and row.trusted_key_blob == key.blob_b64
                ):
                    return "same"
                return "conflict"
            now = _utcnow()
            if row is None:
                row = _new_row(host_n, port_n, now)
                db.add(row)
            _set_trusted(row, key, TRUST_IMPORT, None, now)
            if row.pending_fingerprint == key.fingerprint:
                _clear_pending(row)
            db.flush()
            write_audit(
                db,
                actor_username=SYSTEM_ACTOR,
                action=AUDIT_IMPORTED,
                target_type=AUDIT_TARGET_TYPE,
                target_id=row.id,
                context={
                    **_audit_context(host_n, port_n, key, None, None),
                    "source": ENV_KNOWN_HOSTS_FILE,
                },
            )
            db.commit()
            return "imported"
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()


_DEFAULT_STORE: Optional[HostKeyStore] = None


def default_store() -> HostKeyStore:
    """The process-wide store (database.SessionLocal, current_policy)."""
    global _DEFAULT_STORE
    if _DEFAULT_STORE is None:
        _DEFAULT_STORE = HostKeyStore()
    return _DEFAULT_STORE


# ---------------------------------------------------------------------------
# Helpers for the API (PR 2). They use the caller's session and never
# commit, so the route writes its audit row in the same transaction.
# ---------------------------------------------------------------------------


def lookup(db: Any, host: str, port: Any) -> Any:
    """The ``SshHostKey`` row of an endpoint, or None."""
    return _query_row(db, normalize_host(host), normalize_port(port))


def trust_pending(
    db: Any, host: str, port: Any, *, expected_fingerprint: str, actor: str
) -> Any:
    """Make the pending key trusted (source ``admin``).

    One conditional UPDATE: it applies only while the pending fingerprint
    is still ``expected_fingerprint``. Raises PendingKeyMismatchError when
    there is no pending key or it changed since the admin looked. Flushes,
    does not commit. Returns the refreshed row.
    """
    from sqlalchemy import update  # noqa: PLC0415

    from netmapper.database import SshHostKey  # noqa: PLC0415

    host_n = normalize_host(host)
    port_n = normalize_port(port)
    now = _utcnow()
    stmt = (
        update(SshHostKey)
        .where(
            SshHostKey.host == host_n,
            SshHostKey.port == port_n,
            SshHostKey.pending_fingerprint == expected_fingerprint,
        )
        .values(
            trusted_key_type=SshHostKey.pending_key_type,
            trusted_key_blob=SshHostKey.pending_key_blob,
            trusted_fingerprint=SshHostKey.pending_fingerprint,
            trust_source=TRUST_ADMIN,
            trusted_at=now,
            trusted_by=actor,
            pending_key_type=None,
            pending_key_blob=None,
            pending_fingerprint=None,
            pending_reason=None,
            pending_first_seen_at=None,
            pending_last_seen_at=None,
            pending_count=0,
        )
        .execution_options(synchronize_session=False)
    )
    result = db.execute(stmt)
    if result.rowcount != 1:
        raise PendingKeyMismatchError(
            f"the pending key of {host_n}:{port_n} is not {expected_fingerprint}"
        )
    row = _query_row(db, host_n, port_n)
    db.refresh(row)
    return row


def forget(db: Any, host: str, port: Any) -> bool:
    """Delete the endpoint's row (trusted and pending key). True if found.
    Under accept-new the next connection trusts whatever key it sees."""
    row = lookup(db, host, port)
    if row is None:
        return False
    db.delete(row)
    db.flush()
    return True


def stage_pending(db: Any, host: str, port: Any, key: PresentedKey) -> Any:
    """Store a probed key as pending unless it is already trusted.

    Reason ``changed`` when another key is trusted, else ``unknown``.
    Returns the row. Flushes, does not commit.
    """
    host_n = normalize_host(host)
    port_n = normalize_port(port)
    now = _utcnow()
    row = _query_row(db, host_n, port_n)
    if row is None:
        row = _new_row(host_n, port_n, now)
        db.add(row)
    if row.trusted_fingerprint and (
        row.trusted_key_type == key.key_type and row.trusted_key_blob == key.blob_b64
    ):
        row.last_seen_at = now
    else:
        reason = REASON_CHANGED if row.trusted_fingerprint else REASON_UNKNOWN
        _record_pending(row, key, reason, now)
    db.flush()
    return row


def probe_host_key(host: str, port: Any, timeout: float = 10.0) -> PresentedKey:
    """Fetch an endpoint's host key without logging in.

    Runs the SSH key exchange only; no user name, password or key is sent.
    Raises OSError or paramiko.SSHException on failure.
    """
    port_n = normalize_port(port)
    sock = socket.create_connection((host, port_n), timeout=timeout)
    transport = paramiko.Transport(sock)
    try:
        transport.banner_timeout = timeout
        transport.start_client(timeout=timeout)
        return PresentedKey.from_paramiko(transport.get_remote_server_key())
    finally:
        transport.close()


# ---------------------------------------------------------------------------
# Adapters: paramiko, netmiko, netmiko auto-detect
# ---------------------------------------------------------------------------


class DbHostKeyPolicy(paramiko.MissingHostKeyPolicy):
    """paramiko policy that checks every key against the store.

    The client gets no preloaded host keys, so paramiko calls this policy
    on every connection, after the key exchange and before authentication.
    A refusal raises a HostKeyError out of ``SSHClient.connect``.
    """

    def __init__(
        self, host: str, port: Any, store: Optional[HostKeyStore] = None
    ) -> None:
        self.host = host
        self.port = normalize_port(port)
        self._store = store

    def missing_host_key(self, client: Any, hostname: str, key: Any) -> None:
        store = self._store or default_store()
        store.check(self.host, self.port, key.get_name(), key.asbytes())


def apply_host_key_policy(
    client: Any, *, host: str, port: Any, store: Optional[HostKeyStore] = None
) -> None:
    """Configure a ``paramiko.SSHClient`` to check keys against the store.

    Call it after creating the client and before ``connect``. Do not load
    host key files into the client.
    """
    client.set_missing_host_key_policy(DbHostKeyPolicy(host, port, store))


def _cleanup_failed_netmiko(conn: Any) -> None:
    """Close what a failed ``_open()`` left behind.

    netmiko only cleans up the exceptions it knows. A HostKeyError leaves
    the paramiko transport open and netmiko's secrets log filter attached.
    """
    try:
        conn.paramiko_cleanup()
    except Exception:  # noqa: BLE001
        pass
    try:
        from netmiko.base_connection import log as _netmiko_log  # noqa: PLC0415

        secrets_filter = getattr(conn, "_secrets_filter", None)
        if secrets_filter is not None:
            _netmiko_log.removeFilter(secrets_filter)
        if getattr(conn, "session_log", None):
            conn.session_log.close()
    except Exception:  # noqa: BLE001
        pass


def open_netmiko(
    connect_handler: Callable[..., Any],
    kwargs: Dict[str, Any],
    *,
    store: Optional[HostKeyStore] = None,
    ssh_profile: Optional[str] = None,
) -> Any:
    """Open a netmiko connection whose host key is checked by the store.

    ``connect_handler`` is the caller's ``ConnectHandler`` (pass the name
    the scanner module imported, so tests that patch it keep working).
    The connection is built with ``auto_connect=False``, gets a
    :class:`DbHostKeyPolicy` as ``key_policy``, and is then opened with
    ``_open()``. ``kwargs`` is not modified.

    ``ssh_profile`` (the switch's stored value; None or ``default`` means
    the global default) is resolved here, for every scanner, by
    :func:`netmapper.ssh_profiles.effective_profile` and applied by
    :func:`netmapper.ssh_profiles.apply_profile`. With ``telnet`` netmiko
    opens a Telnet session: there is no host key, so the policy is never
    called. With ``legacy`` the connection is an asyncssh
    :class:`netmapper.ssh_legacy.LegacySshConnection` (same host key store
    and policy; ``connect_handler`` is not used). A failed algorithm
    negotiation raises :class:`SshAlgorithmError` with a hint for the admin.
    """
    profile = ssh_profiles.effective_profile(ssh_profile, kwargs.get("device_type"))
    if profile == ssh_profiles.PROFILE_LEGACY:
        from netmapper import ssh_legacy  # noqa: PLC0415

        return ssh_legacy.open_legacy(kwargs, store=store)
    params = ssh_profiles.apply_profile(kwargs, profile)
    params["auto_connect"] = False
    # No key files: every key must go through the policy.
    params["system_host_keys"] = False
    params["alt_host_keys"] = False
    conn = connect_handler(**params)
    conn.key_policy = DbHostKeyPolicy(
        str(params.get("host") or params.get("ip") or ""),
        params.get("port"),
        store,
    )
    try:
        conn._open()
    except BaseException as exc:
        _cleanup_failed_netmiko(conn)
        if (
            profile != ssh_profiles.PROFILE_TELNET
            and isinstance(exc, Exception)
            and not isinstance(exc, HostKeyError)
            and ssh_profiles.is_negotiation_error(exc)
        ):
            host = str(params.get("host") or params.get("ip") or "")
            raise SshAlgorithmError(
                ssh_profiles.negotiation_error_message(host, profile)
            ) from exc
        raise
    return conn


class GuardedSSHDetect(SSHDetect):
    """netmiko ``SSHDetect`` whose connection goes through :func:`open_netmiko`.

    Same constructor arguments as SSHDetect (``device_type='autodetect'``).
    A refused host key raises HostKeyError from the constructor.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:  # noqa: D401
        if args:
            raise TypeError("GuardedSSHDetect takes keyword arguments only")
        if kwargs.get("device_type") != "autodetect":
            raise ValueError("The connection device_type must be 'autodetect'")
        kwargs["global_cmd_verify"] = False
        store = kwargs.pop("host_key_store", None)
        # "default" resolves to the global default; a global legacy becomes
        # compat here, because auto-detect needs netmiko.
        profile = ssh_profiles.effective_profile(
            kwargs.pop("ssh_profile", None), "autodetect"
        )
        if profile == ssh_profiles.PROFILE_TELNET:
            raise ValueError("Auto-detect works over SSH only, not Telnet")
        if profile == ssh_profiles.PROFILE_LEGACY:
            raise ValueError(
                "Auto-detect does not work with the legacy SSH profile; "
                "choose a device type"
            )
        self.connection = open_netmiko(
            ConnectHandler, kwargs, store=store, ssh_profile=profile
        )
        # The rest mirrors SSHDetect.__init__ (netmiko 4.x).
        time.sleep(3)
        self.initial_buffer = BaseConnection._test_channel_read(self.connection)
        self.potential_matches: Dict[str, int] = {}
        self._results_cache: Dict[str, str] = {}


# ---------------------------------------------------------------------------
# Startup: legacy env values and the one-time known_hosts import
# ---------------------------------------------------------------------------

_HOST_PORT_RE = re.compile(r"^\[(?P<host>[^\]]+)\]:(?P<port>\d+)$")


def _preferred_order() -> List[str]:
    return list(getattr(paramiko.Transport, "_preferred_keys", ()))


def _parse_known_hosts_name(name: str) -> Optional[Tuple[str, int]]:
    """``host`` or ``[host]:port`` -> (host, port). None for hashed names,
    patterns and negations, which cannot be imported."""
    if not name or name.startswith("|") or name.startswith("@"):
        return None
    if any(ch in name for ch in "*?!"):
        return None
    match = _HOST_PORT_RE.match(name)
    if match:
        return match.group("host"), int(match.group("port"))
    return name, DEFAULT_PORT


def _pick_keys(keys: Iterable[Tuple[str, Any]]) -> Optional[Tuple[str, Any]]:
    """One key per endpoint: the type paramiko prefers in the key exchange,
    so the imported key is the one a connection will see."""
    order = _preferred_order()
    ranked = sorted(
        keys,
        key=lambda item: order.index(item[0]) if item[0] in order else len(order),
    )
    return ranked[0] if ranked else None


def import_known_hosts(
    path: str, store: Optional[HostKeyStore] = None
) -> Dict[str, int]:
    """Import an OpenSSH known_hosts file into the store.

    Returns counts: imported, same, conflict, skipped. A trusted key that
    differs is never replaced (counted as conflict and logged).
    """
    store = store or default_store()
    counts = {"imported": 0, "same": 0, "conflict": 0, "skipped": 0}
    per_endpoint: Dict[Tuple[str, int], List[Tuple[str, Any]]] = {}
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for lineno, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            try:
                entry = paramiko.hostkeys.HostKeyEntry.from_line(stripped, lineno)
            except Exception:  # noqa: BLE001 - a bad line is skipped
                entry = None
            if entry is None or entry.key is None:
                counts["skipped"] += 1
                continue
            for name in entry.hostnames:
                parsed = _parse_known_hosts_name(name)
                try:
                    endpoint = (
                        (normalize_host(parsed[0]), parsed[1]) if parsed else None
                    )
                except ValueError:
                    endpoint = None
                if endpoint is None:
                    counts["skipped"] += 1
                    continue
                per_endpoint.setdefault(endpoint, []).append(
                    (entry.key.get_name(), entry.key)
                )
    for (host, port), keys in per_endpoint.items():
        picked = _pick_keys(keys)
        if picked is None:
            continue
        _key_type, key = picked
        result = store.import_key(host, port, key.get_name(), key.asbytes())
        counts[result] += 1
        if result == "conflict":
            logger.warning(
                "ssh host keys: %s:%s in %s differs from the trusted key in the "
                "database; the database key is kept",
                log_safe(host),
                port,
                ENV_KNOWN_HOSTS_FILE,
            )
    return counts


def run_startup_checks(store: Optional[HostKeyStore] = None) -> None:
    """Warn about removed or unknown policy values and import the deprecated
    known_hosts file. Never raises: startup must not fail on this."""
    try:
        raw = (os.environ.get(ENV_POLICY) or "").strip().lower()
        if raw == LEGACY_POLICY_AUTO_ADD:
            logger.warning(
                "%s=auto-add was removed in 0.2.0: NETMapper now uses accept-new "
                "(trust the first key of each device, refuse a changed key). "
                "Remove the variable or set accept-new or strict.",
                ENV_POLICY,
            )
        elif raw and raw not in POLICIES:
            logger.warning(
                "%s=%s is not a known policy; using strict (refuse every key "
                "an admin has not trusted). Use accept-new or strict.",
                ENV_POLICY,
                log_safe(raw),
            )

        path = (os.environ.get(ENV_KNOWN_HOSTS_FILE) or "").strip()
        if not path:
            return
        logger.warning(
            "%s is deprecated since 0.2.0 and will be removed in 0.3.0. Host keys "
            "are kept in the database; the file is only imported at startup.",
            ENV_KNOWN_HOSTS_FILE,
        )
        if not os.path.exists(path):
            logger.info("ssh host keys: %s does not exist; nothing to import", path)
            return
        counts = import_known_hosts(path, store)
        logger.info(
            "ssh host keys: known_hosts import from %s: %s",
            log_safe(path),
            counts,
        )
    except Exception:  # noqa: BLE001
        logger.warning("ssh host keys: startup checks failed", exc_info=True)
