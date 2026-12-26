"""HTTP API for the SSH host key store (see ``netmapper.ssh_host_keys``).

Routes (all need a signed-in user):

``GET /switches/{id}/ssh-host-key``            switches:read
``GET /dhcp/sources/{id}/ssh-host-key``        admin (as every DHCP source route)
``GET /ssh-host-keys``                         ssh_host_keys:manage
``POST /ssh-host-keys/{key_id}/trust``         ssh_host_keys:manage + CSRF
``DELETE /ssh-host-keys/{key_id}``             ssh_host_keys:manage + CSRF
``POST /switches/{id}/ssh-host-key/probe``     ssh_host_keys:manage + CSRF
``POST /dhcp/sources/{id}/ssh-host-key/probe`` ssh_host_keys:manage + CSRF

A read-only API token gets 403 on the POST and DELETE routes (the method
check in ``auth.get_current_user``).

Status of an endpoint:

``none``
    No key is stored yet. Under ``accept-new`` the next connection trusts
    the key it sees.
``trusted``
    A key is trusted and no other key is waiting.
``changed``
    A key is trusted, and the device offered a different one (pending).
    Connections are refused until an admin trusts the new key or forgets
    the endpoint.
``unknown``
    No key is trusted and one is pending (policy ``strict``, or a probe).
``not_applicable``
    Only on ``GET /switches/{id}/ssh-host-key``: the switch is polled
    without SSH (SNMP or a mock device type). The probe route returns 422
    for such a switch.

The probe route fetches the key without logging in and only for a switch
or DHCP source that exists, so it cannot be used to scan arbitrary hosts.
A probed key never becomes trusted by itself, not even under
``accept-new``: it is stored as pending, and an admin confirms it with the
trust route.

The routes that change data write their audit row in the same transaction
as the change.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

import paramiko
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import and_
from sqlalchemy.orm import Session

from netmapper import cache as _cache_mod
from netmapper import ssh_host_keys as hk
from netmapper import ssh_profiles
from netmapper.api_datetime import ApiModel
from netmapper.audit import write_audit
from netmapper.auth import require_admin, require_csrf, require_permission
from netmapper.database import DhcpSource, SshHostKey, Switch, User, get_db
from netmapper.redaction import log_safe
from netmapper.request_utils import _request_ip

logger = logging.getLogger(__name__)

router = APIRouter(tags=["ssh-host-keys"])

STATUS_NONE = "none"
STATUS_TRUSTED = "trusted"
STATUS_CHANGED = "changed"
STATUS_UNKNOWN = "unknown"
STATUS_NOT_APPLICABLE = "not_applicable"
STATUSES = (STATUS_NONE, STATUS_TRUSTED, STATUS_CHANGED, STATUS_UNKNOWN)

PROBE_MATCHED = "matched"
PROBE_PENDING = "pending"

# Seconds for one probe (TCP connect, banner and key exchange each).
PROBE_TIMEOUT_SECONDS = 10.0

# Device types that are polled without SSH.
_NON_SSH_DEVICE_TYPES = frozenset({"snmpv1", "snmp", "snmpv3", "snmp_mock", "mock"})

_MANAGE = require_permission(hk.PERMISSION_MANAGE)


# ---------------------------------------------------------------------------
# Response models
# ---------------------------------------------------------------------------


class SshHostKeyPending(ApiModel):
    """A key the device offered that is not trusted (yet)."""

    key_type: str
    fingerprint_sha256: str
    # "changed" (another key is trusted) or "unknown" (none is trusted).
    reason: str
    first_seen_at: Optional[datetime] = None
    last_seen_at: Optional[datetime] = None
    # Connections (and probes) that saw this key.
    seen_count: int = 0
    # "<key_type> <base64>", one known_hosts style line without the host.
    public_key_openssh: str

    model_config = ConfigDict(from_attributes=True)


class SshHostKeyResponse(ApiModel):
    """The stored state of one SSH endpoint ``(host, port)``.

    ``id`` is null when nothing is stored (status ``none`` or
    ``not_applicable``). The trusted-key fields are null when no key is
    trusted.
    """

    id: Optional[int] = None
    host: str
    port: int
    # none | trusted | changed | unknown | not_applicable
    status: str
    key_type: Optional[str] = None
    fingerprint_sha256: Optional[str] = None
    public_key_openssh: Optional[str] = None
    # first_use | admin | import
    trust_source: Optional[str] = None
    trusted_at: Optional[datetime] = None
    trusted_by: Optional[str] = None
    first_seen_at: Optional[datetime] = None
    last_seen_at: Optional[datetime] = None
    pending: Optional[SshHostKeyPending] = None

    model_config = ConfigDict(from_attributes=True)


class SshHostKeyProbeResponse(ApiModel):
    """Result of a probe: the key the device offered, and the new state."""

    # "matched": the offered key is the trusted key.
    # "pending": the offered key is stored as pending; trust it to use it.
    result: str
    key_type: str
    fingerprint_sha256: str
    host_key: SshHostKeyResponse

    model_config = ConfigDict(from_attributes=True)


class SshHostKeyTrustRequest(BaseModel):
    """Body of ``POST /ssh-host-keys/{key_id}/trust``.

    ``fingerprint_sha256`` repeats the pending fingerprint the admin
    checked, so a key that changed again in the meantime is not trusted.
    """

    fingerprint_sha256: str = Field(..., min_length=1, max_length=200)

    model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def status_of(row: Optional[SshHostKey]) -> str:
    """``none``, ``trusted``, ``changed`` or ``unknown`` for a stored row."""
    if row is None:
        return STATUS_NONE
    if row.pending_fingerprint:
        return STATUS_CHANGED if row.trusted_fingerprint else STATUS_UNKNOWN
    if row.trusted_fingerprint:
        return STATUS_TRUSTED
    return STATUS_NONE


def _openssh_line(key_type: Optional[str], blob_b64: Optional[str]) -> Optional[str]:
    if not key_type or not blob_b64:
        return None
    return f"{key_type} {blob_b64}"


def serialize(
    row: Optional[SshHostKey],
    host: str,
    port: int,
    *,
    status: Optional[str] = None,
) -> SshHostKeyResponse:
    """Response for ``row``; for None, an empty record of ``host:port``."""
    if row is None:
        return SshHostKeyResponse(
            host=host, port=port, status=status or STATUS_NONE, pending=None
        )
    pending = None
    if row.pending_fingerprint:
        pending = SshHostKeyPending(
            key_type=row.pending_key_type or "",
            fingerprint_sha256=row.pending_fingerprint,
            reason=row.pending_reason
            or (hk.REASON_CHANGED if row.trusted_fingerprint else hk.REASON_UNKNOWN),
            first_seen_at=row.pending_first_seen_at,
            last_seen_at=row.pending_last_seen_at,
            seen_count=row.pending_count or 0,
            public_key_openssh=_openssh_line(row.pending_key_type, row.pending_key_blob)
            or "",
        )
    return SshHostKeyResponse(
        id=row.id,
        host=row.host,
        port=row.port,
        status=status or status_of(row),
        key_type=row.trusted_key_type,
        fingerprint_sha256=row.trusted_fingerprint,
        public_key_openssh=_openssh_line(row.trusted_key_type, row.trusted_key_blob),
        trust_source=row.trust_source,
        trusted_at=row.trusted_at,
        trusted_by=row.trusted_by,
        first_seen_at=row.first_seen_at,
        last_seen_at=row.last_seen_at,
        pending=pending,
    )


def switch_uses_ssh(
    device_type: Optional[str], ssh_profile: Optional[str] = None
) -> bool:
    """False for switches polled without SSH (SNMP and mock types, and the
    ``telnet`` SSH profile, which has no host key).

    An empty device type means auto-detect, which connects over SSH.
    """
    if ssh_profile == "telnet":
        return False
    value = (device_type or "").strip().lower()
    if not value:
        return True
    return value not in _NON_SSH_DEVICE_TYPES and not value.endswith("_mock")


def switch_endpoint(switch: Switch) -> Tuple[str, int]:
    """``(host, port)`` the SSH scanners connect to for ``switch``."""
    return hk.normalize_host(switch.ip_address), hk.normalize_port(switch.port)


def dhcp_ssh_endpoint(source: DhcpSource) -> Optional[Tuple[str, int]]:
    """``(host, port)`` of an SSH DHCP source, or None when it uses no SSH."""
    from netmapper.dhcp_providers import get_provider  # noqa: PLC0415

    provider = get_provider(source.kind) if source.kind else None
    if provider is None:
        return None
    endpoint = provider.ssh_endpoint(source)
    if endpoint is None:
        return None
    host, port = endpoint
    try:
        return hk.normalize_host(host), hk.normalize_port(port)
    except ValueError:
        return None


def dhcp_source_uses_ssh(source: DhcpSource) -> bool:
    """True when the source connects over SSH (for the source response)."""
    try:
        return dhcp_ssh_endpoint(source) is not None
    except Exception:  # noqa: BLE001 - a broken plugin must not break a list
        return False


def statuses_for_switches(db: Session, switches: Iterable[Switch]) -> Dict[int, str]:
    """Host key status per switch id, from ONE query (no query per switch).

    SNMP and mock switches get ``not_applicable``.
    """
    wanted: Dict[int, Tuple[str, int]] = {}
    result: Dict[int, str] = {}
    for switch in switches:
        if not switch_uses_ssh(switch.device_type, switch.ssh_profile):
            result[switch.id] = STATUS_NOT_APPLICABLE
            continue
        try:
            wanted[switch.id] = switch_endpoint(switch)
        except ValueError:
            result[switch.id] = STATUS_NONE
    if not wanted:
        return result
    hosts = {host for host, _port in wanted.values()}
    rows = db.query(SshHostKey).filter(SshHostKey.host.in_(hosts)).all()
    by_endpoint = {(row.host, row.port): row for row in rows}
    for switch_id, endpoint in wanted.items():
        result[switch_id] = status_of(by_endpoint.get(endpoint))
    return result


def _get_switch(db: Session, switch_id: int) -> Switch:
    switch = db.query(Switch).filter(Switch.id == switch_id).first()
    if switch is None:
        raise HTTPException(status_code=404, detail="Switch not found")
    return switch


def _get_source(db: Session, source_id: int) -> DhcpSource:
    source = db.query(DhcpSource).filter(DhcpSource.id == source_id).first()
    if source is None:
        raise HTTPException(status_code=404, detail="DHCP source not found")
    return source


def _require_switch_endpoint(switch: Switch) -> Tuple[str, int]:
    if not switch_uses_ssh(switch.device_type, switch.ssh_profile):
        raise HTTPException(
            status_code=422,
            detail=(
                f"Switch {switch.id} (device type {switch.device_type!r}) is not "
                "polled over SSH, so it has no SSH host key."
            ),
        )
    try:
        return switch_endpoint(switch)
    except ValueError as exc:
        raise HTTPException(
            status_code=422, detail="The switch has no IP address or host name."
        ) from exc


def _require_source_endpoint(source: DhcpSource) -> Tuple[str, int]:
    endpoint = dhcp_ssh_endpoint(source)
    if endpoint is None:
        raise HTTPException(
            status_code=422,
            detail=(
                f"DHCP source {source.id} (kind {source.kind!r}, transport "
                f"{source.transport!r}) does not connect over SSH, so it has no "
                "SSH host key."
            ),
        )
    return endpoint


def _get_key_row(db: Session, key_id: int) -> SshHostKey:
    row = db.query(SshHostKey).filter(SshHostKey.id == key_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="SSH host key not found")
    return row


REFUSAL_CLEARED_TRUSTED = (
    "The SSH host key check refused the last scan. An admin has since trusted "
    "a key for this endpoint. Scan again to update the status."
)
REFUSAL_CLEARED_FORGOTTEN = (
    "The SSH host key check refused the last scan. An admin has since "
    "forgotten the stored keys of this endpoint. Scan again to update the status."
)


def clear_refusals(
    db: Session, host: str, port: int, *, message: str
) -> Dict[str, Any]:
    """Clear the stored host key refusal of every switch and DHCP source
    that connects to ``host:port``.

    The last scan (or poll) failed with an ``ssh_host_key_*`` code. After an
    admin trusts or forgets the key, that code no longer describes the
    current state, so the UI must stop showing the "key refused" alert. The
    error code is set to NULL and the error text says what happened; the
    status of the last scan stays as it was until the next scan.

    Does not commit: the caller commits with its audit row. Returns the ids
    of the changed rows, for the audit context.
    """
    switch_ids: List[int] = []
    switches = (
        db.query(Switch).filter(Switch.last_scan_error_code.in_(hk.ERROR_CODES)).all()
    )
    for switch in switches:
        if not switch_uses_ssh(switch.device_type, switch.ssh_profile):
            continue
        try:
            endpoint = switch_endpoint(switch)
        except ValueError:
            continue
        if endpoint == (host, port):
            switch.last_scan_error_code = None
            switch.last_scan_error = message
            switch_ids.append(switch.id)
    source_ids: List[int] = []
    sources = (
        db.query(DhcpSource)
        .filter(DhcpSource.last_error_code.in_(hk.ERROR_CODES))
        .all()
    )
    for source in sources:
        try:
            source_endpoint = dhcp_ssh_endpoint(source)
        except Exception:  # noqa: BLE001 - a broken plugin must not block trust
            continue
        if source_endpoint == (host, port):
            source.last_error_code = None
            source.last_error = message
            source_ids.append(source.id)
    if switch_ids or source_ids:
        db.flush()
    return {
        "cleared_switch_ids": sorted(switch_ids),
        "cleared_dhcp_source_ids": sorted(source_ids),
    }


def _is_timeout(exc: BaseException) -> bool:
    """Best effort: did the probe fail because the device did not answer
    in time (TCP connect, SSH banner or key exchange)?"""
    seen: List[BaseException] = []
    current: Optional[BaseException] = exc
    while current is not None and current not in seen:
        if isinstance(current, TimeoutError):
            return True
        seen.append(current)
        current = current.__cause__ or current.__context__
    if isinstance(exc, paramiko.SSHException):
        text = str(exc).lower()
        # start_client returns without error when the key exchange runs out
        # of time; the key read after it then fails with "No existing
        # session".
        return "timed out" in text or "timeout" in text or "no existing session" in text
    return False


async def _probe(host: str, port: int, *, legacy: bool = False) -> hk.PresentedKey:
    """Run ``probe_host_key`` in a worker thread; map failures to HTTP.

    ``legacy``: the switch uses the legacy SSH profile, so the probe runs
    the key exchange with asyncssh and the legacy algorithms
    (``ssh_legacy.probe_host_key``); paramiko cannot read an ssh-dss key.
    """
    if legacy:
        from netmapper import ssh_legacy  # noqa: PLC0415

        probe = ssh_legacy.probe_host_key
    else:
        probe = hk.probe_host_key
    try:
        return await asyncio.to_thread(probe, host, port, PROBE_TIMEOUT_SECONDS)
    except (OSError, paramiko.SSHException, EOFError) as exc:
        if _is_timeout(exc):
            raise HTTPException(
                status_code=504,
                detail=(
                    f"{host}:{port} did not answer in time (more than "
                    f"{int(PROBE_TIMEOUT_SECONDS)} seconds for the TCP connect, "
                    "the SSH banner or the key exchange). Check that the device "
                    "is reachable and that SSH is enabled on this port."
                ),
            ) from exc
        if isinstance(exc, ConnectionRefusedError):
            message = (
                f"{host}:{port} refused the connection. Check that SSH is "
                "enabled on this port."
            )
        elif isinstance(exc, paramiko.SSHException):
            message = (
                f"The SSH key exchange with {host}:{port} failed: "
                f"{type(exc).__name__}: {exc}"
            )
        else:
            message = f"Could not connect to {host}:{port}: {type(exc).__name__}: {exc}"
        raise HTTPException(status_code=502, detail=message) from exc


async def _probe_and_stage(
    request: Request,
    db: Session,
    current_user: User,
    host: str,
    port: int,
    *,
    target: Dict[str, Any],
    legacy: bool = False,
) -> SshHostKeyProbeResponse:
    key = await _probe(host, port, legacy=legacy)
    row = hk.stage_pending(db, host, port, key)
    matched = bool(
        row.trusted_fingerprint
        and row.trusted_key_type == key.key_type
        and row.trusted_key_blob == key.blob_b64
    )
    result = PROBE_MATCHED if matched else PROBE_PENDING
    # No context key named "key": the audit layer masks such names.
    context: Dict[str, Any] = {
        "host": host,
        "port": port,
        "algorithm": key.key_type,
        "fingerprint": key.fingerprint,
        "result": result,
        **target,
    }
    if row.trusted_fingerprint:
        context["trusted_fingerprint"] = row.trusted_fingerprint
    write_audit(
        db,
        actor=current_user,
        action=hk.AUDIT_PROBED,
        target_type=hk.AUDIT_TARGET_TYPE,
        target_id=row.id,
        context=context,
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(row)
    logger.info(
        "ssh host key of %s:%s probed by %r: %s %s (%s)",
        log_safe(host),
        port,
        current_user.username,
        key.key_type,
        key.fingerprint,
        result,
    )
    return SshHostKeyProbeResponse(
        result=result,
        key_type=key.key_type,
        fingerprint_sha256=key.fingerprint,
        host_key=serialize(row, host, port),
    )


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get(
    "/switches/{switch_id}/ssh-host-key",
    response_model=SshHostKeyResponse,
    summary="SSH host key state of a switch",
)
def get_switch_host_key(
    switch_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("switches:read")),
) -> SshHostKeyResponse:
    """The stored key record of the switch's endpoint (IP address and SSH
    port). Status ``none`` when nothing is stored; ``not_applicable`` for a
    switch polled without SSH (SNMP or mock)."""
    switch = _get_switch(db, switch_id)
    port = hk.normalize_port(switch.port)
    if not switch_uses_ssh(switch.device_type, switch.ssh_profile):
        return serialize(None, switch.ip_address, port, status=STATUS_NOT_APPLICABLE)
    host, port = _require_switch_endpoint(switch)
    return serialize(hk.lookup(db, host, port), host, port)


@router.get(
    "/dhcp/sources/{source_id}/ssh-host-key",
    response_model=SshHostKeyResponse,
    summary="SSH host key state of a DHCP source",
)
def get_dhcp_source_host_key(
    source_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
) -> SshHostKeyResponse:
    """Admin-only, like every DHCP source route. 422 when the source does
    not connect over SSH (``uses_ssh`` false on the source)."""
    source = _get_source(db, source_id)
    host, port = _require_source_endpoint(source)
    return serialize(hk.lookup(db, host, port), host, port)


@router.get(
    "/ssh-host-keys",
    response_model=List[SshHostKeyResponse],
    summary="List stored SSH host keys",
)
def list_host_keys(
    status: Optional[str] = Query(
        None,
        description="Only rows with this status: trusted, changed or unknown.",
    ),
    host: Optional[str] = Query(
        None, description="Only rows of this host (exact, after normalising)."
    ),
    db: Session = Depends(get_db),
    current_user: User = Depends(_MANAGE),
) -> List[SshHostKeyResponse]:
    """Every stored endpoint, ordered by host and port."""
    query = db.query(SshHostKey)
    if status is not None:
        wanted = status.strip().lower()
        if wanted == STATUS_TRUSTED:
            query = query.filter(
                and_(
                    SshHostKey.trusted_fingerprint.isnot(None),
                    SshHostKey.pending_fingerprint.is_(None),
                )
            )
        elif wanted == STATUS_CHANGED:
            query = query.filter(
                and_(
                    SshHostKey.pending_fingerprint.isnot(None),
                    SshHostKey.trusted_fingerprint.isnot(None),
                )
            )
        elif wanted == STATUS_UNKNOWN:
            query = query.filter(
                and_(
                    SshHostKey.pending_fingerprint.isnot(None),
                    SshHostKey.trusted_fingerprint.is_(None),
                )
            )
        else:
            raise HTTPException(
                status_code=422,
                detail="status must be one of: trusted, changed, unknown.",
            )
    if host is not None and host.strip():
        try:
            query = query.filter(SshHostKey.host == hk.normalize_host(host))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="host is empty.") from exc
    rows = query.order_by(SshHostKey.host, SshHostKey.port).all()
    return [serialize(row, row.host, row.port) for row in rows]


@router.post(
    "/ssh-host-keys/{key_id}/trust",
    response_model=SshHostKeyResponse,
    summary="Trust the pending SSH host key of an endpoint",
)
def trust_host_key(
    key_id: int,
    payload: SshHostKeyTrustRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(_MANAGE),
    _csrf: None = Depends(require_csrf),
) -> SshHostKeyResponse:
    """Make the pending key the trusted key.

    422 when no key is pending. 409 when the pending key is not the one in
    the body (it changed again after the admin checked it); the response
    then names the current pending fingerprint.
    """
    row = _get_key_row(db, key_id)
    if not row.pending_fingerprint:
        raise HTTPException(
            status_code=422,
            detail="No key is pending for this endpoint; there is nothing to trust.",
        )
    host, port = row.host, row.port
    old_fingerprint = row.trusted_fingerprint
    reason = row.pending_reason
    expected = payload.fingerprint_sha256.strip()
    try:
        row = hk.trust_pending(
            db,
            host,
            port,
            expected_fingerprint=expected,
            actor=current_user.username,
        )
    except hk.PendingKeyMismatchError as exc:
        db.rollback()
        current = _get_key_row(db, key_id)
        raise HTTPException(
            status_code=409,
            detail={
                "code": "ssh_host_key_pending_changed",
                "message": (
                    "The pending key is not the one you confirmed. It may have "
                    "changed again. Check the new fingerprint, then try again."
                ),
                "pending_fingerprint": current.pending_fingerprint,
            },
        ) from exc
    cleared = clear_refusals(db, host, port, message=REFUSAL_CLEARED_TRUSTED)
    write_audit(
        db,
        actor=current_user,
        action=hk.AUDIT_TRUSTED,
        target_type=hk.AUDIT_TARGET_TYPE,
        target_id=row.id,
        context={
            "host": host,
            "port": port,
            "algorithm": row.trusted_key_type,
            "old_fingerprint": old_fingerprint,
            "new_fingerprint": row.trusted_fingerprint,
            "reason": reason,
            **cleared,
        },
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(row)
    _cache_mod.invalidate_all()
    # The old and new fingerprints are in the audit row written above; the
    # log line only says that it happened.
    logger.warning(
        "ssh host key of %s:%s trusted by %r (fingerprints in the audit log)",
        log_safe(host),
        port,
        log_safe(current_user.username),
    )
    return serialize(row, host, port)


@router.delete(
    "/ssh-host-keys/{key_id}",
    status_code=204,
    response_class=Response,
    summary="Forget the stored SSH host keys of an endpoint",
)
def forget_host_key(
    key_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(_MANAGE),
    _csrf: None = Depends(require_csrf),
) -> Response:
    """Delete the trusted and the pending key of the endpoint. Under
    ``accept-new`` the next connection trusts the key it sees; under
    ``strict`` it is refused until an admin trusts a key."""
    row = _get_key_row(db, key_id)
    host, port = row.host, row.port
    context = {
        "host": host,
        "port": port,
        "trusted_fingerprint": row.trusted_fingerprint,
        "pending_fingerprint": row.pending_fingerprint,
    }
    hk.forget(db, host, port)
    context.update(clear_refusals(db, host, port, message=REFUSAL_CLEARED_FORGOTTEN))
    write_audit(
        db,
        actor=current_user,
        action=hk.AUDIT_FORGOTTEN,
        target_type=hk.AUDIT_TARGET_TYPE,
        target_id=key_id,
        context=context,
        request_ip=_request_ip(request),
    )
    db.commit()
    _cache_mod.invalidate_all()
    logger.warning(
        "ssh host keys of %s:%s forgotten by %r",
        log_safe(host),
        port,
        current_user.username,
    )
    return Response(status_code=204)


@router.post(
    "/switches/{switch_id}/ssh-host-key/probe",
    response_model=SshHostKeyProbeResponse,
    summary="Fetch the SSH host key of a switch without logging in",
)
async def probe_switch_host_key(
    switch_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(_MANAGE),
    _csrf: None = Depends(require_csrf),
) -> SshHostKeyProbeResponse:
    """Run the SSH key exchange with the switch (no login, no credentials
    sent). A key that is not trusted is stored as pending. 422 for a switch
    polled without SSH, 504 on a timeout, 502 when the connection fails.
    A switch whose effective SSH profile is legacy is probed with the
    legacy algorithms (asyncssh)."""
    switch = _get_switch(db, switch_id)
    host, port = _require_switch_endpoint(switch)
    try:
        legacy = (
            ssh_profiles.effective_profile(switch.ssh_profile, switch.device_type)
            == ssh_profiles.PROFILE_LEGACY
        )
    except ValueError:
        legacy = False
    return await _probe_and_stage(
        request,
        db,
        current_user,
        host,
        port,
        target={"switch_id": switch.id, "switch_name": switch.name},
        legacy=legacy,
    )


@router.post(
    "/dhcp/sources/{source_id}/ssh-host-key/probe",
    response_model=SshHostKeyProbeResponse,
    summary="Fetch the SSH host key of a DHCP source without logging in",
)
async def probe_dhcp_source_host_key(
    source_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(_MANAGE),
    _csrf: None = Depends(require_csrf),
) -> SshHostKeyProbeResponse:
    """Same as the switch probe, for an SSH DHCP source. 422 when the
    source does not connect over SSH."""
    source = _get_source(db, source_id)
    host, port = _require_source_endpoint(source)
    return await _probe_and_stage(
        request,
        db,
        current_user,
        host,
        port,
        target={"dhcp_source_id": source.id, "dhcp_source_name": source.name},
    )
