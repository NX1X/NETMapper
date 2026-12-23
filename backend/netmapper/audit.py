"""audit.py - Persistent AuditLog writer.

Replaces the in-process ``logger.info("user X did Y")`` audit trail with a
DB-backed log that survives container restarts and is queryable.

Design notes:

* ``write_audit`` takes the **caller's** SQLAlchemy session and does NOT
  commit. The audit row participates in the same transaction as the action
  it records, so if the endpoint rolls back, the audit row goes with it
  (and vice versa - never an orphan audit row pointing at a non-event).
  This is a binding rule.
* Secrets are NEVER persisted in ``context``. The sensitive-key policy is
  ``redaction.is_sensitive_key``, the same one the notification-channel API
  responses and the audit export use, so the three places cannot drift.
* ``write_audit`` never raises on a redaction edge case (e.g. a context dict
  with a non-string key). If something goes wrong inside the helper the
  failure becomes a WARNING log and the helper returns ``None`` - audit
  noise is preferable to a 500 caused by audit machinery.

The helper is deliberately tiny and side-effect-only on the session; the
``db.commit()`` at the end of the endpoint is what makes the row durable.
"""

from __future__ import annotations

import logging
from typing import Any, Mapping, Optional

from sqlalchemy.orm import Session

from netmapper.database import AuditLog, User
from netmapper.redaction import REDACTED as _REDACTED
from netmapper.redaction import is_sensitive_key, log_safe

logger = logging.getLogger(__name__)

#: Attribute that ``auth.get_current_user`` sets on the resolved ``User``
#: object for each request: the id of the API token that authenticated it,
#: or None for a session. Not a database column. Defined here (not in
#: auth.py) because auth.py imports this module.
REQUEST_API_TOKEN_ATTR = "_nm_request_api_token_id"


def _redact_context(
    context: Optional[Mapping[str, Any]],
) -> Optional[dict]:
    """Return a recursive copy of ``context`` with secret-shaped keys masked.

    Keys are matched by ``redaction.is_sensitive_key`` (case-insensitive), so
    "smtp_password", "API_KEY", "Webhook_URL", "routing_key" and
    "hmac_secret" all trip it. The walk is recursive on nested
    dicts so a caller that passes ``{"config": {"password": "..."}}``
    still gets the inner password masked - this matters because the
    notification-channel CRUD audit context is exactly that shape.

    Returns ``None`` if ``context`` is ``None`` (so the SQL column stays
    NULL) and ``{}`` if ``context`` is empty. Non-mapping / unkeyable
    inputs return ``None`` after a WARNING log (per the "never raise
    inside the audit helper" rule).
    """
    if context is None:
        return None
    try:
        items = list(context.items())
    except AttributeError:
        logger.warning(
            "audit.write_audit: context %r is not a mapping; " "dropping it for safety",
            type(context).__name__,
        )
        return None

    out: dict = {}
    for key, value in items:
        # is_sensitive_key treats an un-stringable key as sensitive, so it
        # is redacted instead of crashing the audit write.
        if is_sensitive_key(key):
            out[key] = _REDACTED
        elif isinstance(value, dict):
            # Recurse on nested dicts so a wrapped secret (e.g. context
            # is ``{"config": {"password": "..."}}``) is still masked.
            out[key] = _redact_context(value)
        elif isinstance(value, list):
            # Walk lists one level so a list-of-dicts (e.g. bulk import
            # report rows) also gets its secrets masked.
            out[key] = [
                _redact_context(item) if isinstance(item, dict) else item
                for item in value
            ]
        else:
            out[key] = value
    return out


def write_audit(
    db: Session,
    *,
    actor: Optional[User] = None,
    actor_username: Optional[str] = None,
    action: str,
    target_type: Optional[str] = None,
    target_id: Any = None,
    context: Optional[Mapping[str, Any]] = None,
    request_ip: Optional[str] = None,
    api_token_id: Optional[int] = None,
) -> Optional[AuditLog]:
    """Append an AuditLog row to the caller's session.

    The row is **not committed** here - the caller's ``db.commit()`` (or the
    framework's commit/rollback at request end) is what makes it durable.
    This is the binding rule: audit rows MUST participate in the same
    transaction as the action they record.

    Args:
        db: The caller's SQLAlchemy session (typically ``Depends(get_db)``).
        actor: The acting ``User`` row when known. Used to populate both
            ``actor_id`` and ``actor_username`` consistently.
        actor_username: Override / standalone username for actor-less
            actions (e.g. a failed login attempt - the user is not yet
            authenticated so ``actor`` is None, but the attempted username
            is forensically useful).
        action: Required. Free-form ``"<entity>.<verb>"`` action string,
            e.g. ``"switch.create"``, ``"scan.trigger"``,
            ``"auth.login.failure"``, ``"scheduled_scan.run"``.
        target_type: Optional entity type ("switch", "device", "alert", ...).
        target_id: Optional entity id. Coerced to ``str`` for the column;
            ``None`` stays NULL.
        context: Optional small structured payload. Secret-shaped keys
            (see ``redaction.is_sensitive_key``: password, token, api_key,
            url, routing_key, hmac, header, passphrase, ...) are redacted
            before the row is built.
        request_ip: Optional client IP. The audit table holds it as plain
            String so IPv4 + IPv6 both fit without dialect-specific INET
            column gymnastics.
        api_token_id: Optional id of the API token that authenticated the
            request. When omitted and ``actor`` is the user that
            ``auth.get_current_user`` resolved from an API token, the id
            comes from that user object (``REQUEST_API_TOKEN_ATTR``), so
            every endpoint that passes ``actor=current_user`` records the
            token without extra code.

    Returns:
        The created ``AuditLog`` row (pre-commit) or ``None`` if the
        helper had to give up (a redaction edge case, a transient DB error
        during ``db.add``). Never raises - audit failure must not turn into
        a 500 on the wrapping endpoint.
    """
    try:
        if actor is not None:
            resolved_actor_id = getattr(actor, "id", None)
            resolved_actor_username = (
                actor_username
                if actor_username is not None
                else getattr(actor, "username", None)
            )
        else:
            resolved_actor_id = None
            resolved_actor_username = actor_username

        if api_token_id is None and actor is not None:
            candidate = getattr(actor, REQUEST_API_TOKEN_ATTR, None)
            # Only a real id: a stand-in actor (a test mock) must not leak in.
            api_token_id = candidate if type(candidate) is int else None

        row = AuditLog(
            actor_username=resolved_actor_username,
            actor_id=resolved_actor_id,
            action=action,
            target_type=target_type,
            target_id=None if target_id is None else str(target_id),
            context=_redact_context(context),
            request_ip=request_ip,
            api_token_id=api_token_id,
        )
        db.add(row)
        # Flush so the FK + autoincrement id are realised inside the
        # caller's transaction. If the caller later rolls back, the row
        # rolls back too - that's the entire point of sharing the session.
        db.flush()
        return row
    except Exception:  # noqa: BLE001 - audit must never raise back to the caller
        logger.warning(
            "audit.write_audit: failed to persist audit row "
            "(action=%r target=%s:%s); continuing without audit",
            log_safe(action),
            log_safe(target_type),
            log_safe(target_id),
            exc_info=True,
        )
        return None
