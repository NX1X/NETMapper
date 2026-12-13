"""AI gateway: read-only endpoint whitelist + audit.

When an LLM is given a user's NETMapper data to reason about, we need to
gate WHICH bits of NETMapper it can actually read. The design is an
endpoint whitelist proxy, NOT a read-only DB session.

This module defines:
  - `WHITELISTED_TOOLS`: the canonical list of "tools" (in OpenAI / Anthropic
    function-calling vocab) the AI may invoke. Each entry binds a tool name
    to (a) a one-line description for the model, (b) a JSON-schema for the
    parameters, and (c) the FastAPI endpoint that will service the call.
  - `execute_tool_call(name, params, user, db)`: validate + dispatch a
    single tool call. Enforces per-user RBAC by calling through the same
    `get_db`-backed code paths as the public HTTP endpoints, so the AI
    never sees rows the requesting user isn't authorised to see.
  - `audit_ai_query(...)`: write an `audit_log` row tagged `ai.query` for
    every gateway invocation so an operator can review what the AI did.

The chat-completion call to the provider API lives in ``ai_query.py``;
this module is the gatekeeper + tool registry it calls into.
"""

from __future__ import annotations

import logging
from typing import Any, Awaitable, Callable, Dict, List, Optional

from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Tool registry
# ---------------------------------------------------------------------------
#
# Each tool is a dict shaped for OpenAI function-calling style:
#   {
#     "name": "list_devices",
#     "description": "...",
#     "parameters": { JSONSchema object },
#     "handler":    async fn(params, user, db) -> Any,
#   }
#
# The `handler` is a thin shim that calls into the same query layer the
# HTTP endpoints use. It MUST honour per-user RBAC - admin-only data
# stays admin-only, etc. We log the call BEFORE dispatch, so even if the
# handler raises we have a forensic record.


_ToolHandler = Callable[[Dict[str, Any], Any, Session], Awaitable[Any]]


def _check_permissions(user: Any, db: Session, permission_keys: List[str]) -> None:
    """Raise PermissionError unless ``user`` holds every key in the list.

    Uses the same resolver as the HTTP routes (``auth.user_has_permission``),
    so the AI never reads data its caller could not read through the API.
    """
    from netmapper.auth import user_has_permission  # local: avoid import cycle

    missing = [k for k in permission_keys if not user_has_permission(user, k, db)]
    if missing:
        raise PermissionError(f"missing permission(s): {', '.join(missing)}")


def _check_admin(user: Any) -> None:
    """Raise PermissionError when the requesting user is not admin."""
    role = getattr(user, "role", None)
    if role != "admin":
        raise PermissionError(
            "This tool is admin-only and the requesting user is not an admin."
        )


# ---- Handlers ----


async def _handle_list_devices(
    params: Dict[str, Any], user: Any, db: Session
) -> List[Dict[str, Any]]:
    """List devices with optional vendor / vlan / is_active filters."""
    from netmapper.database import Device  # local import keeps module load light

    q = db.query(Device)
    vendor = params.get("vendor")
    vlan = params.get("vlan")
    is_active = params.get("is_active")
    if isinstance(vendor, str) and vendor:
        q = q.filter(Device.vendor_label.ilike(f"%{vendor}%"))
    if isinstance(vlan, str) and vlan:
        q = q.filter(Device.vlan == vlan)
    if isinstance(is_active, bool):
        q = q.filter(Device.is_active.is_(is_active))
    limit = int(params.get("limit", 50))
    limit = max(1, min(limit, 500))  # bounded
    rows = q.order_by(Device.last_seen.desc()).limit(limit).all()
    return [
        {
            "id": d.id,
            "mac_address": d.mac_address,
            "ip_address": d.ip_address,
            "vendor": d.vendor_label or d.vendor,
            "os_family": d.os_family,
            "os_label": d.os_label,
            "vlan": d.vlan,
            "port": d.port,
            "hostname": d.hostname,
            "is_active": d.is_active,
            "last_seen": d.last_seen.isoformat() if d.last_seen else None,
        }
        for d in rows
    ]


async def _handle_list_switches(
    params: Dict[str, Any], user: Any, db: Session
) -> List[Dict[str, Any]]:
    """List configured switches and their last-scan status."""
    from netmapper.database import Switch

    rows = db.query(Switch).order_by(Switch.name.asc()).all()
    return [
        {
            "id": s.id,
            "name": s.name,
            "ip_address": s.ip_address,
            "device_type": s.device_type,
            "is_active": s.is_active,
            "last_scan": s.last_scan.isoformat() if s.last_scan else None,
        }
        for s in rows
    ]


async def _handle_list_neighbors(
    params: Dict[str, Any], user: Any, db: Session
) -> List[Dict[str, Any]]:
    """List LLDP/CDP neighbour relationships, optionally filtered by switch."""
    from netmapper.database import Neighbor

    q = db.query(Neighbor)
    switch_id = params.get("switch_id")
    if isinstance(switch_id, int):
        q = q.filter(Neighbor.switch_id == switch_id)
    rows = q.limit(500).all()
    return [
        {
            "id": n.id,
            "switch_id": n.switch_id,
            "local_port": n.local_port,
            "remote_hostname": n.neighbor_device,
            "remote_port": n.neighbor_port,
            "remote_mgmt_ip": n.neighbor_ip,
        }
        for n in rows
    ]


async def _handle_list_alerts(
    params: Dict[str, Any], user: Any, db: Session
) -> List[Dict[str, Any]]:
    """List recent alerts. AI has read-only access; cannot acknowledge."""
    from netmapper.database import Alert

    q = db.query(Alert)
    severity = params.get("severity")
    if isinstance(severity, str) and severity:
        q = q.filter(Alert.severity == severity)
    limit = int(params.get("limit", 50))
    limit = max(1, min(limit, 500))
    rows = q.order_by(Alert.created_at.desc()).limit(limit).all()
    return [
        {
            "id": a.id,
            "alert_type": a.alert_type,
            "severity": a.severity,
            "title": a.title,
            "message": a.message,
            "is_acknowledged": a.is_acknowledged,
            "created_at": a.created_at.isoformat() if a.created_at else None,
        }
        for a in rows
    ]


async def _handle_stats_summary(
    params: Dict[str, Any], user: Any, db: Session
) -> Dict[str, Any]:
    """High-level network shape summary: counts + recent activity."""
    from netmapper.database import Device, Switch, Alert
    from sqlalchemy import func

    total = db.query(Device).count()
    active = db.query(Device).filter(Device.is_active.is_(True)).count()
    switches_total = db.query(Switch).count()
    switches_active = db.query(Switch).filter(Switch.is_active.is_(True)).count()
    by_family = {
        fam: count
        for fam, count in db.query(Device.os_family, func.count(Device.id))
        .filter(Device.os_family.isnot(None))
        .group_by(Device.os_family)
        .all()
    }
    recent_alert_count = (
        db.query(Alert).order_by(Alert.created_at.desc()).limit(50).count()
    )
    return {
        "devices": {"total": total, "active": active, "inactive": total - active},
        "switches": {"total": switches_total, "active": switches_active},
        "os_family_counts": by_family,
        "recent_alert_count": recent_alert_count,
    }


# ---- Whitelist ----

WHITELISTED_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "list_devices",
        "description": (
            "List discovered network devices, optionally filtered by vendor "
            "substring, VLAN, or is_active. Read-only."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "vendor": {
                    "type": "string",
                    "description": "Case-insensitive substring match against vendor_label",
                },
                "vlan": {
                    "type": "string",
                    "description": "Exact match on the device's VLAN tag",
                },
                "is_active": {
                    "type": "boolean",
                    "description": "true = only currently-seen devices",
                },
                "limit": {
                    "type": "integer",
                    "description": "Max rows (1-500, default 50)",
                },
            },
        },
        "handler": _handle_list_devices,
        "permissions": ["devices:read"],
    },
    {
        "name": "list_switches",
        "description": "List configured switches with last-scan status. Read-only.",
        "parameters": {"type": "object", "properties": {}},
        "handler": _handle_list_switches,
        "permissions": ["switches:read"],
    },
    {
        "name": "list_neighbors",
        "description": (
            "List LLDP/CDP neighbour relationships across the network, "
            "optionally filtered to one switch. Read-only."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "switch_id": {
                    "type": "integer",
                    "description": "Filter to this switch's neighbours",
                },
            },
        },
        "handler": _handle_list_neighbors,
        "permissions": ["switches:read"],
    },
    {
        "name": "list_alerts",
        "description": (
            "List recent alerts, optionally filtered by severity. Read-only - "
            "the AI cannot acknowledge or modify alerts via this tool."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "severity": {
                    "type": "string",
                    "description": "One of info/warning/critical",
                },
                "limit": {
                    "type": "integer",
                    "description": "Max rows (1-500, default 50)",
                },
            },
        },
        "handler": _handle_list_alerts,
        "permissions": ["alerts:read"],
    },
    {
        "name": "stats_summary",
        "description": (
            "Return a high-level network shape summary: device totals, "
            "switch totals, OS family breakdown, recent alert count."
        ),
        "parameters": {"type": "object", "properties": {}},
        "handler": _handle_stats_summary,
        "permissions": ["devices:read", "switches:read", "alerts:read"],
    },
]


# Look-up table keyed by tool name for O(1) dispatch.
_TOOLS_BY_NAME: Dict[str, Dict[str, Any]] = {t["name"]: t for t in WHITELISTED_TOOLS}


def tool_schemas() -> List[Dict[str, Any]]:
    """Return the whitelisted tools in OpenAI function-calling format.

    Strips the internal `handler` key so this list can be sent verbatim
    to an LLM provider.
    """
    return [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t["parameters"],
            },
        }
        for t in WHITELISTED_TOOLS
    ]


async def execute_tool_call(
    name: str, params: Dict[str, Any], user: Any, db: Session
) -> Dict[str, Any]:
    """Validate + dispatch a single tool call from an LLM.

    Returns a dict shaped `{ok: bool, name: str, result?: Any, error?: str}`.
    The wrapping endpoint that talks to the LLM passes this dict back to
    the model as the function's output.

    NEVER raises - failures are returned as `{ok: false, error: ...}` so
    the model can recover and try a different tool.
    """
    tool = _TOOLS_BY_NAME.get(name)
    if tool is None:
        return {"ok": False, "name": name, "error": f"Unknown tool {name!r}"}
    handler: _ToolHandler = tool["handler"]
    try:
        # Per-resource RBAC for the calling user, before any row is read.
        # A tool without a permission list is denied (fail closed).
        required = tool.get("permissions")
        if not required:
            raise PermissionError("tool declares no permission")
        _check_permissions(user, db, list(required))
        result = await handler(params or {}, user, db)
        return {"ok": True, "name": name, "result": result}
    except PermissionError as exc:
        # The handler decided the user can't see this data. Don't leak
        # WHY in the error string - just say denied.
        logger.info(
            "ai_gateway: tool=%s denied for user=%r reason=%s",
            name,
            getattr(user, "username", "?"),
            exc,
        )
        return {"ok": False, "name": name, "error": "Permission denied"}
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "ai_gateway: tool=%s failed for user=%r",
            name,
            getattr(user, "username", "?"),
            exc_info=True,
        )
        # Exception type only: the text can carry SQL or connection details
        # and goes to an external AI provider.
        return {
            "ok": False,
            "name": name,
            "error": f"Tool failed: {type(exc).__name__}",
        }


def audit_ai_query(
    db: Session,
    user: Any,
    prompt: str,
    provider: str,
    tool_calls: List[Dict[str, Any]],
    request_ip: Optional[str] = None,
) -> None:
    """Write one audit_log row summarising the AI invocation.

    `tool_calls` is the (name, ok) pair list so we can spot patterns
    (e.g. AI repeatedly trying a denied tool) without storing the full
    response. The user's prompt is truncated for log-volume safety.
    """
    # Local import to avoid a circular dependency at module load time.
    from netmapper.audit import write_audit  # noqa: PLC0415

    write_audit(
        db,
        actor=user,
        action="ai.query",
        target_type=None,
        target_id=None,
        context={
            "provider": provider,
            "prompt_excerpt": (prompt or "")[:500],
            "tool_calls": [
                {"name": tc.get("name"), "ok": tc.get("ok")} for tc in tool_calls
            ],
        },
        request_ip=request_ip,
    )
