"""
permissions.py - Permission catalog for NETMapper Advanced RBAC.

PERMISSIONS is the canonical list of every action verb the system knows about.
It is a module-level constant so it can be imported without starting the
application.

Categories mirror the functional areas of the application. The key strings
are the same strings checked by ``require_permission`` in auth.py and stored
in the ``role_permissions`` join table.

Seed data for the three system roles:
  admin    -> every permission
  operator -> OPERATOR_PERMISSIONS below
  viewer   -> VIEWER_PERMISSIONS below
"""

from __future__ import annotations

from typing import NamedTuple


class Permission(NamedTuple):
    key: str
    description: str
    category: str


# ---------------------------------------------------------------------------
# Full permission catalog
# ---------------------------------------------------------------------------

PERMISSIONS: list[Permission] = [
    # --- devices ---
    Permission("devices:read", "View device list and details", "devices"),
    Permission("devices:write", "Create, update, and delete devices", "devices"),
    # --- switches ---
    Permission("switches:read", "View switches and credentials (redacted)", "switches"),
    Permission("switches:write", "Create, update, and delete switches", "switches"),
    # Not given to operator or viewer: trusting a key decides which device
    # receives the stored switch credentials (seeded for admin by 0059).
    Permission(
        "ssh_host_keys:manage",
        "Trust, forget, and fetch SSH host keys of switches and DHCP sources",
        "switches",
    ),
    # --- scanning ---
    Permission("scan:trigger", "Start a network scan", "scanning"),
    Permission(
        "tools:run",
        "Run network tools (ping, traceroute, DNS, port scan, MTU)",
        "scanning",
    ),
    # --- alerts ---
    Permission("alerts:read", "View alerts", "alerts"),
    Permission("alerts:write", "Create and delete alerts", "alerts"),
    Permission("alerts:acknowledge", "Acknowledge alerts", "alerts"),
    # --- alert rules ---
    Permission("alert_rules:read", "View alert rules", "alerts"),
    Permission("alert_rules:write", "Create, update, and delete alert rules", "alerts"),
    # --- notification channels ---
    Permission(
        "notifications:read", "View notification channel configuration", "notifications"
    ),
    Permission(
        "notifications:manage",
        "Create, update, and delete notification channels",
        "notifications",
    ),
    # --- users & RBAC ---
    Permission("users:read", "View users, roles, and permissions", "users"),
    Permission(
        "users:manage", "Create, update, and delete users; assign roles", "users"
    ),
    # --- RBAC role management ---
    Permission("roles:read", "View custom roles and their permission sets", "roles"),
    Permission("roles:manage", "Create, update, and delete custom roles", "roles"),
    # --- schedules ---
    Permission("schedules:read", "View scan schedules", "schedules"),
    Permission(
        "schedules:manage", "Create, update, and delete scan schedules", "schedules"
    ),
    # --- audit ---
    Permission("audit:read", "View the audit log", "audit"),
    Permission("audit:prune", "Trigger manual audit-log pruning", "audit"),
    # --- system ---
    Permission("system:settings", "View and edit system-wide settings", "system"),
    # --- AI ---
    Permission("ai:query", "Submit AI/LLM queries", "ai"),
    # --- licensing ---
    Permission("license:manage", "Activate, view, and refresh licenses", "licensing"),
    # --- legal ---
    Permission("legal:manage", "Manage legal document definitions", "legal"),
]

# ---------------------------------------------------------------------------
# Convenience sets used by the migration seed
# ---------------------------------------------------------------------------

# All keys - admin gets every permission.
ALL_PERMISSION_KEYS: list[str] = [p.key for p in PERMISSIONS]

# Operator: read everything + write to the things an operator actually touches.
OPERATOR_PERMISSIONS: list[str] = [
    "devices:read",
    "devices:write",
    "switches:read",
    "switches:write",
    "scan:trigger",
    "tools:run",
    "alerts:read",
    "alerts:acknowledge",
    "alert_rules:read",
    "notifications:read",
    "schedules:read",
    "users:read",
    "roles:read",
    "audit:read",
    "ai:query",
]

# Viewer: read-only across all resources they should see.
VIEWER_PERMISSIONS: list[str] = [
    "devices:read",
    "switches:read",
    "alerts:read",
    "alert_rules:read",
    "notifications:read",
    "schedules:read",
    "users:read",
    "roles:read",
    "audit:read",
]
