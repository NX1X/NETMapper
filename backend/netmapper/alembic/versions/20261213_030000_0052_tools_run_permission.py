"""Seed the tools:run permission for the admin and operator system roles.

Revision ID: 0052_tools_run_permission
Revises: 0051_auth_setup_code_sessions
Create Date: 2026-12-13

The network tools (``/tools/*``: ping, traceroute, DNS, port scan, MTU)
needed only a login before. They now require the new ``tools:run``
permission from ``permissions.py``.

Upgrade:
  - Adds a ``role_permissions`` row ``tools:run`` for the system roles
    ``admin`` and ``operator``, looked up by name. A role that already has
    the key is skipped, so the upgrade is safe to run twice.
  - Custom roles are not changed. An administrator grants ``tools:run`` to
    them in the role editor.

Downgrade deletes every ``tools:run`` row from ``role_permissions``,
including grants made later to custom roles, because the key is unknown
to the older code.

Plain SQL with bound parameters; portable across SQLite and Postgres.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0052_tools_run_permission"
down_revision = "0051_auth_setup_code_sessions"
branch_labels = None
depends_on = None

PERMISSION_KEY = "tools:run"
ROLE_NAMES = ("admin", "operator")


def upgrade() -> None:
    bind = op.get_bind()
    for role_name in ROLE_NAMES:
        # Two parameters with an explicit type. One parameter used both in
        # the select list and in the comparison makes Postgres (psycopg)
        # deduce two types for it ("inconsistent types deduced for
        # parameter $1") and the migration fails.
        bind.execute(
            sa.text(
                "INSERT INTO role_permissions (role_id, permission_key) "
                "SELECT r.id, CAST(:key AS VARCHAR(64)) FROM roles r "
                "WHERE r.name = :name AND NOT EXISTS ("
                "  SELECT 1 FROM role_permissions rp "
                "  WHERE rp.role_id = r.id AND rp.permission_key = :key_cmp"
                ")"
            ),
            {"key": PERMISSION_KEY, "key_cmp": PERMISSION_KEY, "name": role_name},
        )


def downgrade() -> None:
    op.get_bind().execute(
        sa.text("DELETE FROM role_permissions WHERE permission_key = :key"),
        {"key": PERMISSION_KEY},
    )
