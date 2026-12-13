"""Advanced RBAC - custom roles + permission matrix.

Schema changes
--------------

roles (CREATE TABLE - new):
    id          Integer PRIMARY KEY
    name        VARCHAR(64) NOT NULL UNIQUE
    description TEXT NULL
    is_system   Boolean NOT NULL DEFAULT false
    created_at  DateTime NOT NULL DEFAULT CURRENT_TIMESTAMP
    updated_at  DateTime NOT NULL DEFAULT CURRENT_TIMESTAMP

Indexes:
    ix_roles_id     (id)
    ix_roles_name   (name, unique)

role_permissions (CREATE TABLE - new):
    id              Integer PRIMARY KEY
    role_id         Integer NOT NULL FK -> roles.id ON DELETE CASCADE
    permission_key  VARCHAR(64) NOT NULL
    UNIQUE (role_id, permission_key)

Indexes:
    ix_role_permissions_id              (id)
    ix_role_permissions_role_id         (role_id)
    ix_role_permissions_permission_key  (permission_key)
    ix_role_permissions_role_perm       (role_id, permission_key, unique)

users (ALTER TABLE):
    role_id  Integer NULL FK -> roles.id ON DELETE SET NULL

Seed data:
    - Insert admin / operator / viewer rows into roles (is_system=True).
    - Populate role_permissions for all three system roles.
    - Backfill users.role_id from users.role string match.

Note: users.role (string) is deliberately NOT dropped.  It remains as the
legacy column for the JWT issuer and all existing code that reads user.role
as a string.  New code uses user.role_obj.

Revision ID: 0031_advanced_rbac
Revises: 0030_anomaly_results
Create Date: 2026-06-06

Design notes
------------
- Seed data written with op.bulk_insert to stay portable (SQLite + Postgres).
- permission_key is a plain string; no separate permissions table is needed
  because the catalog lives in permissions.py (code) not the DB.
- The migration is fully reversible: downgrade drops role_permissions, roles,
  and the role_id column from users.
- is_system flag prevents accidental deletion via the API guard in main.py.
"""

from __future__ import annotations

from datetime import datetime

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision = "0031_advanced_rbac"
down_revision = "0030_anomaly_results"
branch_labels = None
depends_on = None

# ---------------------------------------------------------------------------
# Seed data constants - keep in sync with permissions.OPERATOR_PERMISSIONS
# and permissions.VIEWER_PERMISSIONS.  Duplicated here so the migration is
# self-contained and does not import the application module at migration time.
# ---------------------------------------------------------------------------

_ALL_PERMISSIONS = [
    "devices:read",
    "devices:write",
    "switches:read",
    "switches:write",
    "scan:trigger",
    "alerts:read",
    "alerts:write",
    "alerts:acknowledge",
    "alert_rules:read",
    "alert_rules:write",
    "notifications:read",
    "notifications:manage",
    "users:read",
    "users:manage",
    "roles:read",
    "roles:manage",
    "schedules:read",
    "schedules:manage",
    "audit:read",
    "audit:prune",
    "system:settings",
    "ai:query",
    "license:manage",
    "legal:manage",
]

_OPERATOR_PERMISSIONS = [
    "devices:read",
    "devices:write",
    "switches:read",
    "switches:write",
    "scan:trigger",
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

_VIEWER_PERMISSIONS = [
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

_NOW = "2026-06-06 01:00:00"


def upgrade() -> None:
    # ------------------------------------------------------------------
    # 1. Create roles table
    # ------------------------------------------------------------------
    op.create_table(
        "roles",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=64), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "is_system",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_roles_id", "roles", ["id"])
    op.create_index("ix_roles_name", "roles", ["name"], unique=True)

    # ------------------------------------------------------------------
    # 2. Create role_permissions table
    # ------------------------------------------------------------------
    op.create_table(
        "role_permissions",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("role_id", sa.Integer(), nullable=False),
        sa.Column("permission_key", sa.String(length=64), nullable=False),
        sa.ForeignKeyConstraint(["role_id"], ["roles.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_role_permissions_id", "role_permissions", ["id"])
    op.create_index("ix_role_permissions_role_id", "role_permissions", ["role_id"])
    op.create_index(
        "ix_role_permissions_permission_key",
        "role_permissions",
        ["permission_key"],
    )
    op.create_index(
        "ix_role_permissions_role_perm",
        "role_permissions",
        ["role_id", "permission_key"],
        unique=True,
    )

    # ------------------------------------------------------------------
    # 3. Add role_id FK column to users
    # SQLite does not support ADD COLUMN with inline FK constraints via
    # ALTER TABLE. We add the column first (no inline FK), then rely on
    # the ORM-level relationship and the application-level ON DELETE SET
    # NULL behaviour. Postgres (the prod engine) gets the FK enforced via
    # Alembic's standard DDL path because the dialect check below gates it.
    # ------------------------------------------------------------------
    bind = op.get_bind()
    dialect_name = bind.dialect.name

    if dialect_name == "sqlite":
        op.add_column(
            "users",
            sa.Column("role_id", sa.Integer(), nullable=True),
        )
    else:
        op.add_column(
            "users",
            sa.Column(
                "role_id",
                sa.Integer(),
                sa.ForeignKey("roles.id", ondelete="SET NULL"),
                nullable=True,
            ),
        )
    op.create_index("ix_users_role_id", "users", ["role_id"])

    # ------------------------------------------------------------------
    # 4. Seed the three system roles
    # ------------------------------------------------------------------
    roles_table = sa.table(
        "roles",
        sa.column("id", sa.Integer),
        sa.column("name", sa.String),
        sa.column("description", sa.Text),
        sa.column("is_system", sa.Boolean),
        sa.column("created_at", sa.DateTime),
        sa.column("updated_at", sa.DateTime),
    )
    op.bulk_insert(
        roles_table,
        [
            {
                "id": 1,
                "name": "admin",
                "description": "Full access to all resources and settings.",
                "is_system": True,
                "created_at": datetime(2026, 6, 6, 1, 0, 0),
                "updated_at": datetime(2026, 6, 6, 1, 0, 0),
            },
            {
                "id": 2,
                "name": "operator",
                "description": "Read access plus scan, device, and switch write.",
                "is_system": True,
                "created_at": datetime(2026, 6, 6, 1, 0, 0),
                "updated_at": datetime(2026, 6, 6, 1, 0, 0),
            },
            {
                "id": 3,
                "name": "viewer",
                "description": "Read-only access to all visible resources.",
                "is_system": True,
                "created_at": datetime(2026, 6, 6, 1, 0, 0),
                "updated_at": datetime(2026, 6, 6, 1, 0, 0),
            },
        ],
    )

    # ------------------------------------------------------------------
    # 5. Seed role_permissions
    # ------------------------------------------------------------------
    rp_table = sa.table(
        "role_permissions",
        sa.column("role_id", sa.Integer),
        sa.column("permission_key", sa.String),
    )

    rp_rows: list[dict] = []
    for perm in _ALL_PERMISSIONS:
        rp_rows.append({"role_id": 1, "permission_key": perm})
    for perm in _OPERATOR_PERMISSIONS:
        rp_rows.append({"role_id": 2, "permission_key": perm})
    for perm in _VIEWER_PERMISSIONS:
        rp_rows.append({"role_id": 3, "permission_key": perm})

    op.bulk_insert(rp_table, rp_rows)

    # ------------------------------------------------------------------
    # 6. Backfill users.role_id from users.role string
    #    Uses UPDATE ... WHERE role = <name> to match each seeded row.
    #    bind was resolved in step 3 above.
    # ------------------------------------------------------------------
    for role_name, role_id in [("admin", 1), ("operator", 2), ("viewer", 3)]:
        bind.execute(
            sa.text("UPDATE users SET role_id = :rid WHERE role = :rname"),
            {"rid": role_id, "rname": role_name},
        )


def downgrade() -> None:
    op.drop_index("ix_users_role_id", table_name="users")
    op.drop_column("users", "role_id")
    op.drop_index("ix_role_permissions_role_perm", table_name="role_permissions")
    op.drop_index("ix_role_permissions_permission_key", table_name="role_permissions")
    op.drop_index("ix_role_permissions_role_id", table_name="role_permissions")
    op.drop_index("ix_role_permissions_id", table_name="role_permissions")
    op.drop_table("role_permissions")
    op.drop_index("ix_roles_name", table_name="roles")
    op.drop_index("ix_roles_id", table_name="roles")
    op.drop_table("roles")
