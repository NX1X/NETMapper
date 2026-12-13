"""Org management extensions (password policy, session config,
admin IP allowlist, subnet lists, notification rate cap, compliance mode,
email signature, org webhook secret with rotation, maintenance windows).

Revision ID: 0036_org_management
Revises: 0035_organization_settings
Create Date: 2026-06-11
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0036_org_management"
down_revision = "0035_organization_settings"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ------------------------------------------------------------------
    # Extend organization_settings with operational management columns.
    # All columns are nullable so existing rows are not affected.
    # ------------------------------------------------------------------
    with op.batch_alter_table("organization_settings") as batch_op:
        # Password policy
        batch_op.add_column(
            sa.Column(
                "password_min_length", sa.Integer(), nullable=True, server_default="12"
            )
        )
        batch_op.add_column(
            sa.Column(
                "password_require_uppercase",
                sa.Boolean(),
                nullable=True,
                server_default="true",
            )
        )
        batch_op.add_column(
            sa.Column(
                "password_require_lowercase",
                sa.Boolean(),
                nullable=True,
                server_default="true",
            )
        )
        batch_op.add_column(
            sa.Column(
                "password_require_digit",
                sa.Boolean(),
                nullable=True,
                server_default="true",
            )
        )
        batch_op.add_column(
            sa.Column(
                "password_require_symbol",
                sa.Boolean(),
                nullable=True,
                server_default="false",
            )
        )
        batch_op.add_column(
            sa.Column(
                "password_max_age_days", sa.Integer(), nullable=True, server_default="0"
            )
        )
        batch_op.add_column(
            sa.Column(
                "password_history_count",
                sa.Integer(),
                nullable=True,
                server_default="0",
            )
        )
        # Session timeouts
        batch_op.add_column(
            sa.Column(
                "session_idle_timeout_minutes",
                sa.Integer(),
                nullable=True,
                server_default="60",
            )
        )
        batch_op.add_column(
            sa.Column(
                "session_absolute_timeout_minutes",
                sa.Integer(),
                nullable=True,
                server_default="480",
            )
        )
        # Admin IP allowlist (JSON array of CIDR strings)
        batch_op.add_column(sa.Column("admin_ip_allowlist", sa.Text(), nullable=True))
        # Device / discovery subnet lists
        batch_op.add_column(sa.Column("default_device_tags", sa.Text(), nullable=True))
        batch_op.add_column(
            sa.Column("discovery_subnet_allowlist", sa.Text(), nullable=True)
        )
        batch_op.add_column(
            sa.Column("discovery_subnet_blocklist", sa.Text(), nullable=True)
        )
        # Notification rate cap (0 = unlimited)
        batch_op.add_column(
            sa.Column(
                "notifications_per_hour_cap",
                sa.Integer(),
                nullable=True,
                server_default="0",
            )
        )
        # Compliance mode
        batch_op.add_column(
            sa.Column(
                "compliance_mode", sa.String(16), nullable=True, server_default="'none'"
            )
        )
        # Email signature
        batch_op.add_column(
            sa.Column("outbound_email_signature_md", sa.Text(), nullable=True)
        )
        # Org webhook secret (stored as Text; Fernet encryption is applied by the ORM layer)
        batch_op.add_column(sa.Column("org_webhook_secret", sa.Text(), nullable=True))
        batch_op.add_column(
            sa.Column("org_webhook_secret_prev", sa.Text(), nullable=True)
        )
        batch_op.add_column(
            sa.Column("org_webhook_secret_rotated_at", sa.DateTime(), nullable=True)
        )

    # ------------------------------------------------------------------
    # Extend devices table: org-assigned tags column.
    # ------------------------------------------------------------------
    with op.batch_alter_table("devices") as batch_op:
        batch_op.add_column(sa.Column("tags_json", sa.Text(), nullable=True))

    # ------------------------------------------------------------------
    # New table: organization_maintenance_window
    # ------------------------------------------------------------------
    op.create_table(
        "organization_maintenance_window",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("starts_at", sa.DateTime(), nullable=False),
        sa.Column("ends_at", sa.DateTime(), nullable=False),
        sa.Column("recurrence", sa.String(32), nullable=False, server_default="none"),
        sa.Column(
            "suppress_alerts", sa.Boolean(), nullable=False, server_default="true"
        ),
        sa.Column(
            "suppress_anomaly_scoring",
            sa.Boolean(),
            nullable=False,
            server_default="false",
        ),
        sa.Column(
            "suppress_telemetry_ping",
            sa.Boolean(),
            nullable=False,
            server_default="false",
        ),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("created_by_user_id", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            ondelete="SET NULL",
        ),
    )


def downgrade() -> None:
    op.drop_table("organization_maintenance_window")
    with op.batch_alter_table("devices") as batch_op:
        batch_op.drop_column("tags_json")
    with op.batch_alter_table("organization_settings") as batch_op:
        for col in (
            "password_min_length",
            "password_require_uppercase",
            "password_require_lowercase",
            "password_require_digit",
            "password_require_symbol",
            "password_max_age_days",
            "password_history_count",
            "session_idle_timeout_minutes",
            "session_absolute_timeout_minutes",
            "admin_ip_allowlist",
            "default_device_tags",
            "discovery_subnet_allowlist",
            "discovery_subnet_blocklist",
            "notifications_per_hour_cap",
            "compliance_mode",
            "outbound_email_signature_md",
            "org_webhook_secret",
            "org_webhook_secret_prev",
            "org_webhook_secret_rotated_at",
        ):
            batch_op.drop_column(col)
