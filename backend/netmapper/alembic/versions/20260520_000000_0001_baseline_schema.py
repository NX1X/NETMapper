"""baseline schema

Represents the initial schema produced by ``database.Base.metadata``:
``users``, ``switches``, ``devices``, ``neighbors``,
``notification_channels``, ``alert_rules``, ``alerts``. Foreign keys:
devices.switch_id -> switches.id, neighbors.switch_id -> switches.id,
alerts.alert_rule_id -> alert_rules.id, alerts.device_id -> devices.id.

The DDL here is engine-portable - no Postgres-only features (RANGE
partitioning, hypertables, etc.). The Postgres-only ``device_observation``
partitioning branch lives in migration 0003.

``Switch.password`` is stored via the ``EncryptedString`` TypeDecorator
whose underlying SQL type is ``Text``; here we render it as plain Text so
the migration runs identically on SQLite and Postgres - encryption happens
in the Python ORM layer, not the column type.

Revision ID: 0001_baseline_schema
Revises:
Create Date: 2026-05-20
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0001_baseline_schema"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create the baseline tables, in FK-dependency order."""

    # users -----------------------------------------------------------------
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("username", sa.String(), nullable=False, unique=True),
        sa.Column("hashed_password", sa.String(), nullable=False),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "role",
            sa.String(),
            nullable=False,
            server_default="admin",
        ),
        sa.Column(
            "is_superuser",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_users_id", "users", ["id"])
    op.create_index("ix_users_username", "users", ["username"], unique=True)

    # switches --------------------------------------------------------------
    op.create_table(
        "switches",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("ip_address", sa.String(), nullable=False, unique=True),
        sa.Column("username", sa.String(), nullable=False),
        # Stored as Fernet ciphertext (see database.EncryptedString); Text is
        # the underlying SQL type on every dialect we target.
        sa.Column("password", sa.Text(), nullable=False),
        sa.Column("port", sa.Integer(), nullable=True, server_default="22"),
        sa.Column(
            "device_type",
            sa.String(),
            nullable=True,
            server_default="hp_comware",
        ),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=True,
            server_default=sa.text("true"),
        ),
        sa.Column("last_scan", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("hostname", sa.String(), nullable=True),
        sa.Column("model", sa.String(), nullable=True),
        sa.Column("version", sa.String(), nullable=True),
    )
    op.create_index("ix_switches_id", "switches", ["id"])

    # devices ---------------------------------------------------------------
    op.create_table(
        "devices",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("mac_address", sa.String(), nullable=False, unique=True),
        sa.Column("ip_address", sa.String(), nullable=True),
        sa.Column("vendor", sa.String(), nullable=True),
        sa.Column("hostname", sa.String(), nullable=True),
        sa.Column("device_type", sa.String(), nullable=True),
        sa.Column("os_type", sa.String(), nullable=True),
        sa.Column("os_version", sa.String(), nullable=True),
        sa.Column("model", sa.String(), nullable=True),
        sa.Column("port", sa.String(), nullable=True),
        sa.Column("vlan", sa.String(), nullable=True),
        sa.Column("first_seen", sa.DateTime(), nullable=True),
        sa.Column("last_seen", sa.DateTime(), nullable=True),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=True,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "switch_id",
            sa.Integer(),
            sa.ForeignKey("switches.id"),
            nullable=True,
        ),
        sa.Column("port_status", sa.String(), nullable=True),
        sa.Column("port_speed", sa.String(), nullable=True),
        sa.Column("port_duplex", sa.String(), nullable=True),
        sa.Column("interface_description", sa.String(), nullable=True),
    )
    op.create_index("ix_devices_id", "devices", ["id"])
    op.create_index("ix_devices_mac_address", "devices", ["mac_address"], unique=True)
    op.create_index("ix_devices_ip_address", "devices", ["ip_address"])
    op.create_index("ix_devices_vendor", "devices", ["vendor"])
    op.create_index("ix_devices_hostname", "devices", ["hostname"])

    # neighbors -------------------------------------------------------------
    op.create_table(
        "neighbors",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column(
            "switch_id",
            sa.Integer(),
            sa.ForeignKey("switches.id"),
            nullable=False,
        ),
        sa.Column("local_port", sa.String(), nullable=False),
        sa.Column("neighbor_device", sa.String(), nullable=True),
        sa.Column("neighbor_port", sa.String(), nullable=True),
        sa.Column("neighbor_platform", sa.String(), nullable=True),
        sa.Column("neighbor_ip", sa.String(), nullable=True),
        sa.Column("neighbor_capabilities", sa.String(), nullable=True),
        sa.Column("discovered_at", sa.DateTime(), nullable=True),
        sa.Column("last_seen", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_neighbors_id", "neighbors", ["id"])

    # notification_channels -------------------------------------------------
    op.create_table(
        "notification_channels",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("type", sa.String(), nullable=False),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column("config", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_notification_channels_id", "notification_channels", ["id"])
    op.create_index("ix_notification_channels_type", "notification_channels", ["type"])

    # alert_rules -----------------------------------------------------------
    op.create_table(
        "alert_rules",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("alert_type", sa.String(), nullable=False),
        sa.Column(
            "severity",
            sa.String(),
            nullable=False,
            server_default="info",
        ),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column("notification_channel_ids", sa.JSON(), nullable=False),
        sa.Column("conditions", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_alert_rules_id", "alert_rules", ["id"])
    op.create_index("ix_alert_rules_alert_type", "alert_rules", ["alert_type"])

    # alerts ----------------------------------------------------------------
    op.create_table(
        "alerts",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column(
            "alert_rule_id",
            sa.Integer(),
            sa.ForeignKey("alert_rules.id"),
            nullable=True,
        ),
        sa.Column(
            "device_id",
            sa.Integer(),
            sa.ForeignKey("devices.id"),
            nullable=True,
        ),
        sa.Column("alert_type", sa.String(), nullable=False),
        sa.Column(
            "severity",
            sa.String(),
            nullable=False,
            server_default="info",
        ),
        sa.Column("title", sa.String(), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("context", sa.JSON(), nullable=True),
        sa.Column(
            "is_acknowledged",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("acknowledged_at", sa.DateTime(), nullable=True),
        sa.Column("acknowledged_by", sa.String(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_alerts_id", "alerts", ["id"])
    op.create_index("ix_alerts_alert_rule_id", "alerts", ["alert_rule_id"])
    op.create_index("ix_alerts_device_id", "alerts", ["device_id"])
    op.create_index("ix_alerts_alert_type", "alerts", ["alert_type"])
    op.create_index("ix_alerts_severity", "alerts", ["severity"])
    op.create_index("ix_alerts_is_acknowledged", "alerts", ["is_acknowledged"])
    op.create_index("ix_alerts_created_at", "alerts", ["created_at"])


def downgrade() -> None:
    """Drop the baseline tables, in reverse FK order."""
    op.drop_index("ix_alerts_created_at", table_name="alerts")
    op.drop_index("ix_alerts_is_acknowledged", table_name="alerts")
    op.drop_index("ix_alerts_severity", table_name="alerts")
    op.drop_index("ix_alerts_alert_type", table_name="alerts")
    op.drop_index("ix_alerts_device_id", table_name="alerts")
    op.drop_index("ix_alerts_alert_rule_id", table_name="alerts")
    op.drop_index("ix_alerts_id", table_name="alerts")
    op.drop_table("alerts")

    op.drop_index("ix_alert_rules_alert_type", table_name="alert_rules")
    op.drop_index("ix_alert_rules_id", table_name="alert_rules")
    op.drop_table("alert_rules")

    op.drop_index("ix_notification_channels_type", table_name="notification_channels")
    op.drop_index("ix_notification_channels_id", table_name="notification_channels")
    op.drop_table("notification_channels")

    op.drop_index("ix_neighbors_id", table_name="neighbors")
    op.drop_table("neighbors")

    op.drop_index("ix_devices_hostname", table_name="devices")
    op.drop_index("ix_devices_vendor", table_name="devices")
    op.drop_index("ix_devices_ip_address", table_name="devices")
    op.drop_index("ix_devices_mac_address", table_name="devices")
    op.drop_index("ix_devices_id", table_name="devices")
    op.drop_table("devices")

    op.drop_index("ix_switches_id", table_name="switches")
    op.drop_table("switches")

    op.drop_index("ix_users_username", table_name="users")
    op.drop_index("ix_users_id", table_name="users")
    op.drop_table("users")
