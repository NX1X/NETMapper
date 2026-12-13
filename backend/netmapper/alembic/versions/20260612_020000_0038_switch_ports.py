"""switch_ports table for SNMP IF-MIB per-port cache.

Revision ID: 0038_switch_ports
Revises: 0037_org_compliance_fields
Create Date: 2026-06-12

One row per (switch_id, if_index). Populated by the SNMP scanner after each
scan; served by GET /switches/{id}/ports. Deleted + reinserted on each scan
so the table always reflects the most recent IF-MIB snapshot.

Downgrade: drops the table entirely.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0038_switch_ports"
down_revision = "0037_org_compliance_fields"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "switch_ports",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("switch_id", sa.Integer(), nullable=False),
        sa.Column("if_index", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=256), nullable=False),
        sa.Column(
            "admin_status",
            sa.String(length=16),
            nullable=False,
            server_default="unknown",
        ),
        sa.Column(
            "oper_status",
            sa.String(length=32),
            nullable=False,
            server_default="unknown",
        ),
        sa.Column("speed_mbps", sa.Integer(), nullable=True),
        sa.Column("duplex", sa.String(length=8), nullable=True),
        sa.Column("mac", sa.String(length=17), nullable=True),
        sa.Column("alias", sa.String(length=256), nullable=True),
        sa.Column("in_octets", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("out_octets", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("in_errors", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("out_errors", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("scanned_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["switch_id"],
            ["switches.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_switch_ports_switch_id",
        "switch_ports",
        ["switch_id"],
        unique=False,
    )
    op.create_index(
        "ix_switch_ports_switch_ifindex",
        "switch_ports",
        ["switch_id", "if_index"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index("ix_switch_ports_switch_ifindex", table_name="switch_ports")
    op.drop_index("ix_switch_ports_switch_id", table_name="switch_ports")
    op.drop_table("switch_ports")
