"""vlan_arp_source_priority table for per-VLAN ARP source authority.

Schema changes
--------------

vlan_arp_source_priority (CREATE TABLE - new):
    id           Integer PRIMARY KEY
    vlan_id      Integer NOT NULL
    source_kind  VARCHAR(32) NOT NULL  -- e.g. 'switch:core01', 'firewall:fw01'
    priority     Integer NOT NULL       -- lower number wins
    created_at   DateTime NOT NULL DEFAULT CURRENT_TIMESTAMP
    updated_at   DateTime NOT NULL DEFAULT CURRENT_TIMESTAMP

Indexes:
    ix_vlan_arp_source_priority_id              (id)
    ix_vlan_arp_source_priority_vlan_id         (vlan_id)
    uq_vlan_arp_source_priority_vlan_source     (vlan_id, source_kind, unique)

Revision ID: 0033_vlan_arp_priority
Revises: 0032_user_view_preferences
Create Date: 2026-06-06
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision = "0033_vlan_arp_priority"
down_revision = "0032_user_view_preferences"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "vlan_arp_source_priority",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("vlan_id", sa.Integer(), nullable=False),
        sa.Column("source_kind", sa.String(length=32), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False),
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
    op.create_index(
        "ix_vlan_arp_source_priority_id",
        "vlan_arp_source_priority",
        ["id"],
    )
    op.create_index(
        "ix_vlan_arp_source_priority_vlan_id",
        "vlan_arp_source_priority",
        ["vlan_id"],
    )
    op.create_index(
        "uq_vlan_arp_source_priority_vlan_source",
        "vlan_arp_source_priority",
        ["vlan_id", "source_kind"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index(
        "uq_vlan_arp_source_priority_vlan_source",
        table_name="vlan_arp_source_priority",
    )
    op.drop_index(
        "ix_vlan_arp_source_priority_vlan_id",
        table_name="vlan_arp_source_priority",
    )
    op.drop_index(
        "ix_vlan_arp_source_priority_id",
        table_name="vlan_arp_source_priority",
    )
    op.drop_table("vlan_arp_source_priority")
