"""create dhcp_leases table (Kea DHCP integration)

Creates the ``dhcp_leases`` table which stores a point-in-time snapshot of
DHCPv4 leases fetched from the Kea Control Agent.

Schema:
  id              Integer PK
  ip_address      String  not-null  (indexed; composite index with source)
  mac_address     String  not-null  (indexed; composite index with source)
  hostname        String  nullable
  subnet_id       Integer nullable
  client_id       String  nullable
  valid_lifetime  Integer nullable
  expires_at      DateTime nullable
  state           String  not-null  default 'active'
    (one of: active / declined / expired / reserved)
  source          String  not-null  default 'kea'
  fetched_at      DateTime not-null

Composite indexes:
  ix_dhcp_leases_ip_source  (ip_address, source)
  ix_dhcp_leases_mac_source (mac_address, source)

Downgrade: drops the table and all indexes.

Engine portability: plain CREATE TABLE, no dialect-specific features.

Revision ID: 0018_dhcp_leases
Revises: 0017_log_settings
Create Date: 2026-05-26 01:00:00 UTC
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0018_dhcp_leases"
down_revision: Union[str, Sequence[str], None] = "0017_log_settings"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "dhcp_leases",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("ip_address", sa.String(), nullable=False),
        sa.Column("mac_address", sa.String(), nullable=False),
        sa.Column("hostname", sa.String(), nullable=True),
        sa.Column("subnet_id", sa.Integer(), nullable=True),
        sa.Column("client_id", sa.String(), nullable=True),
        sa.Column("valid_lifetime", sa.Integer(), nullable=True),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.Column("state", sa.String(), nullable=False, server_default="active"),
        sa.Column("source", sa.String(), nullable=False, server_default="kea"),
        sa.Column("fetched_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_dhcp_leases_id"), "dhcp_leases", ["id"], unique=False)
    op.create_index(
        op.f("ix_dhcp_leases_ip_address"), "dhcp_leases", ["ip_address"], unique=False
    )
    op.create_index(
        op.f("ix_dhcp_leases_mac_address"),
        "dhcp_leases",
        ["mac_address"],
        unique=False,
    )
    op.create_index(
        "ix_dhcp_leases_ip_source",
        "dhcp_leases",
        ["ip_address", "source"],
        unique=False,
    )
    op.create_index(
        "ix_dhcp_leases_mac_source",
        "dhcp_leases",
        ["mac_address", "source"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_dhcp_leases_mac_source", table_name="dhcp_leases")
    op.drop_index("ix_dhcp_leases_ip_source", table_name="dhcp_leases")
    op.drop_index(op.f("ix_dhcp_leases_mac_address"), table_name="dhcp_leases")
    op.drop_index(op.f("ix_dhcp_leases_ip_address"), table_name="dhcp_leases")
    op.drop_index(op.f("ix_dhcp_leases_id"), table_name="dhcp_leases")
    op.drop_table("dhcp_leases")
