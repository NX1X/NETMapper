"""create dhcp_sources table (DHCP plugin architecture)

Multi-provider DHCP integration: each row is one DHCP server NETMapper
should poll for leases. Mirrors the per-vendor scanner pattern from
``backend/scanners/scanner_factory.py``.

The legacy single-source env-var Kea config (DHCP_KEA_URL etc.) still
works alongside this for backward compat - the new endpoints write
rows here, the old env-var path remains for users who haven't migrated.

Schema:
  id              Integer PK
  name            String  not-null  (display label, e.g. "Production Kea")
  kind            String  not-null  ("kea" / "windows" / "dhcpd" / future)
  hostname        String  not-null  (server hostname or URL)
  port            Integer nullable  (provider-specific - Kea: 8000;
                                     Windows: 5985 for WinRM)
  username        String  nullable
  password_enc    Text    nullable  (Fernet-encrypted via EncryptedString)
  extra_json      Text    nullable  (provider-specific config blob, JSON)
  is_active       Boolean not-null  default true
  transport       String  nullable  (provider-specific - Windows: 'winrm'/'ssh')
  last_seen       DateTime nullable (last successful fetch_leases time)
  last_error      Text     nullable (last failure message, null on success)
  created_at      DateTime not-null
  updated_at      DateTime not-null

Engine portability: plain CREATE TABLE on SQLite and Postgres.

Revision ID: 0022_dhcp_sources
Revises: 0021_user_dashboard_layout
Create Date: 2026-05-27 03:00:00 UTC
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0022_dhcp_sources"
down_revision: Union[str, Sequence[str], None] = "0021_user_dashboard_layout"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "dhcp_sources",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("hostname", sa.String(), nullable=False),
        sa.Column("port", sa.Integer(), nullable=True),
        sa.Column("username", sa.String(), nullable=True),
        sa.Column("password_enc", sa.Text(), nullable=True),
        sa.Column("extra_json", sa.Text(), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default="1"),
        sa.Column("transport", sa.String(), nullable=True),
        sa.Column("last_seen", sa.DateTime(), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_dhcp_sources_id"), "dhcp_sources", ["id"], unique=False)
    op.create_index(
        op.f("ix_dhcp_sources_kind"), "dhcp_sources", ["kind"], unique=False
    )
    op.create_index(
        op.f("ix_dhcp_sources_is_active"),
        "dhcp_sources",
        ["is_active"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_dhcp_sources_is_active"), table_name="dhcp_sources")
    op.drop_index(op.f("ix_dhcp_sources_kind"), table_name="dhcp_sources")
    op.drop_index(op.f("ix_dhcp_sources_id"), table_name="dhcp_sources")
    op.drop_table("dhcp_sources")
