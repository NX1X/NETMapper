"""create user_ai_configs table (MCP/AI credential store)

Creates the ``user_ai_configs`` table for per-user AI provider credential
storage.  v0.1 scope: encrypted-at-rest credential store only; no AI calls
happen yet.

Schema:
  id          Integer PK
  user_id     Integer not-null FK -> users.id ON DELETE CASCADE  (indexed)
  provider    String  not-null  ("openai"|"anthropic"|"openrouter"|"local")
  api_key     Text    not-null  (Fernet-encrypted at rest via EncryptedString)
  model       String  nullable
  base_url    String  nullable
  scope       String  not-null  default 'read-only'
  is_active   Boolean not-null  default true
  created_at  DateTime not-null
  updated_at  DateTime not-null

Indexes / constraints:
  uq_user_ai_config_user_provider UNIQUE (user_id, provider)
    - each user has at most one config per AI provider.

Downgrade: drops the table and all indexes/constraints.

Engine portability: plain CREATE TABLE on SQLite and Postgres.

Revision ID: 0019_user_ai_config
Revises: 0018_dhcp_leases
Create Date: 2026-05-26 02:00:00 UTC
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0019_user_ai_config"
down_revision: Union[str, Sequence[str], None] = "0018_dhcp_leases"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "user_ai_configs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("provider", sa.String(), nullable=False),
        sa.Column("api_key", sa.Text(), nullable=False),
        sa.Column("model", sa.String(), nullable=True),
        sa.Column("base_url", sa.String(), nullable=True),
        sa.Column("scope", sa.String(), nullable=False, server_default="read-only"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_user_ai_configs_id"), "user_ai_configs", ["id"], unique=False
    )
    op.create_index(
        op.f("ix_user_ai_configs_user_id"),
        "user_ai_configs",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        "uq_user_ai_config_user_provider",
        "user_ai_configs",
        ["user_id", "provider"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index("uq_user_ai_config_user_provider", table_name="user_ai_configs")
    op.drop_index(op.f("ix_user_ai_configs_user_id"), table_name="user_ai_configs")
    op.drop_index(op.f("ix_user_ai_configs_id"), table_name="user_ai_configs")
    op.drop_table("user_ai_configs")
