"""add api_tokens table (service-account API tokens)

Creates the ``api_tokens`` table that backs the service-account token
feature. Each row represents one issued token. The plaintext token is
NEVER stored; only a bcrypt hash (``token_hash``) is persisted.

Schema:
  api_tokens
    id              INTEGER PK
    user_id         INTEGER FK -> users.id ON DELETE CASCADE
    name            VARCHAR(120) NOT NULL
    token_hash      VARCHAR(255) NOT NULL  -- bcrypt of the plaintext token
    token_prefix    VARCHAR(8)  NOT NULL   -- first 8 chars; for UI display
    scope           VARCHAR(500) NOT NULL  -- space-separated permission list
    expires_at      DATETIME nullable      -- NULL = never expires
    last_used_at    DATETIME nullable      -- stamped on each successful use
    created_at      DATETIME NOT NULL
    revoked_at      DATETIME nullable      -- NULL = still active

Indexes:
  ix_api_tokens_user_id      (user_id)          - list tokens by user
  ix_api_tokens_token_prefix (token_prefix)     - fast prefix lookup during auth

FK: ON DELETE CASCADE - when a user is deleted, their tokens are removed.
This is different from AuditLog (SET NULL) because tokens have no standalone
forensic value without the owning user; the AuditLog rows for token events
survive via actor_id = NULL.

Engine portability: plain table; batch_alter_table not needed (new table,
no existing table modifications). Both SQLite and Postgres render DATETIME
/ VARCHAR identically here.

Revision ID: 0026_api_tokens
Revises: 0025_target_all_and_welcome_seen
Create Date: 2026-05-28 04:00:00 UTC
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0026_api_tokens"
down_revision: Union[str, Sequence[str], None] = "0025_target_all_and_welcome_seen"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "api_tokens",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("token_hash", sa.String(255), nullable=False),
        sa.Column("token_prefix", sa.String(8), nullable=False),
        sa.Column("scope", sa.String(500), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.Column("last_used_at", sa.DateTime(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(),
            nullable=False,
            # CURRENT_TIMESTAMP is portable across Postgres + SQLite; the
            # SQLite-only datetime('now') was crashing Postgres at table create.
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.Column("revoked_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )

    # PK index is created implicitly by the PrimaryKeyConstraint above.
    # Add explicit indexes for the two common query patterns.
    op.create_index(
        "ix_api_tokens_user_id",
        "api_tokens",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        "ix_api_tokens_token_prefix",
        "api_tokens",
        ["token_prefix"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_api_tokens_token_prefix", table_name="api_tokens")
    op.drop_index("ix_api_tokens_user_id", table_name="api_tokens")
    op.drop_table("api_tokens")
