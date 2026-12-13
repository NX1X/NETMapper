"""Add password_recovery_tokens table for self-service password reset.

Revision ID: 0039_password_recovery_tokens
Revises: 0038_switch_ports
Create Date: 2026-06-12

The raw reset token is never stored. Only the SHA-256 hex digest lands in
``token_hash`` so a DB dump cannot be used to hijack accounts. Tokens expire
after 30 minutes (enforced at application layer). The table is cleaned up
automatically when the owning user is deleted (ON DELETE CASCADE).

Downgrade: drops the table and both indexes.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0039_password_recovery_tokens"
down_revision = "0038_switch_ports"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "password_recovery_tokens",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("token_hash", sa.String(length=128), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(), nullable=False, server_default=sa.text("now()")
        ),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.Column("used_at", sa.DateTime(), nullable=True),
        sa.Column("requested_from_ip", sa.String(length=45), nullable=True),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash"),
    )
    op.create_index(
        "ix_password_recovery_tokens_user_id",
        "password_recovery_tokens",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        "ix_password_recovery_tokens_expires_at",
        "password_recovery_tokens",
        ["expires_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_password_recovery_tokens_expires_at",
        table_name="password_recovery_tokens",
    )
    op.drop_index(
        "ix_password_recovery_tokens_user_id",
        table_name="password_recovery_tokens",
    )
    op.drop_table("password_recovery_tokens")
