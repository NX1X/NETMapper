"""add TOTP 2FA columns to users + user_totp_attempts table

Adds TOTP two-factor authentication support to the users table and
creates the user_totp_attempts table for rate-limiting TOTP login attempts.

Schema changes:

  users (ADD columns):
    totp_secret_encrypted  Text nullable  -- Fernet-encrypted base32 TOTP secret
    totp_enabled           Boolean not-null default false
    totp_verified_at       DateTime nullable  -- stamped on first successful challenge
    backup_codes_json      Text nullable  -- JSON list of bcrypt-hashed backup codes

  user_totp_attempts (NEW table):
    id             Integer PK
    user_id        Integer FK -> users.id ON DELETE CASCADE
    success        Boolean not-null
    created_at     DateTime not-null default utcnow
    Index on id (auto via PK)
    Index on user_id
    Composite index on (user_id, created_at) for the 5-per-5min rate-limit query

Engine portability: all DDL renders identically on SQLite and Postgres.
The totp_secret_encrypted column is plain Text in the DB (the EncryptedString
TypeDecorator is a Python-layer concern, not a DB-layer column type).

Revision ID: 0024_user_totp
Revises: 0023_ai_conversations
Create Date: 2026-05-28 02:00:00 UTC
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0024_user_totp"
down_revision: Union[str, Sequence[str], None] = "0023_ai_conversations"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # --- ADD columns to users ---
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(
            sa.Column("totp_secret_encrypted", sa.Text(), nullable=True)
        )
        batch_op.add_column(
            sa.Column(
                "totp_enabled",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("false"),
            )
        )
        batch_op.add_column(sa.Column("totp_verified_at", sa.DateTime(), nullable=True))
        batch_op.add_column(sa.Column("backup_codes_json", sa.Text(), nullable=True))

    # --- CREATE user_totp_attempts ---
    op.create_table(
        "user_totp_attempts",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("success", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_user_totp_attempts_id"),
        "user_totp_attempts",
        ["id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_user_totp_attempts_user_id"),
        "user_totp_attempts",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_user_totp_attempts_created_at"),
        "user_totp_attempts",
        ["created_at"],
        unique=False,
    )
    op.create_index(
        "ix_user_totp_attempts_user_created",
        "user_totp_attempts",
        ["user_id", "created_at"],
        unique=False,
    )


def downgrade() -> None:
    # --- DROP user_totp_attempts ---
    op.drop_index("ix_user_totp_attempts_user_created", table_name="user_totp_attempts")
    op.drop_index(
        op.f("ix_user_totp_attempts_created_at"), table_name="user_totp_attempts"
    )
    op.drop_index(
        op.f("ix_user_totp_attempts_user_id"), table_name="user_totp_attempts"
    )
    op.drop_index(op.f("ix_user_totp_attempts_id"), table_name="user_totp_attempts")
    op.drop_table("user_totp_attempts")

    # --- REMOVE columns from users ---
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("backup_codes_json")
        batch_op.drop_column("totp_verified_at")
        batch_op.drop_column("totp_enabled")
        batch_op.drop_column("totp_secret_encrypted")
