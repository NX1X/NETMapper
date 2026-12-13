"""pinned_at column on ai_conversations.

Revision ID: 0042_ai_conversation_pinned_at
Revises: 0041_switch_creds_rotated_at
Create Date: 2026-06-17

Adds a nullable DateTime column ``pinned_at`` to ``ai_conversations``.
NULL = not pinned. Set to utcnow() when the operator pins the conversation;
cleared to NULL on unpin. The list endpoint sorts pinned (desc) before
unpinned (desc by updated_at).

Uses batch_alter_table for SQLite compatibility (tests) + Postgres (prod).

Downgrade: drops the column.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0042_ai_conversation_pinned_at"
down_revision = "0041_switch_creds_rotated_at"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("ai_conversations") as batch_op:
        batch_op.add_column(sa.Column("pinned_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("ai_conversations") as batch_op:
        batch_op.drop_column("pinned_at")
