"""create ai_conversations and ai_messages tables

Per-user AI chat conversation persistence. Enables the AI Chat UI page
to store conversation threads and message history.

Schema:
  ai_conversations:
    id             Integer PK
    user_id        Integer FK -> users.id ON DELETE CASCADE
    title          String(200) nullable  (auto-derived from first user message)
    provider       String(32) not-null   (AI provider used for this conversation)
    model          String(128) nullable  (model override; mirrors UserAIConfig)
    created_at     DateTime not-null
    updated_at     DateTime not-null
    Index on (user_id, updated_at)

  ai_messages:
    id                Integer PK
    conversation_id   Integer FK -> ai_conversations.id ON DELETE CASCADE
    role              String(16) not-null  ("user" | "assistant" | "tool")
    content           Text not-null
    tool_calls_json   Text nullable  (JSON-encoded [{name,args,result_summary}])
    created_at        DateTime not-null
    Index on (conversation_id, created_at)

Engine portability: plain CREATE TABLE on SQLite and Postgres.

Revision ID: 0023_ai_conversations
Revises: 0022_dhcp_sources
Create Date: 2026-05-28 01:00:00 UTC
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0023_ai_conversations"
down_revision: Union[str, Sequence[str], None] = "0022_dhcp_sources"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # --- ai_conversations ---
    op.create_table(
        "ai_conversations",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(200), nullable=True),
        sa.Column("provider", sa.String(32), nullable=False),
        sa.Column("model", sa.String(128), nullable=True),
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
        op.f("ix_ai_conversations_id"), "ai_conversations", ["id"], unique=False
    )
    op.create_index(
        op.f("ix_ai_conversations_user_id"),
        "ai_conversations",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        "ix_ai_conversations_user_updated",
        "ai_conversations",
        ["user_id", "updated_at"],
        unique=False,
    )

    # --- ai_messages ---
    op.create_table(
        "ai_messages",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("conversation_id", sa.Integer(), nullable=False),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("tool_calls_json", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["conversation_id"],
            ["ai_conversations.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_ai_messages_id"), "ai_messages", ["id"], unique=False)
    op.create_index(
        op.f("ix_ai_messages_conversation_id"),
        "ai_messages",
        ["conversation_id"],
        unique=False,
    )
    op.create_index(
        "ix_ai_messages_conversation_created",
        "ai_messages",
        ["conversation_id", "created_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_ai_messages_conversation_created", table_name="ai_messages")
    op.drop_index(op.f("ix_ai_messages_conversation_id"), table_name="ai_messages")
    op.drop_index(op.f("ix_ai_messages_id"), table_name="ai_messages")
    op.drop_table("ai_messages")

    op.drop_index("ix_ai_conversations_user_updated", table_name="ai_conversations")
    op.drop_index(op.f("ix_ai_conversations_user_id"), table_name="ai_conversations")
    op.drop_index(op.f("ix_ai_conversations_id"), table_name="ai_conversations")
    op.drop_table("ai_conversations")
