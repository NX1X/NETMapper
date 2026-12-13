"""ai_prompt_templates table + org suggest-action toggle.

Revision ID: 0043_ai_prompt_templates
Revises: 0042_ai_conversation_pinned_at
Create Date: 2026-06-17

Creates the ``ai_prompt_templates`` table for the prompt-template library.
Adds ``ai_suggest_action_enabled`` Boolean column to
``organization_settings`` to gate the suggest-action AI scope tier
(default False so existing deployments are unaffected).

Uses batch_alter_table for SQLite + Postgres portability.

Downgrade: drops the table and column.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0043_ai_prompt_templates"
down_revision = "0042_ai_conversation_pinned_at"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # --- ai_prompt_templates table ---
    op.create_table(
        "ai_prompt_templates",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=True),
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
        "ix_ai_prompt_templates_id",
        "ai_prompt_templates",
        ["id"],
        unique=False,
    )
    op.create_index(
        "ix_ai_prompt_templates_user_id",
        "ai_prompt_templates",
        ["user_id"],
        unique=False,
    )
    # Partial uniqueness on (name, user_id): enforced at app layer for NULLs.
    op.create_index(
        "uq_ai_prompt_template_name_user",
        "ai_prompt_templates",
        ["name", "user_id"],
        unique=True,
    )

    # --- organization_settings: suggest-action toggle ---
    with op.batch_alter_table("organization_settings") as batch_op:
        batch_op.add_column(
            sa.Column(
                "ai_suggest_action_enabled",
                sa.Boolean(),
                nullable=False,
                server_default="false",
            )
        )


def downgrade() -> None:
    with op.batch_alter_table("organization_settings") as batch_op:
        batch_op.drop_column("ai_suggest_action_enabled")

    op.drop_index("uq_ai_prompt_template_name_user", table_name="ai_prompt_templates")
    op.drop_index("ix_ai_prompt_templates_user_id", table_name="ai_prompt_templates")
    op.drop_index("ix_ai_prompt_templates_id", table_name="ai_prompt_templates")
    op.drop_table("ai_prompt_templates")
