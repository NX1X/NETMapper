"""create user_dashboard_layouts table (editable dashboard)

Stores per-user Dashboard widget visibility (and, eventually, order +
grid position if drag-and-drop is added). The minimum viable structure is JSON so the schema
doesn't change when we add new widgets or move to a positional grid.

Schema:
  id          Integer PK
  user_id     Integer FK -> users.id ON DELETE CASCADE  (UNIQUE - one
              row per user; absent = use default layout)
  layout_json Text   not-null  JSON-encoded {visible_widgets: [str, ...],
                                              version: int}
  updated_at  DateTime not-null

Engine portability: plain CREATE TABLE on SQLite and Postgres.

Revision ID: 0021_user_dashboard_layout
Revises: 0020_tool_runs
Create Date: 2026-05-27 02:00:00 UTC
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0021_user_dashboard_layout"
down_revision: Union[str, Sequence[str], None] = "0020_tool_runs"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "user_dashboard_layouts",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("layout_json", sa.Text(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_user_dashboard_layouts_id"),
        "user_dashboard_layouts",
        ["id"],
        unique=False,
    )
    # One layout per user.
    op.create_index(
        "uq_user_dashboard_layouts_user_id",
        "user_dashboard_layouts",
        ["user_id"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index(
        "uq_user_dashboard_layouts_user_id",
        table_name="user_dashboard_layouts",
    )
    op.drop_index(
        op.f("ix_user_dashboard_layouts_id"),
        table_name="user_dashboard_layouts",
    )
    op.drop_table("user_dashboard_layouts")
