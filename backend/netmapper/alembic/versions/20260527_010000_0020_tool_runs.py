"""create tool_runs table (background network-tool runs)

Persists every async network-tool invocation (DNS / ping / traceroute /
port-scan / MTU) so users can browse to other pages and come back to
see the timestamped result later. Lifecycle:

  POST /tools/{kind}/runs  -> insert row with status='running'
  background task          -> update row to status='done' or 'error'
  GET  /tools/runs         -> list current user's recent runs (newest first)
  GET  /tools/runs/{id}    -> fetch one (user-scoped; admins see all)

Schema:
  id              Integer PK
  user_id         Integer not-null FK -> users.id ON DELETE CASCADE  (indexed)
  tool_kind       String  not-null  ("dns"/"ping"/"traceroute"/"port_scan"/"mtu")
  params_json     Text    not-null  (the request parameters as JSON)
  started_at      DateTime not-null indexed
  completed_at    DateTime nullable
  status          String  not-null  ("running"/"done"/"error")
  result_json     Text    nullable  (success payload, serialised)
  error_message   Text    nullable  (failure detail)

Retention is enforced by a daily prune job (not this migration): 50 most
recent rows per user, 14-day TTL on completed/error rows.

Engine portability: plain CREATE TABLE on both SQLite and Postgres.

Revision ID: 0020_tool_runs
Revises: 0019_user_ai_config
Create Date: 2026-05-27 01:00:00 UTC
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0020_tool_runs"
down_revision: Union[str, Sequence[str], None] = "0019_user_ai_config"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "tool_runs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("tool_kind", sa.String(), nullable=False),
        sa.Column("params_json", sa.Text(), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("completed_at", sa.DateTime(), nullable=True),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("result_json", sa.Text(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_tool_runs_id"), "tool_runs", ["id"], unique=False)
    op.create_index(
        op.f("ix_tool_runs_user_id"), "tool_runs", ["user_id"], unique=False
    )
    op.create_index(
        op.f("ix_tool_runs_started_at"),
        "tool_runs",
        ["started_at"],
        unique=False,
    )
    op.create_index(op.f("ix_tool_runs_status"), "tool_runs", ["status"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_tool_runs_status"), table_name="tool_runs")
    op.drop_index(op.f("ix_tool_runs_started_at"), table_name="tool_runs")
    op.drop_index(op.f("ix_tool_runs_user_id"), table_name="tool_runs")
    op.drop_index(op.f("ix_tool_runs_id"), table_name="tool_runs")
    op.drop_table("tool_runs")
