"""create log_settings singleton table

Creates the ``log_settings`` table with a single seed row (id=1).

Schema:
  id              Integer PK
  level           String  not-null default 'INFO'  ("DEBUG"/"INFO"/"WARNING"/"ERROR")
  retention_days  Integer not-null default 30
  updated_at      DateTime not-null
  updated_by      Integer nullable FK -> users.id ON DELETE SET NULL

The seed row is inserted during upgrade so ``GET /admin/log-settings`` returns
a valid response on a fresh deployment without requiring a manual POST first.

Downgrade drops the table entirely (idempotent; the seed row goes with it).

Engine portability: plain CREATE TABLE on SQLite and Postgres.

Revision ID: 0017_log_settings
Revises: 0016_switch_ssh_key_auth
Create Date: 2026-05-25 03:00:00 UTC
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0017_log_settings"
down_revision: Union[str, Sequence[str], None] = "0016_switch_ssh_key_auth"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "log_settings",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column(
            "level",
            sa.String(),
            nullable=False,
            server_default="INFO",
        ),
        sa.Column(
            "retention_days",
            sa.Integer(),
            nullable=False,
            server_default="30",
        ),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("updated_by", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(
            ["updated_by"],
            ["users.id"],
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_log_settings_id"), "log_settings", ["id"], unique=False)

    # Seed the singleton row so the GET endpoint works on first deploy.
    log_settings_table = sa.table(
        "log_settings",
        sa.column("id", sa.Integer),
        sa.column("level", sa.String),
        sa.column("retention_days", sa.Integer),
        sa.column("updated_at", sa.DateTime),
        sa.column("updated_by", sa.Integer),
    )
    op.bulk_insert(
        log_settings_table,
        [
            {
                "id": 1,
                "level": "INFO",
                "retention_days": 30,
                "updated_at": datetime.now(timezone.utc),
                "updated_by": None,
            }
        ],
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_log_settings_id"), table_name="log_settings")
    op.drop_table("log_settings")
