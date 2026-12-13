"""add audit_log persistent audit trail

Replaces the in-process ``logger.info`` audit trail with a queryable, DB-backed
log that survives container restarts. Wired by ``backend/audit.py`` into every
mutating endpoint in ``main.py`` plus ``auth.login.success`` /
``auth.login.failure`` in ``auth.py``.

Engine portability: no Postgres-only DDL. The table and all eight indexes
(four single-column, two composite) render identically on SQLite and
PostgreSQL. Both dialects get the same plain table; the partition-key plumbing
that ``device_observation`` needs is not relevant here - audit volume is at
least three orders of magnitude smaller than scan-event volume and a plain
indexed table is the right shape.

Per the project's credential rules: ``context`` is intentionally a generic JSON
column. The application-level ``write_audit`` helper redacts secrets BEFORE
calling ``db.add`` - the schema does NOT have to know about secret keys, only
the helper does.

Revision ID: 0004_add_audit_log
Revises: 0003_add_device_observation
Create Date: 2026-05-20
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0004_add_audit_log"
down_revision: Union[str, Sequence[str], None] = "0003_add_device_observation"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create ``audit_log`` - plain table on every supported dialect."""
    op.create_table(
        "audit_log",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("actor_username", sa.String(), nullable=True),
        sa.Column(
            "actor_id",
            sa.Integer(),
            sa.ForeignKey("users.id"),
            nullable=True,
        ),
        sa.Column("action", sa.String(), nullable=False),
        sa.Column("target_type", sa.String(), nullable=True),
        sa.Column("target_id", sa.String(), nullable=True),
        sa.Column("context", sa.JSON(), nullable=True),
        sa.Column("occurred_at", sa.DateTime(), nullable=False),
        sa.Column("request_ip", sa.String(), nullable=True),
    )
    op.create_index("ix_audit_log_id", "audit_log", ["id"])
    op.create_index("ix_audit_log_actor_id", "audit_log", ["actor_id"])
    op.create_index("ix_audit_log_action", "audit_log", ["action"])
    op.create_index("ix_audit_log_target_type", "audit_log", ["target_type"])
    op.create_index("ix_audit_log_target_id", "audit_log", ["target_id"])
    op.create_index("ix_audit_log_occurred_at", "audit_log", ["occurred_at"])
    # Composite indexes for the two common forensics queries.
    op.create_index(
        "ix_audit_log_actor_occurred",
        "audit_log",
        ["actor_id", "occurred_at"],
    )
    op.create_index(
        "ix_audit_log_target_occurred",
        "audit_log",
        ["target_type", "target_id", "occurred_at"],
    )


def downgrade() -> None:
    """Drop ``audit_log`` and its indexes."""
    op.drop_index("ix_audit_log_target_occurred", table_name="audit_log")
    op.drop_index("ix_audit_log_actor_occurred", table_name="audit_log")
    op.drop_index("ix_audit_log_occurred_at", table_name="audit_log")
    op.drop_index("ix_audit_log_target_id", table_name="audit_log")
    op.drop_index("ix_audit_log_target_type", table_name="audit_log")
    op.drop_index("ix_audit_log_action", table_name="audit_log")
    op.drop_index("ix_audit_log_actor_id", table_name="audit_log")
    op.drop_index("ix_audit_log_id", table_name="audit_log")
    op.drop_table("audit_log")
