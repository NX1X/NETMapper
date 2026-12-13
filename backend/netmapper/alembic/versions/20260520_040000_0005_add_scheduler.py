"""add scan_schedules + scan_history for scheduled scanning

Adds the two tables that back scheduled scanning:

* ``scan_schedules`` - one row per switch holding the cadence
  (``interval_seconds``) and an ``enabled`` flag. Read by
  ``backend/scheduler.py`` on startup and on every CRUD mutation.
* ``scan_history`` - one row per scan invocation (manual + scheduled),
  used by ``GET /scan-history`` and as the audit-of-scans surface that
  ``AuditLog`` cannot serve alone (per-row scan timings / device counts /
  error messages live here, not in the abstract action log).

Engine portability: no Postgres-only DDL. Plain tables + plain indexes
render identically on SQLite and PostgreSQL. The down_revision points at
``0004_add_audit_log`` because the scheduler emits AuditLog rows for
scheduled scans and must run AFTER that table exists - the order matters
even though no Alembic-level DDL dependency exists between the two
migrations.

Revision ID: 0005_add_scheduler
Revises: 0004_add_audit_log
Create Date: 2026-05-20
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0005_add_scheduler"
down_revision: Union[str, Sequence[str], None] = "0004_add_audit_log"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create ``scan_schedules`` and ``scan_history``."""
    # scan_schedules --------------------------------------------------------
    op.create_table(
        "scan_schedules",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column(
            "switch_id",
            sa.Integer(),
            sa.ForeignKey("switches.id"),
            nullable=False,
        ),
        sa.Column("interval_seconds", sa.Integer(), nullable=False),
        sa.Column(
            "enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_scan_schedules_id", "scan_schedules", ["id"])
    # One schedule per switch.
    op.create_index(
        "ix_scan_schedules_switch_id",
        "scan_schedules",
        ["switch_id"],
        unique=True,
    )

    # scan_history ----------------------------------------------------------
    op.create_table(
        "scan_history",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("scan_id", sa.Integer(), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("completed_at", sa.DateTime(), nullable=True),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("trigger", sa.String(), nullable=False),
        sa.Column("switch_count", sa.Integer(), nullable=True),
        sa.Column("device_count", sa.Integer(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
    )
    op.create_index("ix_scan_history_id", "scan_history", ["id"])
    op.create_index("ix_scan_history_scan_id", "scan_history", ["scan_id"])
    op.create_index("ix_scan_history_started_at", "scan_history", ["started_at"])
    op.create_index("ix_scan_history_status", "scan_history", ["status"])
    op.create_index("ix_scan_history_trigger", "scan_history", ["trigger"])


def downgrade() -> None:
    """Drop scheduler tables in reverse order."""
    op.drop_index("ix_scan_history_trigger", table_name="scan_history")
    op.drop_index("ix_scan_history_status", table_name="scan_history")
    op.drop_index("ix_scan_history_started_at", table_name="scan_history")
    op.drop_index("ix_scan_history_scan_id", table_name="scan_history")
    op.drop_index("ix_scan_history_id", table_name="scan_history")
    op.drop_table("scan_history")

    op.drop_index("ix_scan_schedules_switch_id", table_name="scan_schedules")
    op.drop_index("ix_scan_schedules_id", table_name="scan_schedules")
    op.drop_table("scan_schedules")
