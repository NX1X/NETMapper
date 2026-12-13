"""TCP reachability probe history.

Revision ID: 0048_probe_history
Revises: 0047_switch_status
Create Date: 2026-07-05

Adds a per-probe history table so the SPA per-switch health panel can
render average response time + packet-loss percentage over the last N
minutes. The reachability-probe scheduler writes one row per probe
attempt and periodically prunes rows older than the retention window
(default 24 hours; see ``reachability_probe.PRUNE_HOURS``).

Columns:
  - ``id``           auto-increment PK.
  - ``switch_id``    FK -> switches.id (ON DELETE CASCADE so probe
                     history is dropped when the switch is deleted).
  - ``probed_at``    UTC timestamp (indexed for the "last N minutes"
                     query).
  - ``method``       String(16): ``"tcp"`` or ``"icmp"``.
  - ``ok``           Boolean: probe succeeded within the timeout.
  - ``latency_ms``   Integer, nullable: round-trip time on success,
                     NULL on failure.
  - ``error``        String(255), nullable: short description of the
                     failure (``"timeout"``, ``"refused"``, ``"host
                     unreachable"``, or the exception message).

Portable across SQLite + Postgres via ``batch_alter_table``.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0048_probe_history"
down_revision = "0047_switch_status"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "probe_history",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "switch_id",
            sa.Integer(),
            sa.ForeignKey("switches.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column("probed_at", sa.DateTime(), nullable=False, index=True),
        sa.Column("method", sa.String(length=16), nullable=False),
        sa.Column("ok", sa.Boolean(), nullable=False),
        sa.Column("latency_ms", sa.Integer(), nullable=True),
        sa.Column("error", sa.String(length=255), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("probe_history")
