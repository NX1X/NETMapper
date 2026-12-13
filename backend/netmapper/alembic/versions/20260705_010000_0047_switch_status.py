"""Switch status columns.

Revision ID: 0047_switch_status
Revises: 0046_user_profile_wishlist
Create Date: 2026-07-05

Adds three columns to the ``switches`` table so the SPA can render a
per-switch status chip (online / offline / warning / unknown) driven by
the last scan attempt:

  - ``status`` (VARCHAR(16)): derived state, one of ``online`` /
    ``offline`` / ``warning`` / ``unknown``. Default ``unknown`` on
    insert; scan handler updates it. The TCP reachability
    probe scheduler also updates it.
  - ``last_scan_status`` (VARCHAR(16), nullable): raw last-attempt
    outcome, ``success`` / ``failure`` / ``partial``. ``partial`` is
    reserved for future per-command failure tracking.
  - ``last_scan_error`` (TEXT, nullable): the exception string from
    the last failed scan, truncated to 4096 chars in the writer. Lets
    the admin UI show why a switch went ``offline`` without digging
    into the scan-history table.

Downgrade drops the three columns via ``batch_alter_table`` for
SQLite + Postgres portability.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0047_switch_status"
down_revision = "0046_user_profile_wishlist"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("switches") as batch_op:
        batch_op.add_column(
            sa.Column(
                "status",
                sa.String(length=16),
                nullable=False,
                server_default="unknown",
            )
        )
        batch_op.add_column(
            sa.Column("last_scan_status", sa.String(length=16), nullable=True)
        )
        batch_op.add_column(sa.Column("last_scan_error", sa.Text(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("switches") as batch_op:
        batch_op.drop_column("last_scan_error")
        batch_op.drop_column("last_scan_status")
        batch_op.drop_column("status")
