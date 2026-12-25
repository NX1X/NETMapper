"""Scan scope: scan_history.switch_ids.

Revision ID: 0060_scan_history_switch_ids
Revises: 0059_ssh_host_keys
Create Date: 2026-12-25

``POST /scan`` now takes an optional ``switch_ids`` list, so a scan can
cover some switches only. The scan record stores which switches were in
scope.

Upgrade adds ``scan_history.switch_ids`` (JSON NULL). NULL means "all
active switches", which is what every existing row recorded, so no data
migration is needed.

Downgrade drops the column. The scope of past scans is lost; nothing
else changes.

Portable across SQLite and Postgres via ``batch_alter_table``.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0060_scan_history_switch_ids"
down_revision = "0059_ssh_host_keys"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("scan_history") as batch_op:
        batch_op.add_column(sa.Column("switch_ids", sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("scan_history") as batch_op:
        batch_op.drop_column("switch_ids")
