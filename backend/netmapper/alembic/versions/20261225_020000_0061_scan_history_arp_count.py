"""ARP entry count per scan: scan_history.arp_entry_count.

Revision ID: 0061_scan_history_arp_count
Revises: 0060_scan_history_switch_ids
Create Date: 2026-12-25

The ``arp.growth`` alert rule compares the ARP table size of a scan with
the previous successful scan of the same scope. The scan record now
stores the number of ARP entries that the switches returned.

Upgrade adds ``scan_history.arp_entry_count`` (INTEGER NULL). NULL means
"not known": every existing row, and a scan where a switch failed. No
data migration is needed.

Downgrade drops the column. The counts of past scans are lost; nothing
else changes.

Portable across SQLite and Postgres via ``batch_alter_table``.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0061_scan_history_arp_count"
down_revision = "0060_scan_history_switch_ids"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("scan_history") as batch_op:
        batch_op.add_column(sa.Column("arp_entry_count", sa.Integer(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("scan_history") as batch_op:
        batch_op.drop_column("arp_entry_count")
