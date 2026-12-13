"""devices: add os_family, os_label, vendor_label, classified_at columns

Adds four nullable columns to ``devices`` that store the result of the
per-device OS/vendor classification pass introduced in ``classification.py``.

Columns:
  os_family      String nullable  ("windows"/"linux"/"macos"/"ios"/"android"/"embedded"/"unknown")
  os_label       String nullable  (human-readable, e.g. "Dell workstation")
  vendor_label   String nullable  (OUI-derived manufacturer string)
  classified_at  DateTime nullable (UTC timestamp of last classification run)

Engine portability: plain ALTER TABLE on both SQLite (batch mode) and Postgres.
Reversible: downgrade drops all four columns.

Revision ID: 0015_device_classification
Revises: 0014_channel_quiet_delivery
Create Date: 2026-05-25 01:00:00 UTC
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0015_device_classification"
down_revision: Union[str, Sequence[str], None] = "0014_channel_quiet_delivery"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("devices") as batch_op:
        batch_op.add_column(sa.Column("os_family", sa.String(), nullable=True))
        batch_op.add_column(sa.Column("os_label", sa.String(), nullable=True))
        batch_op.add_column(sa.Column("vendor_label", sa.String(), nullable=True))
        batch_op.add_column(sa.Column("classified_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("devices") as batch_op:
        batch_op.drop_column("classified_at")
        batch_op.drop_column("vendor_label")
        batch_op.drop_column("os_label")
        batch_op.drop_column("os_family")
