"""device_kind + device_kind_classified_at columns on devices.

Revision ID: 0040_device_kind
Revises: 0039_password_recovery_tokens
Create Date: 2026-06-17

Adds two nullable columns to the ``devices`` table to support the smart
device categorisation feature:

  * ``device_kind`` (String, nullable) - one of: workstation, server,
    printer, mobile, iot, network-equipment. NULL means "not yet classified"
    or "classifier returned None (unsure)".

  * ``device_kind_classified_at`` (DateTime, nullable) - UTC timestamp of
    the last (automatic or manual override) classification. NULL when the
    device has never been classified.

Uses ``op.batch_alter_table`` so this migration runs on both SQLite
(test path) and PostgreSQL (prod path) without DDL differences.

Downgrade: drops both columns.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0040_device_kind"
down_revision = "0039_password_recovery_tokens"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("devices") as batch_op:
        batch_op.add_column(sa.Column("device_kind", sa.String(), nullable=True))
        batch_op.add_column(
            sa.Column("device_kind_classified_at", sa.DateTime(), nullable=True)
        )


def downgrade() -> None:
    with op.batch_alter_table("devices") as batch_op:
        batch_op.drop_column("device_kind_classified_at")
        batch_op.drop_column("device_kind")
